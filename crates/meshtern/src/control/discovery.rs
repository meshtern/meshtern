use crate::{
    policy::{ObservedEndpoint, Transport, View},
    wire::Scope,
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

struct Challenge {
    scope: Scope,
    ip: IpAddr,
    expires: Instant,
}

struct Candidate {
    binding: u64,
    session: u64,
    source: IpAddr,
    connected: bool,
    udp: Option<(u16, Instant)>,
}

#[derive(Default)]
struct Entries {
    listening: bool,
    pending: HashMap<[u8; 32], Challenge>,
    tenants: HashMap<String, HashMap<String, Candidate>>,
}

#[derive(Default)]
pub(super) struct Directory(Mutex<Entries>);

impl Directory {
    pub fn resume(&self, scope: &Scope, source: Option<IpAddr>) {
        let mut entries = self.0.lock();
        let devices = entries.tenants.entry(scope.tenant_id.clone()).or_default();
        let old = devices.get(&scope.device_id);
        if old.is_some_and(|c| c.session > scope.session_epoch) {
            return;
        }
        let Some(source) = source.map(|ip| ip.to_canonical()) else {
            devices.remove(&scope.device_id);
            return;
        };
        let udp = old
            .filter(|c| c.binding == scope.binding_ver && c.source == source)
            .and_then(|c| c.udp);
        devices.insert(
            scope.device_id.clone(),
            Candidate {
                binding: scope.binding_ver,
                session: scope.session_epoch,
                source,
                connected: true,
                udp,
            },
        );
    }

    pub fn disconnect(&self, scope: &Scope) {
        let mut entries = self.0.lock();
        let Some(devices) = entries.tenants.get_mut(&scope.tenant_id) else {
            return;
        };
        if let Some(candidate) = devices.get_mut(&scope.device_id)
            && candidate.session == scope.session_epoch
        {
            candidate.connected = false;
            if candidate.udp.is_none() {
                devices.remove(&scope.device_id);
            }
        }
    }

    pub fn issue(&self, scope: &Scope, ip: IpAddr) -> Option<[u8; 32]> {
        let mut entries = self.0.lock();
        if !entries.listening {
            return None;
        }
        let token = rand::random();
        entries.pending.insert(
            token,
            Challenge {
                scope: scope.clone(),
                ip: ip.to_canonical(),
                expires: Instant::now() + Duration::from_secs(3),
            },
        );
        Some(token)
    }

    // Unauthenticated datagrams never allocate state or elicit a reply.
    fn observe(&self, token: &[u8; 32], address: SocketAddr) {
        let mut entries = self.0.lock();
        let Some(ticket) = entries.pending.get(token) else {
            return;
        };
        let now = Instant::now();
        let address = SocketAddr::new(address.ip().to_canonical(), address.port());
        if ticket.ip != address.ip() || address.port() == 0 || now >= ticket.expires {
            return;
        }
        let scope = entries.pending.remove(token).unwrap().scope;
        if let Some(candidate) = entries
            .tenants
            .get_mut(&scope.tenant_id)
            .and_then(|devices| devices.get_mut(&scope.device_id))
            && candidate.connected
            && candidate.session == scope.session_epoch
        {
            candidate.udp = Some((address.port(), now + Duration::from_secs(36)));
        }
    }

    pub fn candidates(
        &self,
        scope: &Scope,
        view: &View,
        remote: Option<SocketAddr>,
    ) -> BTreeMap<String, ObservedEndpoint> {
        let mut result = BTreeMap::new();
        let entries = self.0.lock();
        let Some(devices) = entries.tenants.get(&scope.tenant_id) else {
            return result;
        };
        let now = Instant::now();
        for (peer, _) in view.neighbors() {
            let Some(candidate) = devices.get(&peer.device) else {
                continue;
            };
            // A shared public IP can require hairpin NAT. Keep the LAN endpoint there.
            if candidate.binding != peer.binding
                || remote.is_some_and(|a| a.ip().to_canonical() == candidate.source)
            {
                continue;
            }
            let shared = |t| view.local.transports.contains(&t) && peer.transports.contains(&t);
            let udp_port = candidate
                .udp
                .filter(|(_, expires)| now < *expires && shared(Transport::Udp))
                .map(|(port, _)| port);
            let endpoint = ObservedEndpoint {
                source: candidate.source,
                udp_port,
            };
            // A NAT client can initiate a stream to a public listener even when
            // it cannot reach the UDP reflector. Never infer a TCP listen port.
            let stream_source = candidate.connected
                && (shared(Transport::Tcp) || shared(Transport::Wss))
                && peer.endpoint.is_some_and(|e| e.ip() != candidate.source);
            if stream_source || (udp_port.is_some() && endpoint.udp() != peer.endpoint) {
                result.insert(peer.device.clone(), endpoint);
            }
        }
        result
    }

    pub fn forget(&self, tenant: &str) {
        let mut entries = self.0.lock();
        entries.pending.retain(|_, c| c.scope.tenant_id != tenant);
        entries.tenants.remove(tenant);
    }

    pub async fn listen(&self, socket: UdpSocket) -> std::io::Result<()> {
        self.0.lock().listening = true;
        let mut sweep = tokio::time::interval(Duration::from_secs(5));
        let mut bytes = vec![0; 65535];
        loop {
            tokio::select! {
                result = socket.recv_from(&mut bytes) => {
                    let (length, source) = result.inspect_err(|_| *self.0.lock() = Entries::default())?;
                    if let Ok(token) = bytes[..length].try_into() {
                        self.observe(token, source);
                    }
                }
                _ = sweep.tick() => {
                    let now = Instant::now();
                    let mut entries = self.0.lock();
                    entries.pending.retain(|_, c| now < c.expires);
                    entries.tenants.retain(|_, devices| {
                        devices.retain(|_, c| c.connected || c.udp.is_some_and(|(_, expires)| now < expires));
                        !devices.is_empty()
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_single_use_challenge_can_change_the_observed_port() {
        let directory = Directory::default();
        directory.0.lock().listening = true;
        let mut scope = Scope {
            tenant_id: "team".into(),
            device_id: "workstation".into(),
            binding_ver: 2,
            session_epoch: 1,
            ..Default::default()
        };
        let addr = "198.18.42.11:42001".parse::<SocketAddr>().unwrap();
        let other = SocketAddr::new(addr.ip(), 42009);
        directory.resume(&scope, Some(addr.ip()));
        let token = directory.issue(&scope, addr.ip()).unwrap();
        directory.observe(&token, "198.18.42.12:42001".parse().unwrap());
        assert!(
            directory.0.lock().tenants["team"]["workstation"]
                .udp
                .is_none()
        );
        directory.observe(&token, addr);
        directory.observe(&token, other);
        let expired = directory.issue(&scope, addr.ip()).unwrap();
        directory
            .0
            .lock()
            .pending
            .get_mut(&expired)
            .unwrap()
            .expires = Instant::now();
        directory.observe(&expired, other);
        let stale = directory.issue(&scope, addr.ip()).unwrap();
        scope.session_epoch += 1;
        directory.resume(&scope, Some(addr.ip()));
        directory.observe(&stale, other);
        assert_eq!(
            directory.0.lock().tenants["team"]["workstation"]
                .udp
                .unwrap()
                .0,
            addr.port()
        );
        directory.resume(&scope, None);
        assert!(directory.0.lock().tenants["team"].is_empty());
        directory.resume(&scope, Some(addr.ip()));
        let pending = directory.issue(&scope, addr.ip()).unwrap();
        directory.forget("team");
        directory.observe(&pending, addr);
        assert!(directory.0.lock().tenants.is_empty());
    }
}
