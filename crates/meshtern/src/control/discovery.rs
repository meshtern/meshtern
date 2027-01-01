use crate::{
    policy::{
        Compiled, MAX_LOCAL_ENDPOINTS, MAX_REFLECTED_ENDPOINTS, ObservedEndpoint, Peer, Transport,
        View, candidate_ip,
    },
    wire::{Probe, Scope},
};
use ipnet::IpNet;
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

struct Challenge {
    scope: Scope,
    ip: IpAddr,
    expires: Instant,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Report {
    local: Vec<SocketAddr>,
    reflected: Vec<SocketAddr>,
    symmetric: bool,
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Candidates {
    pub observed: BTreeMap<String, ObservedEndpoint>,
    reports: BTreeMap<String, Report>,
    assistants: Vec<SocketAddr>,
}

impl Candidates {
    pub fn apply(&self, mut view: View) -> View {
        view.p2p_assistants.clone_from(&self.assistants);
        let attach = |peer: &mut Peer| {
            if let Some(report) = self.reports.get(&peer.membership) {
                peer.local_endpoints.clone_from(&report.local);
                peer.reflected_endpoints.clone_from(&report.reflected);
                peer.nat_symmetric = report.symmetric;
            }
        };
        for grant in view
            .incoming
            .iter_mut()
            .map(|i| &mut i.grant)
            .chain(view.outgoing.iter_mut().map(|o| &mut o.grant))
            .chain(&mut view.wireguard_routes)
        {
            for path in &mut grant.candidates {
                attach(&mut path.adjacent);
            }
            if let Some(path) = &mut grant.path {
                attach(&mut path.adjacent);
                if path.required {
                    continue;
                }
            }
            attach(&mut grant.peer);
        }
        for hop in &mut view.transit {
            attach(&mut hop.previous);
            attach(&mut hop.next);
        }
        view
    }
}

#[derive(Clone, Copy)]
struct UdpObservation {
    port: u16,
    expires: Instant,
    session: u64,
}

struct Candidate {
    binding: u64,
    session: u64,
    source: Option<IpAddr>,
    connected: bool,
    udp: Option<UdpObservation>,
    reports: HashMap<String, Report>,
    pending: HashMap<String, Report>,
    next_report: Instant,
}

impl Candidate {
    fn active(&self, scope: &Scope) -> bool {
        self.connected && self.session == scope.session_epoch && self.binding == scope.binding_ver
    }

    fn own_observation(&self, scope: &Scope, now: Instant) -> Option<ObservedEndpoint> {
        let source = self.source?;
        let sample = self.udp?;
        // A previous session's short-lived hint may still help a neighbor
        // reconnect, but cannot describe the new socket's NAT mapping.
        (self.active(scope)
            && sample.session == scope.session_epoch
            && now < sample.expires
            && candidate_ip(source, true))
        .then_some(ObservedEndpoint {
            source,
            udp_port: Some(sample.port),
        })
    }
}

#[derive(Default)]
struct Entries {
    listening: bool,
    pending: HashMap<[u8; 32], Challenge>,
    tenants: HashMap<String, HashMap<String, Candidate>>,
}

impl Entries {
    fn active(&mut self, scope: &Scope) -> Option<&mut Candidate> {
        self.tenants
            .get_mut(&scope.tenant_id)?
            .get_mut(&scope.device_id)
            .filter(|c| c.active(scope))
    }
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
        let source = source.map(|ip| ip.to_canonical());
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
                reports: HashMap::new(),
                pending: HashMap::new(),
                next_report: Instant::now(),
            },
        );
    }

    pub fn report(&self, scope: &Scope, probe: &Probe, pools: &BTreeSet<IpNet>) {
        let parse = |values: &[String], reflected, cap| {
            let mut endpoints = Vec::new();
            for value in values.iter().take(32) {
                let Ok(addr) = value.parse::<SocketAddr>() else {
                    continue;
                };
                let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
                if addr.port() == 0
                    || !candidate_ip(addr.ip(), reflected)
                    || pools.iter().any(|pool| pool.contains(&addr.ip()))
                    || endpoints.contains(&addr)
                {
                    continue;
                }
                endpoints.push(addr);
                if endpoints.len() == cap {
                    break;
                }
            }
            endpoints
        };
        let report = Report {
            local: parse(&probe.local_endpoints, false, MAX_LOCAL_ENDPOINTS),
            reflected: parse(&probe.reflected_endpoints, true, MAX_REFLECTED_ENDPOINTS),
            symmetric: probe.nat_symmetric,
        };
        let mut entries = self.0.lock();
        if let Some(candidate) = entries.active(scope) {
            candidate.pending.insert(scope.network_id.clone(), report);
        }
    }

    pub fn publish(&self, scope: &Scope, now: Instant) -> bool {
        let mut entries = self.0.lock();
        let Some(candidate) = entries.active(scope) else {
            return false;
        };
        if now < candidate.next_report {
            return false;
        }
        let mut changed = false;
        for (network, report) in candidate.pending.drain() {
            if report == Report::default() {
                changed |= candidate.reports.remove(&network).is_some();
                continue;
            }
            if candidate.reports.get(&network) != Some(&report) {
                candidate.reports.insert(network, report);
                changed = true;
            }
        }
        if changed {
            candidate.next_report = now + Duration::from_secs(2);
        }
        changed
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
            candidate.reports.clear();
            candidate.pending.clear();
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
        if let Some(candidate) = entries.active(&scope) {
            candidate.udp = Some(UdpObservation {
                port: address.port(),
                expires: now + Duration::from_secs(36),
                session: scope.session_epoch,
            });
        }
    }

    pub fn candidates(
        &self,
        scope: &Scope,
        view: &View,
        remote: Option<SocketAddr>,
        compiled: &Compiled,
    ) -> Candidates {
        let mut result = Candidates::default();
        let entries = self.0.lock();
        let Some(devices) = entries.tenants.get(&scope.tenant_id) else {
            result.assistants.clone_from(&view.p2p_assistants);
            return result;
        };
        let now = Instant::now();
        if view.local.transports.contains(&Transport::Udp)
            && let Some(own) = devices
                .get(&scope.device_id)
                .and_then(|c| c.own_observation(scope, now))
        {
            result.observed.insert(scope.device_id.clone(), own);
        }
        result.assistants = compiled.assistant_addresses(&view.local, |id, binding, endpoint| {
            let candidate = devices.get(id)?;
            let sample = candidate.udp?;
            let ip = candidate.source?;
            if candidate.binding != binding
                || now >= sample.expires
                || endpoint.is_some() && remote.is_some_and(|addr| addr.ip().to_canonical() == ip)
            {
                return None;
            }
            Some(SocketAddr::new(ip, sample.port))
        });
        for (peer, _) in view.neighbors() {
            let Some(candidate) = devices.get(&peer.device) else {
                continue;
            };
            if candidate.binding != peer.binding {
                continue;
            }
            let shared = |t| view.local.transports.contains(&t) && peer.transports.contains(&t);
            if shared(Transport::Udp)
                && let Some(report) = candidate.reports.get(&peer.network)
            {
                result
                    .reports
                    .insert(peer.membership.clone(), report.clone());
            }
            let Some(source) = candidate.source else {
                continue;
            };
            // A shared public IP can require hairpin NAT. Keep the LAN endpoint there.
            if remote.is_some_and(|a| a.ip().to_canonical() == source) {
                continue;
            }
            let udp_port = candidate
                .udp
                .filter(|sample| now < sample.expires && shared(Transport::Udp))
                .map(|sample| sample.port);
            let endpoint = ObservedEndpoint { source, udp_port };
            // A NAT client can initiate a stream to a public listener even when
            // it cannot reach the UDP reflector. Never infer a TCP listen port.
            let stream_source = candidate.connected
                && (shared(Transport::Tcp) || shared(Transport::Wss))
                && peer.endpoint.is_some_and(|e| e.ip() != source);
            if stream_source || (udp_port.is_some() && endpoint.udp() != peer.endpoint) {
                result.observed.insert(peer.device.clone(), endpoint);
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
        #[cfg(windows)]
        crate::client::configure_udp(&socket)?;
        self.0.lock().listening = true;
        let mut sweep = tokio::time::interval(Duration::from_secs(5));
        let mut bytes = vec![0; 65535];
        loop {
            tokio::select! {
                result = socket.recv_from(&mut bytes) => {
                    let Some((length, source)) = crate::client::listener_result(result).await
                        .inspect_err(|_| self.0.lock().listening = false)? else { continue };
                    if let Ok(token) = bytes[..length].try_into() {
                        self.observe(token, source);
                    }
                }
                _ = sweep.tick() => {
                    let now = Instant::now();
                    let mut entries = self.0.lock();
                    entries.pending.retain(|_, c| now < c.expires);
                    entries.tenants.retain(|_, devices| {
                        devices.retain(|_, c| c.connected || c.udp.is_some_and(|sample| now < sample.expires));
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
    fn probes_bound_scans_and_coalesce_changes_across_networks() {
        let directory = Directory::default();
        let mut scope = Scope::default();
        directory.resume(&scope, None);
        let now = Instant::now();
        let pools = BTreeSet::new();
        let mut probe = Probe {
            local_endpoints: vec!["invalid".into(); 32],
            reflected_endpoints: vec!["invalid".into(); 32],
            ..Default::default()
        };
        probe.local_endpoints.push("192.168.1.10:31000".into());
        probe.reflected_endpoints.push("203.0.113.10:31000".into());
        directory.report(&scope, &probe, &pools);
        assert!(!directory.publish(&scope, now));
        probe.local_endpoints.clear();
        probe.local_endpoints.push("192.168.1.10:31000".into());
        directory.report(&scope, &probe, &pools);
        assert!(directory.publish(&scope, now));
        for i in 0..100 {
            probe.nat_symmetric = i % 2 == 1;
            directory.report(&scope, &probe, &pools);
            assert!(!directory.publish(&scope, now + Duration::from_millis(i)));
        }
        scope.network_id = "second".into();
        directory.report(&scope, &probe, &pools);
        assert!(!directory.publish(&scope, now + Duration::from_secs(1)));
        assert!(directory.publish(&scope, now + Duration::from_secs(2)));
        let entries = directory.0.lock();
        let reports = &entries.tenants[""][""].reports;
        assert_eq!(reports.len(), 2);
        assert!(reports.values().all(|report| report.symmetric));
    }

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
        {
            let entries = directory.0.lock();
            let device = &entries.tenants["team"]["workstation"];
            assert_eq!(
                device
                    .own_observation(&scope, Instant::now())
                    .unwrap()
                    .udp(),
                Some(addr)
            );
            assert!(
                device
                    .own_observation(&scope, device.udp.unwrap().expires)
                    .is_none()
            );
        }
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
        {
            let entries = directory.0.lock();
            let device = &entries.tenants["team"]["workstation"];
            assert_eq!(device.udp.unwrap().port, addr.port());
            assert!(device.own_observation(&scope, Instant::now()).is_none());
        }
        directory.resume(&scope, None);
        assert!(
            directory.0.lock().tenants["team"]["workstation"]
                .udp
                .is_none()
        );
        directory.resume(&scope, Some(addr.ip()));
        let pending = directory.issue(&scope, addr.ip()).unwrap();
        directory.forget("team");
        directory.observe(&pending, addr);
        assert!(directory.0.lock().tenants.is_empty());
    }
}
