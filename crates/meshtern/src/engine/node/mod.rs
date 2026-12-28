mod links;
mod packets;

use super::{
    ExitPref,
    flows::Flows,
    relay::{BandwidthLimiter, EndToEnd, Meter},
    routes::{Desired, Interface},
    transport::{Incoming, Link, Local},
};
use crate::{
    lease::{Live, Networks, Time},
    policy::{Grant, Kind, Outbound, Peer, Transport},
    wire::PeerSample,
};
use anyhow::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::mpsc;

#[derive(Default)]
pub struct Counters {
    pub delivered: u64,
    pub denied: u64,
    pub relayed: u64,
    pub rejected_hops: u64,
    pub retired: u64,
    pub queue_drops: u64,
    pub(super) rx: BandwidthLimiter,
    pub(super) tx: BandwidthLimiter,
    traffic: HashMap<String, Traffic>,
}

#[derive(Default)]
struct Traffic {
    relay_rx_bytes: u64,
    relay_tx_bytes: u64,
    qos_throttled: u64,
}

impl Counters {
    pub(super) fn qos_throttled(&self) -> u64 {
        self.traffic.values().map(|t| t.qos_throttled).sum()
    }

    fn receive(&mut self, network: &str, size: u64, relayed: bool, tick: i64) -> Option<()> {
        if relayed {
            self.traffic.get_mut(network).unwrap().relay_rx_bytes += size;
        }
        if !self.rx.admit(size, tick) {
            self.traffic.get_mut(network).unwrap().qos_throttled += 1;
            return None;
        }
        Some(())
    }

    fn transmit(&mut self, network: &str, size: u64, tick: i64) -> Option<()> {
        if !self.tx.admit(size, tick) {
            self.traffic.get_mut(network).unwrap().qos_throttled += 1;
            return None;
        }
        Some(())
    }
}

pub struct Node {
    #[cfg(windows)]
    pub(super) proxy_replies: mpsc::Sender<super::proxy::Reply>,
    pub session: u64,
    pub local: Arc<Local>,
    pub resolver: mpsc::Sender<super::dns::Forward>,
    pub dns_available: bool,
    pub requests: HashMap<u64, super::dns::Pending>,
    pub tun: Interface,
    pub incoming: mpsc::Sender<Incoming>,
    pub peers: HashMap<String, Peer>,
    pub ambiguous: HashSet<std::net::SocketAddr>,
    pub(super) dials: HashMap<String, links::Dial>,
    pub(super) symmetric: HashSet<String>,
    pub links: HashMap<String, Link>,
    pub relay: HashMap<String, EndToEnd>,
    pub meters: HashMap<String, Meter>,
    pub permits: HashMap<String, Arc<()>>,
    pub flows: Flows,
    pub forwarding: HashSet<String>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(super) destinations: super::gateway::Destinations,
    pub conflicts: HashSet<String>,
    pub reports: HashMap<String, HashMap<String, (bool, i64)>>,
    pub checked: i64,
    pub serial: u64,
    pub stats: Counters,
    pub preferences: ExitPref,
    pub preference_file: std::path::PathBuf,
    pub exit_status: &'static str,
    pub managed_down: bool,
    pub last_attempt: i64,
    pub last_error: Option<String>,
    pub connected: bool,
}

pub fn live_views(nets: &Networks) -> impl Iterator<Item = &Live> {
    installed_views(nets).filter(|live| !live.resuming)
}

fn installed_views(nets: &Networks) -> impl Iterator<Item = &Live> {
    nets.by_id
        .values()
        .filter_map(|n| n.current.as_ref())
        .filter(|l| !l.suspended)
}

impl Node {
    pub(super) fn telemetry(&self, live: &Live, at: Time) -> PeerSample {
        let mut direct = HashSet::new();
        let mut relayed = HashSet::new();
        for target in &live.view.outgoing {
            let grant = &target.grant;
            if !self.exit_active(live, target) || !live.valid(&grant.limit, at) {
                continue;
            }
            match self.choose(grant, at) {
                Some(None) => direct.insert(&grant.peer.device),
                Some(Some(_)) => relayed.insert(&grant.peer.device),
                None => continue,
            };
        }
        let mut active = HashSet::new();
        let mut latency = 0;
        let mut queued = self.incoming.max_capacity() - self.incoming.capacity();
        let mut capacity = self.incoming.max_capacity();
        for (peer, limit) in live.view.neighbors() {
            if !live.valid(limit, at)
                || !self.healthy(&peer.device, at)
                || !active.insert(&peer.device)
            {
                continue;
            }
            let link = &self.links[&peer.device];
            latency += link.latency.load(Ordering::Relaxed);
            queued += link.tx.max_capacity() - link.tx.capacity();
            capacity += link.tx.max_capacity();
        }
        let traffic = &self.stats.traffic[&live.view.local.network];
        PeerSample {
            p2p_peers: direct.len() as u32,
            relay_peers: relayed.len() as u32,
            active_peers: active.len() as u32,
            latency_ms: latency.checked_div(active.len() as i64).map(|v| v as u32),
            load_pct: (100 * queued / capacity) as u32,
            relay_rx_bytes: traffic.relay_rx_bytes,
            relay_tx_bytes: traffic.relay_tx_bytes,
            qos_throttled: traffic.qos_throttled,
        }
    }

    pub fn healthy(&self, device: &str, at: Time) -> bool {
        self.links.get(device).is_some_and(|l| l.available(at))
    }

    pub(super) fn forwarding(&self, g: &Grant, at: Time) -> bool {
        g.kind == Kind::Device
            || at.tick - self.checked < 2400 && self.forwarding.contains(&g.generation)
    }

    fn ready(&self, g: &Grant, at: Time) -> bool {
        if self.conflicts.contains(&g.generation) {
            return false;
        }
        g.kind == Kind::Device
            || self
                .reports
                .get(&g.generation)
                .and_then(|reports| reports.get(&g.peer.device))
                .is_some_and(|&(up, seen)| up && at.tick - seen < 2400)
    }

    pub fn choose(&self, g: &Grant, at: Time) -> Option<Option<String>> {
        if !self.ready(g, at) {
            return None;
        }
        self.path(g, at)
    }

    pub fn path(&self, g: &Grant, at: Time) -> Option<Option<String>> {
        if g.path.as_ref().is_none_or(|p| !p.required) && self.healthy(&g.peer.device, at) {
            return Some(None);
        }
        let path = g.path.as_ref()?;
        if self.healthy(&path.adjacent.device, at)
            && self
                .relay
                .get(&path.route)
                .is_some_and(|e| e.available(at.tick))
        {
            return Some(Some(path.route.clone()));
        }
        None
    }

    pub fn exit_active(&self, live: &Live, a: &Outbound) -> bool {
        if a.grant.kind != Kind::Exit {
            return true;
        }
        let r = &live.view.restrictions;
        if r.conflict {
            return false;
        }
        if a.mandatory {
            return true;
        }
        if let Some(exit) = &r.force_exit {
            return *exit == a.grant.resource;
        }
        r.exit == crate::policy::ExitControl::Choose
            && self.preferences.selected.as_ref() == Some(&a.grant.resource)
    }

    pub fn reconcile(&mut self, nets: &Networks, at: Time) -> Result<()> {
        self.session = nets.session;
        // Memberships share a device limit. During rollout use the newest signed revision.
        let bandwidth = installed_views(nets)
            .max_by_key(|live| live.rev)
            .map(|live| live.view.bandwidth)
            .unwrap_or_default();
        self.stats.rx.configure(bandwidth.rx_bps, at.tick);
        self.stats.tx.configure(bandwidth.tx_bps, at.tick);
        self.stats
            .traffic
            .retain(|network, _| nets.by_id.contains_key(network));
        for network in nets.by_id.keys() {
            self.stats.traffic.entry(network.clone()).or_default();
        }
        let mut desired = Desired::default();
        let mut subnets = installed_views(nets)
            .flat_map(|l| &l.view.outgoing)
            .map(|o| &o.grant)
            .filter(|g| g.kind == Kind::Subnet)
            .peekable();
        self.conflicts.clear();
        if self.connected && subnets.peek().is_some() {
            let connected = self.tun.local_subnets();
            for grant in subnets {
                if connected.as_ref().map_or(true, |nets| {
                    nets.iter()
                        .any(|&net| crate::mapping::overlaps(net, grant.destination))
                }) {
                    self.conflicts.insert(grant.generation.clone());
                }
            }
            self.flows
                .outgoing
                .retain(|_, s| !self.conflicts.contains(&s.path.generation));
        }
        let waiting = nets.by_id.is_empty()
            || nets
                .by_id
                .values()
                .any(|n| n.current.as_ref().is_none_or(|v| v.suspended || v.resuming));
        if waiting {
            desired.protected = self.tun.applied.protected.clone();
        }
        let mut managed_down = false;
        let mut forced = false;
        let mut selected_ready = false;
        let mut selected_allowed = false;
        let mut selected_range = self.preferences.range;
        let mut allow_fallback = !waiting;
        let mut personal_locked = false;
        for live in installed_views(nets) {
            let v = &live.view;
            let r = &v.restrictions;
            desired.protected.extend(&v.enforced);
            allow_fallback &= r.allow_fallback && live.online(at);
            personal_locked |= r.exit != crate::policy::ExitControl::Choose;
            forced |= r.conflict || r.force_exit.is_some();
            let ready = |o: &Outbound| {
                self.connected
                    && live.valid(&o.grant.limit, at)
                    && self.choose(&o.grant, at).is_some()
            };
            if r.conflict
                || r.force_exit.as_ref().is_some_and(|id| {
                    !v.outgoing
                        .iter()
                        .any(|o| o.grant.kind == Kind::Exit && o.grant.resource == *id && ready(o))
                })
            {
                managed_down = true;
            }
            for net in &v.enforced {
                if !v
                    .outgoing
                    .iter()
                    .any(|o| o.mandatory && o.grant.destination == *net && ready(o))
                {
                    managed_down = true;
                }
            }
            for o in v
                .outgoing
                .iter()
                .filter(|o| o.grant.kind == Kind::Exit && !o.mandatory && self.exit_active(live, o))
            {
                if r.force_exit.is_some() {
                    continue;
                }
                selected_allowed |= live.valid(&o.grant.limit, at);
                selected_range = Some(o.grant.destination);
                selected_ready |= ready(o);
            }
        }
        if self.preferences.selected.is_some()
            && !waiting
            && (personal_locked || (!selected_allowed && allow_fallback))
            && installed_views(nets).all(|live| live.online(at))
        {
            let cleared = ExitPref::default();
            crate::store::write_file(&self.preference_file, serde_json::to_vec(&cleared)?)?;
            self.preferences = cleared;
            selected_range = None;
            selected_ready = false;
            selected_allowed = false;
        }
        let fallback = !forced && selected_allowed && !selected_ready && allow_fallback;
        if let Some(net) = selected_range
            && !fallback
        {
            desired.protected.insert(net);
        }
        if forced || desired.protected.iter().any(|net| net.prefix_len() == 0) {
            desired.protected.insert("0.0.0.0/0".parse()?);
            desired.protected.insert("::/0".parse()?);
        }
        self.managed_down = managed_down;
        self.exit_status = match () {
            _ if forced && managed_down => "managed_unavailable",
            _ if forced => "managed",
            _ if fallback => "fallback",
            _ if selected_ready => "selected",
            _ if selected_range.is_some() => "blocked",
            _ if !desired.protected.is_empty() => "managed",
            _ => "local",
        };
        if !self.meters.is_empty() {
            let routes: HashSet<_> = nets
                .by_id
                .values()
                .filter_map(|net| net.current.as_ref())
                .flat_map(|live| &live.view.transit)
                .map(|t| &t.route)
                .collect();
            self.meters.retain(|key, _| routes.contains(key));
        }
        if !self.connected {
            self.links.clear();
            self.permits.clear();
            self.relay.clear();
            self.peers.clear();
            self.ambiguous.clear();
            self.dials.clear();
            self.symmetric.clear();
            self.reports.clear();
            self.requests.clear();
            self.local
                .socket
                .admission
                .enabled
                .store(false, Ordering::Relaxed);
            self.flows = Flows::default();
            return self.tun.apply(desired);
        }
        let mut peers = HashMap::<String, Peer>::new();
        let mut permits = HashSet::new();
        for live in installed_views(nets) {
            let view = &live.view;
            let local = &view.local;
            for (p, limit) in view.neighbors() {
                if !live.valid(limit, at) {
                    continue;
                }
                let peer = peers.entry(p.device.clone()).or_insert_with(|| p.clone());
                if let Some(endpoint) = live.observed_endpoints.get(&p.device) {
                    peer.observed = Some(*endpoint);
                }
                peer.transports
                    .retain(|t| local.transports.contains(t) && p.transports.contains(t));
            }
            desired.addresses.extend([local.ip(false), local.ip(true)]);
            for r in &view.transit {
                if !live.valid(&r.limit, at) {
                    continue;
                }
                permits.insert(r.route.clone());
            }
            for g in view
                .incoming
                .iter()
                .map(|i| &i.grant)
                .chain(view.outgoing.iter().map(|o| &o.grant))
            {
                if !live.valid(&g.limit, at) {
                    continue;
                }
                if g.kind != Kind::Device {
                    permits.insert(g.generation.clone());
                }
                if let Some(path) = &g.path {
                    permits.insert(path.route.clone());
                }
            }
            for i in &view.incoming {
                if !live.valid(&i.grant.limit, at) {
                    continue;
                }
                if i.grant.kind == Kind::Dns {
                    continue;
                }
                let v6 = i.grant.destination.addr().is_ipv6();
                let ip = i.grant.peer.ip(v6);
                desired.routes.insert(ip.into(), local.ip(v6));
            }
            for o in &view.outgoing {
                if o.grant.kind == Kind::Dns || !self.exit_active(live, o) {
                    continue;
                }
                let g = &o.grant;
                if g.kind == Kind::Exit
                    && (fallback && !o.mandatory || g.excluded.contains(&g.destination))
                {
                    continue;
                }
                if self.conflicts.contains(&g.generation) || !live.valid(&g.limit, at) {
                    continue;
                }
                desired
                    .routes
                    .insert(g.destination, local.ip(g.destination.addr().is_ipv6()));
            }
        }
        self.update_peers(peers);
        self.requests.retain(|_, pending| {
            !pending.answer.is_closed() && permits.contains(&pending.generation)
        });
        self.relay.retain(|key, _| permits.contains(key));
        self.reports.retain(|k, reports| {
            reports.retain(|_, (_, seen)| at.tick - *seen < 2400);
            permits.contains(k) && !reports.is_empty()
        });
        self.permits.retain(|key, _| permits.contains(key));
        for k in permits {
            self.permits.entry(k).or_default();
        }
        self.stats.retired += self.flows.prune(nets, at) as u64;
        self.tun.apply(desired)
    }

    pub(super) fn update_peers(&mut self, mut peers: HashMap<String, Peer>) {
        let mut endpoints = HashSet::new();
        self.ambiguous.clear();
        for addr in peers
            .values()
            .filter(|p| p.transports.contains(&Transport::Udp))
            .filter_map(|p| {
                p.endpoint.filter(|addr| {
                    !super::transport::is_lan_address(*addr)
                        && p.observed.and_then(|o| o.udp()).is_none()
                })
            })
        {
            if !endpoints.insert(addr) {
                self.ambiguous.insert(addr);
            }
        }
        if !self.ambiguous.is_empty() {
            // Preserve conflict isolation for duplicate fixed public listeners.
            // Shared private or translated addresses are routed by the IK hint.
            for peer in peers.values_mut() {
                if peer
                    .endpoint
                    .is_some_and(|addr| self.ambiguous.contains(&addr))
                {
                    peer.transports.remove(&Transport::Udp);
                }
            }
        }
        self.links.retain(|id, link| {
            !link.finished()
                && peers.get(id).is_some_and(|p| {
                    p.binding == link.peer.binding
                        && p.data_key == link.peer.data_key
                        && p.transports.contains(&link.protocol)
                })
        });
        self.dials
            .retain(|id, _| peers.contains_key(id) && peers.get(id) == self.peers.get(id));
        self.peers = peers;
        self.local.socket.admission.enabled.store(
            self.peers
                .values()
                .any(|p| p.transports.contains(&Transport::Udp)),
            Ordering::Relaxed,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::Counters;

    #[test]
    fn device_buckets_are_shared_but_samples_are_network_scoped() {
        let mut stats = Counters::default();
        for network in ["office", "lab"] {
            stats.traffic.entry(network.into()).or_default();
        }
        stats.rx.configure(Some(1024), 0);
        stats.tx.configure(Some(2048), 0);
        assert!(stats.receive("office", 16384, true, 0).is_some());
        assert!(stats.receive("lab", 1280, false, 0).is_none());
        assert!(stats.transmit("lab", 16384, 0).is_some());
        assert!(stats.transmit("office", 1280, 0).is_none());
        assert_eq!(stats.traffic["office"].relay_rx_bytes, 16384);
        assert_eq!(stats.traffic["lab"].relay_rx_bytes, 0);
        assert_eq!(stats.traffic["lab"].qos_throttled, 1);
        assert_eq!(stats.qos_throttled(), 2);
        assert!(stats.transmit("office", 2048, 1000).is_some());
        stats.rx.configure(None, 1000);
        assert!(stats.receive("lab", 1280, false, 1000).is_some());
        assert_eq!(stats.qos_throttled(), 2);
    }
}
