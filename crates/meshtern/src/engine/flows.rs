use super::packet::{Flow, Packet};
use crate::{
    lease::{Live, Networks, Time},
    policy::{Grant, Protocol},
};
use std::{collections::HashMap, sync::Arc};

const UDP_IDLE_MS: i64 = 120_000;

pub fn covers(g: &Grant, flow: Flow) -> bool {
    g.destination.contains(&flow.dst)
        && !g.excluded.iter().any(|n| n.contains(&flow.dst))
        && g.services
            .iter()
            .any(|s| s.includes(flow.protocol, flow.port))
}

pub fn service_deadline<'a>(
    live: &Live,
    grants: impl Iterator<Item = &'a Grant>,
    grant: &Grant,
    f: Flow,
    at: Time,
) -> Option<i64> {
    // A broader or duplicate grant cannot downgrade the deadline of a stricter service.
    if !covers(grant, f) {
        return None;
    }
    let mut deadline = live.deadline(&grant.limit, at)?;
    for g in grants.filter(|g| {
        g.resource == grant.resource
            && g.peer.device == grant.peer.device
            && g.peer.membership == grant.peer.membership
            && covers(g, f)
    }) {
        if g.limit.end.is_some_and(|end| end <= live.server_time(at)) {
            continue;
        }
        deadline = deadline.min(live.deadline(&g.limit, at)?);
    }
    Some(deadline)
}

#[derive(Clone)]
pub struct Path {
    pub network: String,
    pub generation: String,
    pub peer: String,
    pub membership: String,
    pub binding: u64,
    pub route: Option<String>,
}

impl Path {
    fn same_peer(&self, g: &Grant) -> bool {
        g.peer.device == self.peer
            && g.peer.membership == self.membership
            && g.peer.binding == self.binding
    }

    pub fn matches(&self, g: &Grant) -> bool {
        self.matches_grant(g, &self.generation, self.route.as_deref())
    }

    pub(super) fn matches_grant(&self, g: &Grant, generation: &str, route: Option<&str>) -> bool {
        g.generation == generation && self.same_peer(g) && g.allows_route(route)
    }
}

pub struct Session {
    #[cfg(target_os = "linux")]
    pub(super) router: Option<std::sync::Weak<super::router::Permit>>,
    #[cfg(target_os = "linux")]
    pub(super) router_udp_port: Option<u16>,
    #[cfg(feature = "wireguard")]
    pub wireguard: Option<String>,
    #[cfg(windows)]
    pub(super) proxy: Option<super::proxy::Proxy>,
    pub original: Flow,
    pub socket_source: std::net::IpAddr,
    pub path: Path,
    pub id: u64,
    pub permit: Arc<()>,
    pub used: i64,
    view_seq: u64,
    alternatives: Vec<(String, Option<String>)>,
}

impl Session {
    pub fn new(original: Flow, path: Path, id: u64, tick: i64) -> Self {
        Self {
            original,
            #[cfg(target_os = "linux")]
            router: None,
            #[cfg(target_os = "linux")]
            router_udp_port: None,
            #[cfg(feature = "wireguard")]
            wireguard: None,
            #[cfg(windows)]
            proxy: None,
            socket_source: original.src,
            path,
            id,
            permit: Arc::new(()),
            used: tick,
            view_seq: 0,
            alternatives: Vec::new(),
        }
    }

    pub fn switch_route(&mut self, route: Option<String>) {
        if self.path.route != route {
            self.path.route = route;
            self.permit = Arc::new(());
        }
    }

    // Only a generation already covering this TCP flow may carry it across a withdrawal.
    // A grant created after revocation must require a fresh SYN.
    pub fn remember<'a>(
        &mut self,
        live: &Live,
        grants: impl Iterator<Item = &'a Grant>,
        selected: &Grant,
        at: Time,
    ) {
        self.view_seq = live.seq;
        if self.original.protocol != Protocol::Tcp {
            return;
        }
        self.alternatives.clear();
        for g in grants {
            if g.generation == selected.generation
                || g.resource != selected.resource
                || !self.path.same_peer(g)
                || !covers(g, self.original)
                || !live.valid(&g.limit, at)
            {
                continue;
            }
            let route = g
                .path
                .as_ref()
                .filter(|p| p.required || self.path.route.is_some())
                .map(|p| p.route.clone());
            self.alternatives.push((g.generation.clone(), route));
        }
    }

    fn grant<'a>(
        &mut self,
        live: &Live,
        grants: impl Iterator<Item = &'a Grant> + Clone,
        at: Time,
    ) -> Option<(&'a Grant, i64)> {
        if let Some(g) = grants
            .clone()
            .find(|g| self.path.generation == g.generation && self.path.same_peer(g))
            && let Some(end) = service_deadline(live, grants.clone(), g, self.original, at)
        {
            if !g.allows_route(self.path.route.as_deref()) {
                // Retire queued packets now. The sender checks health before using this path.
                self.switch_route(g.path.as_ref().map(|p| p.route.clone()));
            }
            if self.view_seq != live.seq {
                self.remember(live, grants, g, at);
            }
            return Some((g, end));
        }
        let (g, end, route) = self.alternatives.iter().find_map(|(generation, route)| {
            let g = grants
                .clone()
                .find(|g| self.path.matches_grant(g, generation, route.as_deref()))?;
            let end = service_deadline(live, grants.clone(), g, self.original, at)?;
            Some((g, end, route))
        })?;
        self.path.generation.clone_from(&g.generation);
        self.path.route.clone_from(route);
        self.permit = Arc::new(());
        self.remember(live, grants, g, at);
        Some((g, end))
    }

    pub fn authorized<'a>(
        &mut self,
        networks: &'a Networks,
        incoming: bool,
        at: Time,
    ) -> Option<(&'a Grant, i64)> {
        let idle = match self.original.protocol {
            Protocol::Tcp => 7_200_000,
            Protocol::Udp => UDP_IDLE_MS,
            _ => 15_000,
        };
        if at.tick - self.used >= idle {
            return None;
        }
        let live = networks.by_id.get(&self.path.network)?.current.as_ref()?;
        if incoming {
            let (grant, end) = self.grant(live, live.view.incoming.iter().map(|r| &r.grant), at)?;
            #[cfg(target_os = "linux")]
            if let Some(router) = &self.router {
                let cutoff = router.upgrade()?.deadline(live, self.original, at)?;
                return Some((grant, end.min(cutoff)));
            }
            return Some((grant, end));
        }
        #[cfg(feature = "wireguard")]
        if let Some(device) = self.wireguard.as_deref() {
            let peer = live
                .view
                .wireguard_peers
                .iter()
                .find(|p| p.device == device && self.original.src == p.address)?;
            let routes = live
                .view
                .wireguard_routes
                .iter()
                .filter(|g| peer.outgoing.iter().any(|o| o.generation == g.generation));
            return self.grant(live, routes, at);
        }
        self.grant(live, live.view.outgoing.iter().map(|r| &r.grant), at)
    }

    pub fn starts(packet: &Packet) -> bool {
        packet.flow.protocol == Protocol::Udp || packet.opening
    }

    pub fn restore_destination(&self, packet: &mut Packet) -> Option<()> {
        if self.socket_source != packet.flow.dst {
            packet.translate(packet.flow.src, self.socket_source)?;
        }
        Some(())
    }
}

#[derive(Default)]
pub struct Flows {
    pub outgoing: HashMap<Flow, Session>,
    pub replies: HashMap<Flow, Session>,
    #[cfg(target_os = "linux")]
    router_udp: HashMap<Flow, Flow>,
    retired_udp: HashMap<Flow, i64>,
}

impl Flows {
    // A wildcard UDP listener can reply from the virtual IP even for a LAN
    // request. Reserve both reply tuples, separating simultaneous destinations.
    #[cfg(target_os = "linux")]
    pub(super) fn bind_router_udp(
        &mut self,
        reply: Flow,
        local: std::net::IpAddr,
        tick: i64,
    ) -> Option<u16> {
        use rand::Rng;
        let fallback = (0..32).map(|_| rand::thread_rng().gen_range(49152..=u16::MAX));
        for port in std::iter::once(reply.port).chain(fallback) {
            let keys = [
                Flow { port, ..reply },
                Flow {
                    src: local,
                    port,
                    ..reply
                },
            ];
            if keys.iter().any(|key| {
                self.router_udp.contains_key(key)
                    || self.outgoing.contains_key(key)
                    || self.replies.contains_key(key)
                    || self.protected(key, tick)
            }) {
                continue;
            }
            for key in keys {
                self.router_udp.insert(key, reply);
            }
            return Some(port);
        }
        None
    }

    #[cfg(target_os = "linux")]
    pub(super) fn router_reply(&self, flow: Flow) -> Option<Flow> {
        if flow.protocol != Protocol::Udp || self.router_udp.is_empty() {
            return Some(flow);
        }
        if let Some(reply) = self.router_udp.get(&flow) {
            let session = self.replies.get(reply)?;
            return (session.router_udp_port == Some(flow.port)).then_some(*reply);
        }
        // An expired alias must not fall through to a different remapped socket.
        if self
            .replies
            .get(&flow)
            .is_some_and(|s| s.router_udp_port.is_some())
        {
            return None;
        }
        Some(flow)
    }

    pub fn protect_reply(&mut self, flow: Flow, tick: i64) {
        if flow.protocol == Protocol::Udp {
            self.retired_udp.insert(flow, tick + UDP_IDLE_MS);
        }
    }

    pub fn protected(&self, flow: &Flow, tick: i64) -> bool {
        self.retired_udp
            .get(flow)
            .is_some_and(|until| tick < *until)
    }

    pub fn prune(&mut self, networks: &Networks, at: Time) -> usize {
        let count = self.outgoing.len() + self.replies.len();
        self.outgoing
            .retain(|_, s| s.authorized(networks, false, at).is_some());
        self.retired_udp.retain(|_, until| at.tick < *until);
        self.replies.retain(|flow, s| {
            if s.authorized(networks, true, at).is_some() {
                return true;
            }
            if flow.protocol == Protocol::Udp {
                self.retired_udp.insert(*flow, at.tick + UDP_IDLE_MS);
            }
            false
        });
        #[cfg(target_os = "linux")]
        self.router_udp.retain(|key, reply| {
            if self
                .replies
                .get(reply)
                .is_some_and(|s| s.router_udp_port == Some(key.port))
            {
                return true;
            }
            self.retired_udp.insert(*key, at.tick + UDP_IDLE_MS);
            false
        });
        count - self.outgoing.len() - self.replies.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::routes::Desired;
    use etherparse::PacketBuilder;

    #[test]
    fn windows_multihoming_uses_the_route_identity_and_restores_socket_replies() {
        let socket = [100, 72, 0, 1];
        let network = [100, 80, 0, 1];
        let site = [10, 201, 0, 10];
        let routes = Desired {
            addresses: [socket.into(), network.into()].into(),
            routes: [
                ("0.0.0.0/1".parse().unwrap(), socket.into()),
                ("10.201.0.0/24".parse().unwrap(), network.into()),
            ]
            .into(),
            ..Default::default()
        };
        let make = |src, dst, sport, port| {
            let mut bytes = Vec::new();
            PacketBuilder::ipv4(src, dst, 64)
                .udp(sport, port)
                .write(&mut bytes, b"data")
                .unwrap();
            Packet::parse(bytes).unwrap()
        };
        let mut request = make(socket, site, 58000, 53);
        let src = routes
            .windows_source(request.flow.src, request.flow.dst)
            .unwrap();
        assert!(
            routes
                .windows_source([10, 0, 0, 2].into(), site.into())
                .is_none()
        );
        request.translate(src, request.flow.dst).unwrap();
        assert_eq!(request.bytes, make(network, site, 58000, 53).bytes);
        let path = Path {
            network: "second".into(),
            generation: "rule".into(),
            peer: "router".into(),
            membership: "member".into(),
            binding: 1,
            route: None,
        };
        let mut session = Session::new(request.flow, path, 1, 0);
        session.socket_source = socket.into();
        let mut reply = make(site, network, 53, 58000);
        session.restore_destination(&mut reply).unwrap();
        assert_eq!(reply.bytes, make(site, socket, 53, 58000).bytes);
    }
}
