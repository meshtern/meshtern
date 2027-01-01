use super::{Node, live_views};
use crate::{
    engine::{
        flows::{Path, Session, covers, service_deadline},
        packet::{Flow, Packet},
        transport::{Business, Incoming, Kind as Frame},
    },
    lease::{Live, Networks, Time},
    policy::{Balance, Grant, Kind},
};
use prost::Message;
use std::hash::{DefaultHasher, Hash, Hasher};

impl Node {
    fn select<'a>(
        &self,
        nets: &'a Networks,
        flow: Flow,
        at: Time,
    ) -> Option<(&'a Live, &'a Grant, Path, i64)> {
        let mut options = Vec::new();
        let mut priority = (0, false, 0);
        for live in live_views(nets) {
            let view = &live.view;
            for o in &view.outgoing {
                let g = &o.grant;
                if g.kind == Kind::Dns
                    || !g.destination.contains(&flow.dst)
                    || !self.exit_active(live, o)
                {
                    continue;
                }
                let class = match g.kind {
                    Kind::Exit if o.mandatory => 2,
                    Kind::Exit => 1,
                    _ => 3,
                };
                // A more specific forwarding-only grant cannot carry the
                // required relay's permission to enter the gateway itself.
                let rank = (
                    class,
                    o.include_gateway && !g.allows_route(None),
                    g.destination.prefix_len(),
                );
                if rank < priority {
                    continue;
                }
                if flow.src != view.local.ip(flow.dst.is_ipv6()) {
                    continue;
                }
                let Some(end) =
                    service_deadline(live, view.outgoing.iter().map(|o| &o.grant), g, flow, at)
                else {
                    continue;
                };
                let Some(route) = self.choose_for(g, Some(flow), at) else {
                    continue;
                };
                if rank > priority {
                    options.clear();
                    priority = rank;
                }
                let path = Path {
                    network: view.local.network.clone(),
                    generation: g.generation.clone(),
                    peer: g.peer.device.clone(),
                    binding: g.peer.binding,
                    membership: g.peer.membership.clone(),
                    route,
                };
                options.push((live, o, path, end));
            }
        }
        let balance = options.first()?.1.balance;
        let mut hash = DefaultHasher::new();
        match balance {
            Balance::Primary => {}
            Balance::ClientTarget => (flow.src, flow.dst).hash(&mut hash),
            Balance::Connection => flow.hash(&mut hash),
        }
        let idx = match balance {
            Balance::Primary => 0,
            _ => hash.finish() as usize % options.len(),
        };
        let (live, option, path, end) = options.swap_remove(idx);
        Some((live, &option.grant, path, end))
    }

    pub(in crate::engine) fn transmit(
        &mut self,
        g: &Grant,
        session: &Session,
        packet: Packet,
        reply: bool,
        end: i64,
        at: Time,
    ) -> Option<()> {
        let size = packet.bytes.len() as u64;
        let network = &session.path.network;
        self.stats.transmit(network, size, at.tick)?;
        #[cfg(all(feature = "lab", debug_assertions))]
        self.local.observer.outbound.inspect(&packet.bytes);
        let business = Business {
            generation: g.generation.clone(),
            packet: packet.bytes,
            reply,
            flow: session.id,
            ..Default::default()
        };
        self.send_business(
            g,
            session.path.route.as_deref(),
            business,
            &session.permit,
            end,
            at,
        )?;
        if session.path.route.is_some() {
            self.stats.traffic.get_mut(network).unwrap().relay_tx_bytes += size;
        }
        Some(())
    }

    fn send_reply(
        &mut self,
        g: &Grant,
        session: &mut Session,
        packet: Packet,
        end: i64,
        at: Time,
    ) -> Option<()> {
        let healthy = match session.path.route.as_deref() {
            None => self.healthy(&g.peer.device, at),
            Some(route) => self.healthy_relays(g, at).any(|(id, _)| id == route),
        };
        if !healthy {
            session.switch_route(self.path(g, at)?);
        }
        self.transmit(g, session, packet, true, end, at)
    }

    pub fn outbound(&mut self, nets: &Networks, mut packet: Packet, at: Time) -> Option<()> {
        #[cfg(feature = "wireguard")]
        if self
            .flows
            .outgoing
            .get(&packet.flow)
            .is_some_and(|s| s.wireguard.is_some())
        {
            return None;
        }
        let socket_source = packet.flow.src;
        if cfg!(windows) && !self.flows.replies.contains_key(&packet.flow) {
            if self.flows.protected(&packet.flow, at.tick) {
                return None;
            }
            let src = self
                .tun
                .applied()
                .windows_source(socket_source, packet.flow.dst)?;
            if src != socket_source {
                packet.translate(src, packet.flow.dst)?;
                if self.flows.replies.contains_key(&packet.flow) {
                    return None;
                }
            }
        }
        #[cfg(target_os = "linux")]
        let f = self.flows.router_reply(packet.flow)?;
        #[cfg(not(target_os = "linux"))]
        let f = packet.flow;
        if self
            .flows
            .outgoing
            .get(&f)
            .is_some_and(|s| s.socket_source != socket_source)
        {
            return None;
        }
        if let Some(session) = self
            .flows
            .replies
            .get(&f)
            .or_else(|| self.flows.outgoing.get(&f))
            && nets
                .by_id
                .get(&session.path.network)?
                .current
                .as_ref()?
                .resuming
        {
            return None;
        }
        if let Some(mut session) = self.flows.replies.remove(&f) {
            self.flows.protect_reply(f, at.tick);
            if packet.opening {
                return None;
            }
            let (g, end) = session.authorized(nets, true, at)?;
            packet.translate_flow(session.original.reverse())?;
            session.used = at.tick;
            #[cfg(feature = "wireguard")]
            if g.peer.wireguard {
                let sent =
                    self.wireguard
                        .as_ref()?
                        .reply(nets, &g.peer.device, &g.generation, packet, at);
                self.flows.replies.insert(f, session);
                return sent;
            }
            let sent = self.send_reply(g, &mut session, packet, end, at);
            self.flows.replies.insert(f, session);
            return sent;
        }
        if self.flows.protected(&f, at.tick) {
            return None;
        }
        if let Some(mut s) = self.flows.outgoing.remove(&f)
            && let Some((g, end)) = s.authorized(nets, false, at)
        {
            // A datagram or SYN may have used a regular grant while the
            // higher-priority relay was connecting. Do not pin that choice.
            let reselect = matches!(g.kind, Kind::Device | Kind::Subnet)
                && Session::starts(&packet)
                && self.preferred_relay(nets.by_id[&s.path.network].current.as_ref()?, g, f, at);
            if !reselect && let Some(route) = self.choose_for(g, Some(f), at) {
                s.switch_route(route);
                s.used = at.tick;
                let sent = self.transmit(g, &s, packet, false, end, at);
                self.flows.outgoing.insert(f, s);
                return sent;
            }
            if !Session::starts(&packet) {
                self.flows.outgoing.insert(f, s);
                return None;
            }
        }
        if !Session::starts(&packet) {
            return None;
        }
        let (live, g, path, end) = self.select(nets, f, at)?;
        let mut s = Session::new(f, path, rand::random(), at.tick);
        s.remember(live, live.view.outgoing.iter().map(|o| &o.grant), g, at);
        s.socket_source = socket_source;
        self.transmit(g, &s, packet, false, end, at)?;
        self.flows.outgoing.insert(f, s);
        Some(())
    }

    fn preferred_relay(&self, live: &Live, current: &Grant, flow: Flow, at: Time) -> bool {
        live.view
            .outgoing
            .iter()
            .take_while(|o| o.grant.generation != current.generation)
            .any(|o| {
                let g = &o.grant;
                (current.kind == Kind::Device || o.include_gateway)
                    && g.resource == current.resource
                    && g.peer.membership == current.peer.membership
                    && !g.allows_route(None)
                    && covers(g, flow)
                    && live.valid(&g.limit, at)
                    && self.choose_for(g, Some(flow), at).is_some()
            })
    }

    pub(in crate::engine) fn deliver(
        &mut self,
        nets: &Networks,
        remote: &str,
        route: Option<&str>,
        body: Business,
        at: Time,
    ) -> Option<()> {
        if !body.dns.is_empty() {
            return self.receive_dns(nets, remote, route, body, at);
        }
        if let Some(ready) = body.forwarding {
            if !body.reply || !body.packet.is_empty() {
                return None;
            }
            let valid = live_views(nets).any(|live| {
                live.view.transport_grants().any(|g| {
                    g.kind != Kind::Device
                        && g.generation == body.generation
                        && g.peer.device == remote
                        && live.valid(&g.limit, at)
                        && g.allows_route(route)
                })
            });
            if !valid {
                return None;
            }
            self.reports
                .entry(body.generation)
                .or_default()
                .insert(remote.to_string(), (ready, at.tick));
            return Some(());
        }
        let mut packet = Packet::parse(body.packet)?;
        let f = packet.flow;
        if body.reply {
            if packet.opening {
                return None;
            }
            let s = self.flows.outgoing.get_mut(&f.reverse())?;
            if s.id != body.flow
                || s.path.peer != remote
                || nets.by_id.get(&s.path.network)?.current.as_ref()?.resuming
            {
                return None;
            }
            let (g, _) = s.authorized(nets, false, at)?;
            if !s.path.matches_grant(g, &body.generation, route) {
                return None;
            }
            self.stats.receive(
                &s.path.network,
                packet.bytes.len() as u64,
                route.is_some(),
                at.tick,
            )?;
            s.restore_destination(&mut packet)?;
            s.used = at.tick;
            #[cfg(feature = "wireguard")]
            let device = s.wireguard.clone();
            if packet.reset {
                self.flows.outgoing.remove(&f.reverse());
            }
            #[cfg(feature = "wireguard")]
            if let Some(device) = device {
                return self
                    .wireguard
                    .as_ref()?
                    .reply(nets, &device, &body.generation, packet, at);
            }
        }
        if !body.reply {
            let (live, entry) = live_views(nets).find_map(|l| {
                l.view
                    .incoming
                    .iter()
                    .find(|i| {
                        let g = &i.grant;
                        g.generation == body.generation
                            && g.peer.device == remote
                            && g.peer.ip(f.src.is_ipv6()) == f.src
                            && covers(g, f)
                            && g.allows_route(route)
                    })
                    .map(|i| (l, i))
            })?;
            let grant = &entry.grant;
            service_deadline(
                live,
                live.view.incoming.iter().map(|i| &i.grant),
                grant,
                f,
                at,
            )?;
            if !self.forwarding(grant, at) {
                return None;
            }
            let mut target = f.mapped(entry.backend)?;
            if grant.kind == Kind::Device {
                target.dst = live.view.local.ip(f.dst.is_ipv6())
            }
            if grant.kind == Kind::Dns {
                return None;
            }
            #[cfg(target_os = "linux")]
            let router = match grant.kind {
                Kind::Device
                    if entry.router_access.is_some()
                        || self.router.as_ref().is_some_and(|r| r.manages(target)) =>
                {
                    Some(self.router.as_ref()?.authorize(live, entry, f, at)?)
                }
                Kind::Subnet | Kind::Exit if !self.destinations.allows(grant.kind, target.dst) => {
                    if grant.kind != Kind::Subnet || target != f {
                        return None;
                    }
                    Some(self.router.as_ref()?.authorize(live, entry, f, at)?)
                }
                _ => None,
            };
            #[cfg(windows)]
            let physical = match grant.kind {
                Kind::Subnet => Some(self.destinations.interface(target.dst)?),
                _ => None,
            };
            packet.translate(target.src, target.dst)?;
            let reverse = target.reverse();
            let existing = self.flows.replies.get_mut(&reverse);
            if existing
                .as_ref()
                .is_some_and(|s| s.path.membership != grant.peer.membership)
            {
                return None;
            }
            let same = existing.is_some_and(|s| {
                #[cfg(target_os = "linux")]
                if s.router.is_some() != router.is_some() {
                    return false;
                }
                s.id == body.flow
                    && s.path.peer == remote
                    && s.authorized(nets, true, at).is_some()
                    && s.path.generation == body.generation
            });
            if !same && !Session::starts(&packet) {
                return None;
            }
            self.stats.receive(
                &live.view.local.network,
                packet.bytes.len() as u64,
                route.is_some(),
                at.tick,
            )?;
            if !same {
                let path = Path {
                    network: live.view.local.network.clone(),
                    generation: body.generation,
                    peer: remote.into(),
                    membership: grant.peer.membership.clone(),
                    binding: grant.peer.binding,
                    route: route.map(str::to_owned),
                };
                let mut session = Session::new(f, path, body.flow, at.tick);
                #[cfg(target_os = "linux")]
                {
                    session.router = router;
                    if session.router.is_some() && f.protocol == crate::policy::Protocol::Udp {
                        session.router_udp_port = Some(self.flows.bind_router_udp(
                            reverse,
                            live.view.local.ip(false),
                            at.tick,
                        )?);
                    }
                }
                session.remember(live, live.view.incoming.iter().map(|i| &i.grant), grant, at);
                #[cfg(windows)]
                if let Some(index) = physical {
                    session.proxy = Some(crate::engine::proxy::Proxy::start(
                        target,
                        index,
                        self.proxy_replies.clone(),
                    )?);
                }
                self.flows.replies.insert(reverse, session);
            }
            let mut retired;
            let session = match packet.reset {
                true => {
                    retired = self.flows.replies.remove(&reverse)?;
                    &mut retired
                }
                false => self.flows.replies.get_mut(&reverse)?,
            };
            if session.path.route.as_deref() != route {
                session.switch_route(route.map(str::to_owned));
            }
            session.used = at.tick;
            #[cfg(target_os = "linux")]
            if let Some(sport) = session.router_udp_port {
                packet.translate_flow(Flow {
                    sport,
                    ..packet.flow
                })?;
            }
            #[cfg(windows)]
            if grant.kind == Kind::Subnet {
                session.proxy.as_ref()?.send(packet.bytes)?;
                self.stats.delivered += 1;
                return Some(());
            }
        }
        #[cfg(all(feature = "lab", debug_assertions))]
        self.local.observer.inbound.inspect(&packet.bytes);
        #[cfg(all(test, feature = "center", feature = "wireguard", unix))]
        if let Some(sink) = &self.tun_sink {
            return sink.try_send(packet.bytes).ok();
        }
        let sent = self
            .tun
            .dev
            .borrow()
            .as_ref()?
            .try_send(&packet.bytes)
            .ok()?;
        if sent != packet.bytes.len() {
            self.stats.queue_drops += 1;
            return None;
        }
        self.stats.delivered += 1;
        Some(())
    }

    pub fn incoming(&mut self, nets: &Networks, msg: Incoming, at: Time) -> Option<()> {
        let link = self.links.get(&msg.peer)?;
        if link.serial != msg.serial {
            return None;
        }
        let hop = msg.hop;
        let kind = Frame::try_from(hop.kind).ok()?;
        if kind == Frame::Direct {
            if !hop.route.is_empty() {
                return None;
            }
            return self.deliver(
                nets,
                &msg.peer,
                None,
                Business::decode(&hop.payload[..]).ok()?,
                at,
            );
        }
        for live in live_views(nets) {
            if let Some(transit) = live.view.transit.iter().find(|t| t.route == hop.route) {
                let end = live.deadline(&transit.limit, at)?;
                let (sender, next) = match hop.reverse {
                    false => (&transit.previous, &transit.next),
                    true => (&transit.next, &transit.previous),
                };
                if sender.device != msg.peer {
                    self.stats.rejected_hops += 1;
                    return None;
                }
                let network = &live.view.local.network;
                let size = hop.encoded_len() as u64;
                let meter = self.meters.entry(hop.route.clone()).or_default();
                if size > transit.quota_bytes.saturating_sub(meter.bytes) {
                    self.stats.rejected_hops += 1;
                    return None;
                }
                if kind == Frame::Sealed {
                    self.stats.receive(network, size, true, at.tick)?;
                }
                if !meter.admit(transit.bytes_per_second, size, at.tick) {
                    self.stats.traffic.get_mut(network).unwrap().qos_throttled += 1;
                    self.stats.rejected_hops += 1;
                    return None;
                }
                if kind == Frame::Sealed {
                    self.stats.transmit(network, size, at.tick)?;
                }
                meter.bytes += size;
                #[cfg(all(feature = "lab", debug_assertions))]
                self.local.observer.transit.inspect(&hop.payload);
                self.send_hop(&next.device, hop, end)?;
                if kind == Frame::Sealed {
                    self.stats.traffic.get_mut(network).unwrap().relay_tx_bytes += size;
                }
                self.stats.relayed += 1;
                return Some(());
            }
            let matches = |g: &Grant| {
                g.relay_paths()
                    .any(|p| p.route == hop.route && p.adjacent.device == msg.peer)
            };
            let grant = match hop.reverse {
                true => live
                    .view
                    .transport_grants()
                    .find(|g| matches(g))
                    .map(|g| (g, false)),
                false => {
                    let Some(entry) = live.view.incoming.iter().find(|i| matches(&i.grant)) else {
                        continue;
                    };
                    let managed = entry.router_access.is_some() && !entry.grant.allows_route(None);
                    // Older clients cannot distinguish an empty service list from a usable route.
                    #[cfg(target_os = "linux")]
                    if kind == Frame::Open
                        && managed
                        && self
                            .router
                            .as_ref()?
                            .relay_services(&entry.grant, live.view.local.address, at)
                            .is_empty()
                    {
                        return None;
                    }
                    Some((&entry.grant, managed))
                }
            };
            let Some((g, managed)) = grant else {
                continue;
            };
            let end = live.deadline(&g.limit, at)?;
            let e = self.relay.entry(hop.route.clone()).or_default();
            match kind {
                Frame::Open if !hop.reverse => {
                    let response = e.accept(&hop, &self.local.private, &g.peer, at.tick).ok()?;
                    self.send_hop(&msg.peer, response, end);
                }
                Frame::Accept if hop.reverse => {
                    e.finish(&hop, at.tick).ok()?;
                    if g.kind == Kind::Device && !g.allows_route(None) {
                        let probe = e.probe(&hop.route, at.tick).ok()?;
                        self.send_hop(&msg.peer, probe, end);
                    }
                }
                Frame::Sealed => {
                    let business = e.open_for(&hop, g, at.tick).ok()?;
                    if !business.packet.is_empty()
                        || business.forwarding.is_some()
                        || !business.dns.is_empty()
                    {
                        if business.generation != g.generation {
                            return None;
                        }
                        return self.deliver(nets, &g.peer.device, Some(&hop.route), business, at);
                    }
                    if !business.reply {
                        let report = match managed {
                            #[cfg(target_os = "linux")]
                            true => Business {
                                generation: g.generation.clone(),
                                router_services: self.router.as_ref()?.relay_services(
                                    g,
                                    live.view.local.address,
                                    at,
                                ),
                                ..Default::default()
                            },
                            _ => Business::default(),
                        };
                        let response = e
                            .seal(
                                &hop.route,
                                &Business {
                                    reply: true,
                                    flow: business.flow,
                                    ..report
                                },
                                at.tick,
                            )
                            .ok()?;
                        self.send_hop(&msg.peer, response, end);
                    }
                }
                _ => return None,
            }
            return Some(());
        }
        None
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn responder_push_fails_over_without_a_new_request_and_allows_in_flight_replies()
-> anyhow::Result<()> {
    use crate::{
        engine::{
            relay::EndToEnd,
            streams::tests::{endpoint, linked_relay},
        },
        policy::{Limit, RelayPath},
    };
    use std::time::Duration;
    use tokio::time::timeout;

    crate::client::configure_tls();
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
        .cert
        .pem();
    let (client, source) = endpoint("client", &ca).await?;
    let (server, mut target) = endpoint("server", &ca).await?;
    target.address = [100, 64, 0, 2].into();
    let (shared, _relay, mut received) = timeout(
        Duration::from_secs(3),
        linked_relay(server, target.clone(), &ca),
    )
    .await??;
    let at = Time::sample();
    let mut bytes = Vec::new();
    etherparse::PacketBuilder::ipv4(target.address.octets(), source.address.octets(), 64)
        .tcp(443, 50000, 1, 4096)
        .ack(2)
        .write(&mut bytes, b"push")?;
    let packet = Packet::parse(bytes.clone()).unwrap();
    let handshake = |route, tick| -> anyhow::Result<_> {
        let mut initiator = EndToEnd::default();
        let mut responder = EndToEnd::default();
        let open = initiator
            .poll(route, &client.private, &target, tick)?
            .unwrap();
        let accept = responder.accept(&open, &shared.node.lock().local.private, &source, tick)?;
        initiator.finish(&accept, tick)?;
        Ok((initiator, responder))
    };
    let (_, primary) = handshake("primary", at.tick - 3200)?;
    let (mut initiator, backup) = handshake("backup", at.tick)?;
    let mut session = Session::new(
        packet.flow.reverse(),
        Path {
            network: "net".into(),
            generation: "read".into(),
            peer: source.device.clone(),
            membership: source.membership.clone(),
            binding: source.binding,
            route: Some("primary".into()),
        },
        42,
        at.tick,
    );
    let grant = {
        let mut node = shared.node.lock();
        let relay = |route: &str| RelayPath {
            name: None,
            route: route.into(),
            adjacent: node.peers["relay"].clone(),
            required: true,
        };
        let grant = Grant {
            generation: "read".into(),
            resource: "server".into(),
            kind: Kind::Device,
            destination: target.ip(false).into(),
            services: Default::default(),
            limit: Limit {
                grade: Default::default(),
                seconds: 300,
                grace: 0,
                end: None,
            },
            peer: source,
            path: Some(relay("primary")),
            candidates: vec![relay("backup")],
            excluded: Default::default(),
        };
        node.stats.traffic.entry("net".into()).or_default();
        node.relay.insert("primary".into(), primary);
        assert!(
            node.send_reply(&grant, &mut session, packet.clone(), at.tick + 3000, at)
                .is_none()
        );
        node.relay.insert("backup".into(), backup);
        node.send_reply(&grant, &mut session, packet, at.tick + 3000, at)
            .unwrap();
        grant
    };
    let hop = timeout(Duration::from_secs(2), received.recv())
        .await?
        .unwrap()
        .hop;
    assert_eq!(hop.route, "backup");
    let reply = initiator.open(&hop, at.tick)?;
    assert!(reply.reply);
    assert_eq!(reply.flow, session.id);
    assert_eq!(reply.packet, bytes);
    assert_eq!(session.path.route.as_deref(), Some("backup"));
    let accepts = |route| session.path.matches_grant(&grant, &reply.generation, route);
    assert!(accepts(Some("primary")));
    assert!(accepts(Some("backup")));
    assert!(!accepts(Some("withdrawn")));
    assert!(!accepts(None));
    assert!(!session.path.matches_grant(&grant, "old", Some("primary")));
    Ok(())
}
