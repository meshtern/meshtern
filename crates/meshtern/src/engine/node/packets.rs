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
        let mut priority = 0;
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
                let rank = match g.kind {
                    Kind::Exit if o.mandatory => 2,
                    Kind::Exit => 1,
                    _ => 3,
                } * 256
                    + u16::from(g.destination.prefix_len());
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
                let Some(route) = self.choose(g, at) else {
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

    fn transmit(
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

    pub fn outbound(&mut self, nets: &Networks, mut packet: Packet, at: Time) -> Option<()> {
        let socket_source = packet.flow.src;
        if cfg!(windows) && !self.flows.replies.contains_key(&packet.flow) {
            if self.flows.protected(&packet.flow, at.tick) {
                return None;
            }
            let src = self
                .tun
                .applied
                .windows_source(socket_source, packet.flow.dst)?;
            if src != socket_source {
                packet.translate(src, packet.flow.dst)?;
                if self.flows.replies.contains_key(&packet.flow) {
                    return None;
                }
            }
        }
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
            packet.translate(session.original.dst, session.original.src)?;
            session.used = at.tick;
            // The replacement relay may still be handshaking when the peer replies first.
            let sent = self.transmit(g, &session, packet, true, end, at);
            self.flows.replies.insert(f, session);
            return sent;
        }
        if self.flows.protected(&f, at.tick) {
            return None;
        }
        if let Some(mut s) = self.flows.outgoing.remove(&f)
            && let Some((g, end)) = s.authorized(nets, false, at)
        {
            let up = match &s.path.route {
                None => self.healthy(&s.path.peer, at),
                Some(r) => self.relay.get(r).is_some_and(|e| e.available(at.tick)),
            };
            if up && self.ready(g, at) {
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

    fn deliver(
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
                live.view.outgoing.iter().any(|entry| {
                    let g = &entry.grant;
                    g.kind != Kind::Device
                        && g.generation == body.generation
                        && g.peer.device == remote
                        && live.valid(&g.limit, at)
                        && match route {
                            Some(r) => g.path.as_ref().is_some_and(|p| p.route == r),
                            None => g.path.as_ref().is_none_or(|p| !p.required),
                        }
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
                || s.authorized(nets, false, at).is_none()
                || s.path.generation != body.generation
                || s.path.route.as_deref() != route
            {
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
                            && match route {
                                Some(r) => g.path.as_ref().is_some_and(|p| p.route == r),
                                None => g.path.as_ref().is_none_or(|p| !p.required),
                            }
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
            if matches!(grant.kind, Kind::Subnet | Kind::Exit)
                && !self.destinations.allows(grant.kind, target.dst)
            {
                return None;
            }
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
                s.id == body.flow
                    && s.path.peer == remote
                    && s.authorized(nets, true, at).is_some()
                    && s.path.generation == body.generation
                    && s.path.route.as_deref() == route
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
            let session = self.flows.replies.get_mut(&reverse)?;
            session.used = at.tick;
            #[cfg(windows)]
            if grant.kind == Kind::Subnet {
                session.proxy.as_ref()?.send(packet.bytes)?;
                self.stats.delivered += 1;
                return Some(());
            }
        }
        #[cfg(all(feature = "lab", debug_assertions))]
        self.local.observer.inbound.inspect(&packet.bytes);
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
        if packet.reset {
            match body.reply {
                true => self.flows.outgoing.remove(&f.reverse()),
                false => self.flows.replies.remove(&packet.flow.reverse()),
            };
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
            let grants = match hop.reverse {
                true => live
                    .view
                    .outgoing
                    .iter()
                    .map(|o| &o.grant)
                    .collect::<Vec<_>>(),
                false => live.view.incoming.iter().map(|i| &i.grant).collect(),
            };
            let Some(g) = grants.into_iter().find(|g| {
                g.path
                    .as_ref()
                    .is_some_and(|p| p.route == hop.route && p.adjacent.device == msg.peer)
            }) else {
                continue;
            };
            let end = live.deadline(&g.limit, at)?;
            let e = self.relay.entry(hop.route.clone()).or_default();
            match kind {
                Frame::Open if !hop.reverse => {
                    let response = e.accept(&hop, &self.local.private, &g.peer, at.tick).ok()?;
                    self.send_hop(&msg.peer, response, end);
                }
                Frame::Accept if hop.reverse => e.finish(&hop, at.tick).ok()?,
                Frame::Sealed => {
                    let business = e.open(&hop, at.tick).ok()?;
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
                        let response = e
                            .seal(
                                &hop.route,
                                &Business {
                                    reply: true,
                                    ..Default::default()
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
