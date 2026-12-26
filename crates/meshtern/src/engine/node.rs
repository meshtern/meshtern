use super::{
    ExitPref,
    flows::{Flows, Path, Session, covers, service_deadline},
    packet::{Flow, Packet},
    relay::{EndToEnd, Meter},
    routes::{Desired, Interface},
    transport::{Business, Hop, Incoming, Kind as Frame, Link, Local, Queued},
};
use crate::{
    lease::{Live, Networks, Time},
    policy::{Balance, Grant, Kind, Outbound, Peer},
};
use anyhow::{Result, ensure};
use easytier_core::socket::udp::{UdpSession, UdpSessionSocket};
use prost::Message;
use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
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
}

pub struct Node {
    pub local: Arc<Local>,
    pub resolver: mpsc::Sender<super::dns::Forward>,
    pub requests: HashMap<u64, super::dns::Pending>,
    pub tun: Interface,
    pub incoming: mpsc::Sender<Incoming>,
    pub peers: HashMap<String, Peer>,
    pub links: HashMap<String, Link>,
    pub relay: HashMap<String, EndToEnd>,
    pub meters: HashMap<String, Meter>,
    pub permits: HashMap<String, Arc<()>>,
    pub flows: Flows,
    pub forwarding: HashSet<String>,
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
    nets.by_id
        .values()
        .filter_map(|n| n.current.as_ref())
        .filter(|l| !l.suspended)
}

impl Node {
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
        r.exit == crate::auth::ExitControl::Choose
            && self.preferences.selected.as_ref() == Some(&a.grant.resource)
    }

    pub fn reconcile(&mut self, nets: &Networks, at: Time) -> Result<()> {
        let mut desired = Desired::default();
        let mut subnets = live_views(nets)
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
                .any(|n| n.current.as_ref().is_none_or(|v| v.suspended));
        if waiting {
            desired.protected = self.tun.applied.protected.clone();
        }
        let mut managed_down = false;
        let mut forced = false;
        let mut selected_ready = false;
        let mut selected_allowed = false;
        let mut selected_range = self.preferences.range;
        let mut allow_fallback = !waiting;
        for live in live_views(nets) {
            let v = &live.view;
            let r = &v.restrictions;
            desired.protected.extend(&v.enforced);
            allow_fallback &= r.allow_fallback && live.online(at);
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
        if !self.connected {
            self.links.clear();
            self.permits.clear();
            self.relay.clear();
            self.peers.clear();
            self.reports.clear();
            self.requests.clear();
            self.local.socket.candidates.write().clear();
            self.flows = Flows::default();
            return self.tun.apply(desired);
        }
        let mut peers = HashMap::<String, Peer>::new();
        let mut permits = HashSet::new();
        let mut add_peer = |p: &Peer| {
            if p.endpoint.is_some() {
                peers.insert(p.device.clone(), p.clone());
            }
        };
        for live in live_views(nets) {
            let view = &live.view;
            let local = &view.local;
            desired.addresses.extend([local.ip(false), local.ip(true)]);
            for r in &view.transit {
                if !live.valid(&r.limit, at) {
                    continue;
                }
                add_peer(&r.previous);
                add_peer(&r.next);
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
                if g.path.as_ref().is_none_or(|path| !path.required) {
                    add_peer(&g.peer);
                }
                if let Some(path) = &g.path {
                    add_peer(&path.adjacent);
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
                if !live.valid(&g.limit, at) {
                    continue;
                }
                desired
                    .routes
                    .insert(g.destination, local.ip(g.destination.addr().is_ipv6()));
            }
        }
        let allowed = peers
            .values()
            .filter_map(|peer| peer.endpoint)
            .collect::<HashSet<_>>();
        ensure!(allowed.len() == peers.len(), "Ambiguous UDP peer endpoint");
        self.links.retain(|d, l| {
            !l.finished()
                && peers.get(d).is_some_and(|p| {
                    p.binding == l.peer.binding
                        && p.data_key == l.peer.data_key
                        && p.endpoint == l.peer.endpoint
                })
        });
        self.peers = peers;
        *self.local.socket.candidates.write() = allowed;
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

    fn link(&mut self, p: Peer, session: Option<UdpSession>) {
        if self.links.get(&p.device).is_some_and(|l| !l.finished()) {
            return;
        }
        self.serial += 1;
        let link = Link::start(
            self.local.clone(),
            p.clone(),
            session,
            self.serial,
            self.incoming.clone(),
        );
        self.links.insert(p.device, link);
    }

    pub fn accept(&mut self, session: UdpSession) {
        let Ok(addr) = session.peer_addr() else {
            return;
        };
        let Some(peer) = self
            .peers
            .values()
            .find(|p| p.endpoint == Some(addr) && p.device < self.local.device)
            .cloned()
        else {
            return;
        };
        self.link(peer, Some(session))
    }

    fn queue(&mut self, device: &str, hop: Hop, permit: &Arc<()>, until: i64) {
        let Some(link) = self.links.get(device) else {
            return;
        };
        if link
            .tx
            .try_send(Queued {
                hop,
                until,
                permit: Arc::downgrade(permit),
            })
            .is_err()
        {
            self.stats.queue_drops += 1;
        }
    }

    fn send_hop(&mut self, peer: &str, hop: Hop, until: i64) {
        if let Some(permit) = self.permits.get(&hop.route).cloned() {
            self.queue(peer, hop, &permit, until)
        }
    }

    pub fn tick(&mut self, nets: &Networks, at: Time) -> Result<()> {
        self.reconcile(nets, at)?;
        if !self.connected {
            return Ok(());
        }
        if self.last_attempt != 0 && at.tick - self.last_attempt < 400 {
            return Ok(());
        }
        self.last_attempt = at.tick;
        let missing = self
            .peers
            .values()
            .filter(|p| !self.links.contains_key(&p.device))
            .cloned()
            .collect::<Vec<_>>();
        for p in missing {
            let _ = self
                .local
                .socket
                .udp
                .try_send_to(b"MeshTern", p.endpoint.unwrap());
            if self.local.device < p.device {
                self.link(p, None);
            }
        }
        let mut probes = Vec::new();
        let mut handshakes = Vec::new();
        for live in live_views(nets) {
            for entry in &live.view.incoming {
                let g = &entry.grant;
                if g.kind == Kind::Device {
                    continue;
                }
                let Some(end) = live.deadline(&g.limit, at) else {
                    continue;
                };
                let Some(route) = self.path(g, at) else {
                    continue;
                };
                let body = Business {
                    generation: g.generation.clone(),
                    reply: true,
                    forwarding: Some(self.forwarding(g, at)),
                    ..Default::default()
                };
                let permit = self.permits[&g.generation].clone();
                self.send_business(g, route.as_deref(), body, &permit, end, at);
            }
            for o in &live.view.outgoing {
                let g = &o.grant;
                let Some(path) = &g.path else { continue };
                let Some(end) = live.deadline(&g.limit, at) else {
                    continue;
                };
                if !self.healthy(&path.adjacent.device, at) {
                    continue;
                }
                let session = self.relay.entry(path.route.clone()).or_default();
                let probe = (path, &g.peer, end);
                if session.available(at.tick) {
                    probes.push(probe);
                    continue;
                }
                handshakes.push((session.last_tx, probe));
            }
        }
        // Let live paths send heartbeats and receive replies between bursts of new handshakes.
        handshakes.sort_unstable_by_key(|(last, _)| *last);
        probes.extend(handshakes.into_iter().take(8).map(|(_, probe)| probe));
        for (path, peer, end) in probes {
            let session = self.relay.get_mut(&path.route).unwrap();
            if let Some(hop) = session.poll(&path.route, &self.local.private, peer, at.tick)? {
                self.send_hop(&path.adjacent.device, hop, end);
            }
        }
        Ok(())
    }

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
                if rank > priority {
                    options.clear();
                    priority = rank;
                }
                if flow.src != view.local.ip(flow.dst.is_ipv6()) || !covers(g, flow) {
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
        )
    }

    pub(super) fn send_business(
        &mut self,
        g: &Grant,
        route: Option<&str>,
        business: Business,
        permit: &Arc<()>,
        end: i64,
        at: Time,
    ) -> Option<()> {
        if let Some(route) = route {
            let path = g.path.as_ref()?;
            let hop = self
                .relay
                .get_mut(route)?
                .seal(route, &business, at.tick)
                .ok()?;
            self.queue(&path.adjacent.device, hop, permit, end);
            return Some(());
        }
        let hop = Hop {
            payload: business.encode_to_vec(),
            ..Default::default()
        };
        self.queue(&g.peer.device, hop, permit, end);
        Some(())
    }

    pub fn outbound(&mut self, nets: &Networks, mut packet: Packet, at: Time) -> Option<()> {
        let f = packet.flow;
        if let Some(mut session) = self.flows.replies.remove(&f) {
            if packet.opening {
                return None;
            }
            let live = nets.by_id.get(&session.path.network)?.current.as_ref()?;
            let grants = live.view.incoming.iter().map(|i| &i.grant);
            let g = grants.clone().find(|g| session.path.matches(g))?;
            let end = service_deadline(live, grants, g, session.original, at)?;
            packet.translate(session.original.dst, session.original.src)?;
            session.used = at.tick;
            self.transmit(g, &session, packet, true, end, at)?;
            self.flows.replies.insert(f, session);
            return Some(());
        }
        if self
            .flows
            .protected
            .contains(&(f.src, f.dst, f.protocol, f.sport))
            && !packet.opening
        {
            return None;
        }
        if let Some(mut s) = self.flows.outgoing.remove(&f) {
            let existing = live_views(nets)
                .find(|l| l.view.local.network == s.path.network)
                .and_then(|live| {
                    let grants = live.view.outgoing.iter().map(|o| &o.grant);
                    let g = grants.clone().find(|g| s.path.matches(g))?;
                    let end = service_deadline(live, grants, g, f, at)?;
                    let up = match &s.path.route {
                        None => self.healthy(&s.path.peer, at),
                        Some(r) => self.relay.get(r).is_some_and(|e| e.available(at.tick)),
                    };
                    (up && self.ready(g, at)).then_some((g, end))
                });
            if let Some((g, end)) = existing {
                s.used = at.tick;
                self.transmit(g, &s, packet, false, end, at)?;
                self.flows.outgoing.insert(f, s);
                return Some(());
            }
        }
        if !Session::starts(&packet) {
            return None;
        }
        let (_, g, path, end) = self.select(nets, f, at)?;
        let s = Session::new(f, path, rand::random(), at.tick);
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
                || s.path.generation != body.generation
                || s.path.peer != remote
                || s.path.route.as_deref() != route
                || !s.current(nets, false, at)
            {
                return None;
            }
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
            packet.translate(target.src, target.dst)?;
            let reverse = target.reverse();
            let same = self.flows.replies.get(&reverse).is_some_and(|s| {
                s.id == body.flow
                    && s.path.peer == remote
                    && s.path.generation == body.generation
                    && s.path.route.as_deref() == route
            });
            if !same {
                if !Session::starts(&packet) {
                    return None;
                }
                let path = Path {
                    network: live.view.local.network.clone(),
                    generation: body.generation,
                    peer: remote.into(),
                    membership: grant.peer.membership.clone(),
                    binding: grant.peer.binding,
                    route: route.map(str::to_owned),
                };
                self.flows
                    .replies
                    .insert(reverse, Session::new(f, path, body.flow, at.tick));
                self.flows.protected.insert((
                    reverse.src,
                    reverse.dst,
                    reverse.protocol,
                    reverse.sport,
                ));
            }
            self.flows.replies.get_mut(&reverse)?.used = at.tick;
        }
        #[cfg(all(feature = "lab", debug_assertions))]
        self.local.observer.inbound.inspect(&packet.bytes);
        let sent = self.tun.dev.try_send(&packet.bytes).ok()?;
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
                if sender.device != msg.peer
                    || !self
                        .meters
                        .entry(hop.route.clone())
                        .or_default()
                        .admit(transit, &hop, at.tick)
                {
                    self.stats.rejected_hops += 1;
                    return None;
                }
                #[cfg(all(feature = "lab", debug_assertions))]
                self.local.observer.transit.inspect(&hop.payload);
                self.send_hop(&next.device, hop, end);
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
                        self.send_hop(&msg.peer, response, end)
                    }
                }
                _ => return None,
            }
            return Some(());
        }
        None
    }
}
