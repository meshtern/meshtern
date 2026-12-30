#[cfg(all(test, feature = "center", unix))]
mod tests;

use super::{
    Node, Shared,
    flows::{Path, Session, covers},
    node::live_views,
    packet::{Flow, Packet},
    transport::Business,
};
use crate::{
    client::State,
    identity::{wireguard_key, wireguard_public},
    lease::{Networks, Time},
    policy::{Grant, Kind, Protocol, WireGuardGrant, WireGuardPeerView},
    store::write_file,
};
use anyhow::{Context, Result, ensure};
use easytier_core::wireguard::engine::{ClientConfig, ClientSessionHandle, WireGuardEngine};
use std::{collections::HashMap, fs, io::ErrorKind, net::SocketAddr, sync::Arc};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinSet,
};

type Clients = HashMap<String, Arc<str>>;
type ReturnPath = mpsc::Sender<Vec<u8>>;

pub(super) struct Ingress {
    desired: watch::Sender<Clients>,
    sessions: HashMap<String, ReturnPath>,
    dns: HashMap<u64, DnsRequest>,
}

struct DnsRequest {
    device: String,
    generation: String,
    flow: Flow,
    until: i64,
}

impl Ingress {
    pub(super) fn reconcile(&mut self, nets: &Networks, at: Time, connected: bool) {
        self.dns
            .retain(|_, request| connected && at.tick < request.until);
        self.desired.send_if_modified(|previous| {
            let clients: Clients = live_views(nets)
                .filter(|_| connected)
                .flat_map(|live| {
                    live.view
                        .wireguard_peers
                        .iter()
                        .filter(move |peer| peer.outgoing.iter().any(|g| live.valid(&g.limit, at)))
                })
                .map(|peer| {
                    // A withdrawal followed by re-enrollment must retire the original session
                    // even when the watch receiver observes both updates at once.
                    let key = previous
                        .get(&peer.device)
                        .filter(|key| key.as_ref() == peer.public_key)
                        .cloned()
                        .unwrap_or_else(|| Arc::from(peer.public_key.as_str()));
                    (peer.device.clone(), key)
                })
                .collect();
            if *previous == clients {
                return false;
            }
            self.sessions
                .retain(|id, _| clients.contains_key(id) && clients.get(id) == previous.get(id));
            *previous = clients;
            true
        });
    }

    pub(super) fn dns_reply(&mut self, nets: &Networks, body: Business, at: Time) -> Option<()> {
        let request = self.dns.remove(&body.flow)?;
        if request.generation != body.generation || request.until <= at.tick {
            return None;
        }
        let (src, dst) = match (request.flow.dst, request.flow.src) {
            (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => (src, dst),
            _ => return None,
        };
        let mut bytes = Vec::new();
        etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            .udp(53, request.flow.sport)
            .write(&mut bytes, &body.dns)
            .ok()?;
        self.reply(
            nets,
            &request.device,
            &request.generation,
            Packet::parse(bytes)?,
            at,
        )
    }

    pub(super) fn reply(
        &self,
        nets: &Networks,
        device: &str,
        generation: &str,
        packet: Packet,
        at: Time,
    ) -> Option<()> {
        let flow = packet.flow.reverse();
        live_views(nets).find(|live| {
            live.view.wireguard_peers.iter().any(|p| {
                p.device == device
                    && flow.src == p.address
                    && p.outgoing.iter().any(|g| {
                        g.generation == generation
                            && live.valid(&g.limit, at)
                            && g.destination.contains(&flow.dst)
                            && g.services
                                .iter()
                                .any(|s| s.includes(flow.protocol, flow.port))
                    })
            })
        })?;
        self.sessions.get(device)?.try_send(packet.bytes).ok()
    }
}

pub(super) struct WireGuardGateway {
    socket: Arc<UdpSocket>,
    engine: Arc<WireGuardEngine>,
    accepted: mpsc::Receiver<ClientSessionHandle>,
    desired: watch::Sender<Clients>,
}

impl Drop for WireGuardGateway {
    fn drop(&mut self) {
        self.engine.cancel();
    }
}

impl WireGuardGateway {
    pub(super) async fn bind(
        home: &std::path::Path,
        listen: SocketAddr,
        state: &State,
    ) -> Result<Self> {
        let socket = Arc::new(UdpSocket::bind(listen).await?);
        let path = home.join("wg.key");
        let private: [u8; 32] = match fs::read(&path) {
            Ok(bytes) => bytes.try_into().ok().context("Invalid wg.key length")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = rand::random::<[u8; 32]>();
                write_file(&path, key)?;
                key
            }
            Err(e) => return Err(e.into()),
        };
        ensure!(private != [0; 32], "Invalid wg.key");
        #[cfg(unix)]
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        state.write().wireguard_public_key = wireguard_public(private);
        let (engine, accepted) = WireGuardEngine::new(private);
        Ok(Self {
            engine,
            socket,
            accepted,
            desired: watch::channel(Clients::new()).0,
        })
    }

    pub(super) fn ingress(&self) -> Ingress {
        Ingress {
            desired: self.desired.clone(),
            sessions: HashMap::new(),
            dns: HashMap::new(),
        }
    }

    pub(super) async fn run(mut self, shared: Shared) -> Result<()> {
        let mut updates = self.desired.subscribe();
        updates.mark_changed();
        let mut clients = Clients::new();
        let mut workers = JoinSet::new();
        let mut tasks = HashMap::<String, tokio::task::AbortHandle>::new();
        let mut buf = vec![0; 65536];
        let timers = self.engine.clone().run_timers();
        tokio::pin!(timers);
        loop {
            tokio::select! {
                biased;
                _ = &mut timers => return Ok(()),
                changed = updates.changed() => {
                    changed?;
                    let desired = updates.borrow_and_update().clone();
                    for (device, key) in &clients {
                        if desired.get(device).is_some_and(|next| Arc::ptr_eq(next, key)) {
                            continue;
                        }
                        if let Some(task) = tasks.remove(device) {
                            task.abort();
                        }
                        self.engine.remove_client(device).await;
                    }
                    for (device, key) in &desired {
                        if clients.get(device).is_some_and(|old| Arc::ptr_eq(old, key)) {
                            continue;
                        }
                        self.engine.add_client(ClientConfig {
                            name: device.clone(),
                            public_key: wireguard_key(key).context("Invalid WireGuard client key")?,
                        })?;
                    }
                    clients = desired;
                }
                Some(result) = workers.join_next() => {
                    if let Err(error) = result && !error.is_cancelled() {
                        return Err(error.into());
                    }
                }
                read = self.socket.recv_from(&mut buf) => {
                    let (size, remote) = match read {
                        Ok(datagram) => datagram,
                        Err(error) if matches!(error.kind(),
                            ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted | ErrorKind::ConnectionRefused
                        ) => continue,
                        Err(error) => return Err(error.into()),
                    };
                    self.engine.handle_datagram(self.socket.clone(), remote, &buf[..size]).await;
                    // The engine publishes confirmed sessions synchronously with the datagram.
                    while let Ok(handle) = self.accepted.try_recv() {
                        let device = handle.client_name.clone();
                        let key = clients[&device].clone();
                        let mut node = shared.node.lock();
                        let ingress = node.wireguard.as_mut().unwrap();
                        if !ingress.desired.borrow().get(&device).is_some_and(|k| Arc::ptr_eq(k, &key)) {
                            continue;
                        }
                        ingress.sessions.insert(device.clone(), handle.to_client.clone());
                        let task = workers.spawn(session(shared.clone(), handle, key));
                        if let Some(old) = tasks.insert(device, task) {
                            old.abort();
                        }
                    }
                }
            }
        }
    }
}

async fn session(shared: Shared, mut handle: ClientSessionHandle, key: Arc<str>) {
    let id = rand::random();
    while let Some(bytes) = handle.from_client.recv().await {
        let nets = shared.state.read();
        let mut node = shared.node.lock();
        if !node.connected
            || !node
                .wireguard
                .as_ref()
                .and_then(|wg| wg.sessions.get(&handle.client_name))
                .is_some_and(|active| active.same_channel(&handle.to_client))
        {
            return;
        }
        let at = Time::sample();
        let peer = live_views(&nets).find_map(|live| {
            live.view
                .wireguard_peers
                .iter()
                .find(|p| p.device == handle.client_name && p.public_key == key.as_ref())
        });
        let sent = peer
            .and_then(|peer| node.forward_wireguard(&nets, peer, Packet::parse(bytes)?, id, at));
        if sent.is_none() {
            node.stats.denied += 1;
        }
    }
}

impl Node {
    fn wireguard_dns(
        &mut self,
        nets: &Networks,
        peer: &WireGuardPeerView,
        entry: &WireGuardGrant,
        remote: Option<(&Grant, Option<String>)>,
        packet: Packet,
        at: Time,
    ) -> Option<()> {
        if packet.flow.protocol != Protocol::Udp
            || packet.flow.port != 53
            || self.wireguard.as_ref()?.dns.len() >= 128
        {
            return None;
        }
        let live = nets.by_id.get(&peer.network)?.current.as_ref()?;
        let until = live.deadline(&entry.limit, at)?.min(at.tick + 1700);
        let id = rand::random();
        let body = Business {
            generation: entry.generation.clone(),
            dns: packet.bytes[28..].to_vec(),
            flow: id,
            ..Default::default()
        };
        match remote {
            Some((grant, route)) => {
                let permit = self.permits.get(&grant.generation)?.clone();
                self.send_business(grant, route.as_deref(), body, &permit, until, at)?;
            }
            None => self.receive_dns(nets, &peer.device, None, body, at)?,
        }
        self.wireguard.as_mut()?.dns.insert(
            id,
            DnsRequest {
                device: peer.device.clone(),
                generation: entry.generation.clone(),
                flow: packet.flow,
                until,
            },
        );
        Some(())
    }

    fn forward_wireguard(
        &mut self,
        nets: &Networks,
        peer: &WireGuardPeerView,
        packet: Packet,
        id: u64,
        at: Time,
    ) -> Option<()> {
        let f = packet.flow;
        if f.src != peer.address {
            return None;
        }
        if let Some(mut session) = self.flows.outgoing.remove(&f) {
            if session.wireguard.as_deref() != Some(&peer.device) {
                self.flows.outgoing.insert(f, session);
                return None;
            }
            if let Some((grant, end)) = session.authorized(nets, false, at) {
                if let Some(route) = self.choose(grant, at) {
                    session.switch_route(route);
                    session.used = at.tick;
                    let sent = self.transmit(grant, &session, packet, false, end, at);
                    self.flows.outgoing.insert(f, session);
                    return sent;
                }
                if !Session::starts(&packet) {
                    self.flows.outgoing.insert(f, session);
                    return None;
                }
            } else if !Session::starts(&packet) {
                return None;
            }
        }
        let live = nets.by_id.get(&peer.network)?.current.as_ref()?;
        let (entry, remote) = peer
            .outgoing
            .iter()
            .filter(|g| {
                g.destination.contains(&f.dst)
                    && g.services.iter().any(|s| s.includes(f.protocol, f.port))
                    && live.valid(&g.limit, at)
            })
            .filter_map(|entry| {
                if entry.peer.is_none() {
                    return Some((entry, None));
                }
                let grant = live
                    .view
                    .wireguard_routes
                    .iter()
                    .find(|g| g.generation == entry.generation && covers(g, f))?;
                Some((entry, Some((grant, self.choose(grant, at)?))))
            })
            .max_by_key(|(entry, _)| entry.destination.prefix_len())?;
        if entry.kind == Kind::Dns {
            return self.wireguard_dns(nets, peer, entry, remote, packet, at);
        }
        let (grant, route) = match remote {
            Some(path) => path,
            None => {
                return self.deliver(
                    nets,
                    &peer.device,
                    None,
                    Business {
                        generation: entry.generation.clone(),
                        packet: packet.bytes,
                        flow: id,
                        ..Default::default()
                    },
                    at,
                );
            }
        };
        if !Session::starts(&packet) {
            return None;
        }
        let path = Path {
            network: peer.network.clone(),
            generation: grant.generation.clone(),
            peer: grant.peer.device.clone(),
            membership: grant.peer.membership.clone(),
            binding: grant.peer.binding,
            route: route.clone(),
        };
        let mut session = Session::new(f, path, rand::random(), at.tick);
        session.wireguard = Some(peer.device.clone());
        let (grant, end) = session.authorized(nets, false, at)?;
        session.switch_route(route);
        session.used = at.tick;
        let sent = self.transmit(grant, &session, packet, false, end, at);
        self.flows.outgoing.insert(f, session);
        sent
    }
}
