mod policy;
mod tunnel;

use anyhow::{Context, Result, ensure};
use easytier_core::socket::udp::{UdpSession, UdpSessionLayer, UdpSessionSocket};
use policy::{Outbound, Packet, Policy, View};
use rustix::time::{ClockId, clock_gettime};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    env, future,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::Command,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    net::{UdpSocket, UnixListener, UnixStream},
    sync::mpsc,
    task::JoinHandle,
};
use tun_rs::DeviceBuilder;
use tunnel::{Incoming, Local, Peer, Socket};

fn now() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    (t.tv_sec as u64) * 1000 + (t.tv_nsec as u64) / 1_000_000
}

fn event(name: &str, details: Value) {
    println!("{}", json!({"event":name,"ms":now(),"details":details}));
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Action {
    Peer { peer: Peer },
    Withdraw { ip: Ipv4Addr },
    Discover { observer: SocketAddr },
    Punch { ip: Ipv4Addr },
    Dial { ip: Ipv4Addr },
    View { view: View },
    Probe,
    Pulse { sent: u64 },
    Inspect,
    Stop,
}

struct Link {
    serial: u64,
    packets: mpsc::Sender<Outbound>,
    task: JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Node {
    socket: Arc<Socket>,
    local: Arc<Local>,
    peers: HashMap<Ipv4Addr, Peer>,
    links: HashMap<Ipv4Addr, Link>,
    serial: u64,
    received: mpsc::Sender<Incoming>,
    policy: Policy,
    session: u64,
}

impl Node {
    fn configure(&mut self, peer: Peer) -> Result<()> {
        ensure!(
            peer.ip != self.local.ip
                && !self
                    .peers
                    .values()
                    .any(|p| p.ip != peer.ip && p.endpoint == peer.endpoint),
            "ambiguous peer"
        );
        if let Some(old) = self.peers.get(&peer.ip) {
            ensure!(peer.binding > old.binding, "stale binding");
            if let Some(link) = self.links.remove(&peer.ip) {
                event(
                    "retired",
                    json!({"ip":peer.ip,"binding":old.binding,"link":link.serial}),
                );
            }
            self.policy.forget(peer.ip);
            self.socket
                .candidates
                .write()
                .unwrap()
                .remove(&old.endpoint);
        }
        let status = Command::new("ip")
            .args(["route", "replace", &peer.ip.to_string(), "dev", "mt0"])
            .status()?;
        ensure!(status.success(), "route install failed");
        self.socket
            .candidates
            .write()
            .unwrap()
            .insert(peer.endpoint);
        event(
            "peer",
            json!({"ip":peer.ip, "endpoint":peer.endpoint, "binding":peer.binding}),
        );
        self.peers.insert(peer.ip, peer);
        Ok(())
    }

    fn connect(&mut self, peer: Peer, session: Option<UdpSession>) {
        let ip = peer.ip;
        if self.links.get(&ip).is_some_and(|l| !l.task.is_finished()) {
            return;
        }
        self.serial += 1;
        let serial = self.serial;
        let local = self.local.clone();
        let received = self.received.clone();
        let (packets, queue) = mpsc::channel(128);
        let task = tokio::spawn(async move {
            if let Err(err) = tunnel::run(local, peer, session, serial, queue, received).await {
                event("link_error", json!({"ip":ip,"error":format!("{err:#}")}));
            }
        });
        self.links.insert(
            ip,
            Link {
                serial,
                packets,
                task,
            },
        );
    }

    async fn action(&mut self, command: Action) -> Result<bool> {
        match command {
            Action::Peer { peer } => self.configure(peer)?,
            Action::Withdraw { ip } => {
                let peer = self.peers.remove(&ip).context("no peer")?;
                self.links.remove(&ip);
                self.policy.forget(ip);
                self.socket
                    .candidates
                    .write()
                    .unwrap()
                    .remove(&peer.endpoint);
                let status = Command::new("ip")
                    .args(["route", "del", &ip.to_string(), "dev", "mt0"])
                    .status()?;
                ensure!(status.success(), "route removal failed");
                event("withdrawn", json!({"ip":ip}));
            }
            Action::Discover { observer } => {
                self.socket
                    .udp
                    .send_to(&self.local.ip.octets(), observer)
                    .await?;
            }
            Action::Punch { ip } => {
                let Some(peer) = self.peers.get(&ip) else {
                    event("unavailable", json!({}));
                    return Ok(true);
                };
                self.socket.udp.send_to(b"mt-punch", peer.endpoint).await?;
                event("punch", json!({"peer":ip}));
            }
            Action::Dial { ip } => {
                self.links.remove(&ip);
                self.connect(self.peers.get(&ip).context("no candidate")?.clone(), None)
            }
            Action::View { view } => self.policy.install(view, self.session),
            Action::Probe => self.policy.probe(),
            Action::Pulse { sent } => self.policy.pulse(sent),
            Action::Inspect => event(
                "state",
                json!({"peers":self.peers.keys().collect::<Vec<_>>(),
                "endpoints":self.peers.values().map(|p|p.endpoint).collect::<Vec<_>>(),
                "seq":self.policy.seq(),"sessions":self.local.layer.active_session_count()}),
            ),
            Action::Stop => return Ok(false),
        }
        Ok(true)
    }
}

type Control = Lines<BufReader<UnixStream>>;

async fn read_control(control: &mut Option<Control>) -> std::io::Result<Option<String>> {
    match control {
        Some(reader) => reader.next_line().await,
        None => future::pending().await,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let ip: Ipv4Addr = args.next().context("missing overlay IP")?.parse()?;
    let binding = args.next().context("missing binding")?.parse()?;
    let path = PathBuf::from(args.next().context("missing control path")?);
    let socket = Arc::new(Socket {
        udp: UdpSocket::bind("0.0.0.0:31000")
            .await
            .context("bind transport")?,
        candidates: RwLock::new(HashSet::new()),
    });
    let tun = DeviceBuilder::new()
        .name("mt0")
        .ipv4(ip, 32, None)
        .mtu(1280)
        .build_async()?;
    let listener = UnixListener::bind(&path)?;
    let (received, mut incoming) = mpsc::channel(128);
    let local = Arc::new(Local {
        ip,
        binding,
        key: tunnel::keypair()?,
        layer: UdpSessionLayer::new(socket.clone()),
    });
    let mut node = Node {
        local: local.clone(),
        socket,
        peers: HashMap::new(),
        links: HashMap::new(),
        policy: Policy::default(),
        session: 0,
        received,
        serial: 0,
    };
    let mut control = None;
    let mut buf = [0; 2048];
    let mut timer = tokio::time::interval(Duration::from_millis(10));
    event(
        "ready",
        json!({"ip":ip,"key":local.key.public,"binding":binding}),
    );
    loop {
        tokio::select! {
            stream = listener.accept(), if control.is_none() => {
                control = Some(BufReader::new(stream?.0).lines());
                node.session += 1;
                event("control_open", json!({"session":node.session}));
            }
            line = read_control(&mut control) => {
                let Some(line) = line? else {
                    control = None;
                    node.policy.disconnect();
                    continue;
                };
                if !node.action(serde_json::from_str(&line)?).await? { break; }
            }
            _ = timer.tick() => node.policy.expire(now()),
            accepted = local.layer.accept() => {
                let session = accepted?;
                let addr = session.peer_addr()?;
                if let Some(peer) = node.peers.values().find(|p|p.endpoint==addr) {
                    node.connect(peer.clone(), Some(session));
                }
            }
            size = tun.recv(&mut buf) => {
                let bytes = &buf[..size?];
                let Some(packet) = Packet::parse(bytes) else { continue };
                let flow = packet.flow;
                let Some(link) = node.links.get(&flow.dst) else { continue };
                if flow.src != ip { continue; }
                let Some(outbound) = node.policy.outbound(&packet, node.peers[&flow.dst].initiate, bytes)
                    else { continue };
                if link.packets.try_send(outbound).is_err() {
                    event("send_drop", json!({"dst":flow.dst}));
                }
            }
            Some(msg) = incoming.recv() => {
                if node.links.get(&msg.peer).is_none_or(|link| link.serial != msg.link) {
                    continue;
                }
                let Some(packet) = Packet::parse(&msg.packet) else { continue };
                if packet.flow.src == msg.peer && packet.flow.dst == ip && node.policy.admit(&packet) {
                    tun.try_send(&msg.packet)?;
                }
            }
        }
    }
    drop(node);
    drop(tun);
    std::fs::remove_file(path)?;
    event("stopped", json!({}));
    Ok(())
}
