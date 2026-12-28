use crate::{
    client::State,
    identity::noise,
    lease::Time,
    policy::{Peer, Transport},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use easytier_core::{
    packet::ZCPacket,
    socket::udp::{UdpSession, UdpSessionLayer, UdpSessionSocket, VirtualUdpSocket},
    tunnel::{SplitTunnel, udp::UdpTunnelUpgrader},
};
use futures::{SinkExt, StreamExt};
use parking_lot::RwLock;
use prost::Message;
use snow::StatelessTransportState;
use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{interval, timeout},
};

pub struct Socket {
    pub udp: UdpSocket,
    pub(super) stun: super::stun::Binding,
    pub dual_stack: bool,
    pub candidates: RwLock<HashSet<SocketAddr>>,
}

impl Socket {
    pub(super) fn destination(&self, addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V4(v4) if self.dual_stack => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            _ => addr,
        }
    }
}

#[async_trait]
impl VirtualUdpSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
    fn allows_session_source(&self, addr: SocketAddr) -> bool {
        self.candidates.read().contains(&addr)
    }
    async fn send_to(&self, bytes: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.udp.send_to(bytes, self.destination(addr)).await
    }
    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (count, mut addr) = self.udp.recv_from(bytes).await?;
            addr.set_ip(addr.ip().to_canonical());
            if !self.handle_stun(&bytes[..count], addr).await {
                return Ok((count, addr));
            }
        }
    }
}

pub struct Local {
    pub tenant: String,
    pub device: String,
    pub binding: u64,
    pub private: Vec<u8>,
    pub socket: Arc<Socket>,
    pub layer: UdpSessionLayer<Socket>,
    pub state: State,
    pub(super) streams: super::streams::Streams,
    #[cfg(all(feature = "lab", debug_assertions))]
    pub observer: super::lab::Observer,
}

#[derive(Clone, PartialEq, Message)]
pub struct Business {
    #[prost(string, tag = "1")]
    pub generation: String,
    #[prost(bytes = "vec", tag = "2")]
    pub packet: Vec<u8>,
    #[prost(bool, tag = "3")]
    pub reply: bool,
    #[prost(fixed64, tag = "4")]
    pub flow: u64,
    #[prost(bool, optional, tag = "5")]
    pub forwarding: Option<bool>,
    #[prost(bytes = "vec", tag = "6")]
    pub dns: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Hop {
    #[prost(string, tag = "1")]
    pub route: String,
    #[prost(bool, tag = "2")]
    pub reverse: bool,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    #[prost(enumeration = "Kind", tag = "4")]
    pub kind: i32,
    #[prost(fixed64, tag = "5")]
    pub nonce: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Kind {
    Direct = 0,
    Ping = 1,
    Pong = 2,
    Open = 3,
    Accept = 4,
    Sealed = 5,
}

pub struct Queued {
    pub session: u64,
    pub hop: Hop,
    pub permit: Weak<()>,
    pub until: i64,
}

pub struct Incoming {
    pub peer: String,
    pub serial: u64,
    pub hop: Hop,
}

pub(super) struct Established {
    protocol: Transport,
    tunnel: SplitTunnel,
    cipher: StatelessTransportState,
}

pub(super) enum Start {
    Dial,
    Udp(Box<UdpSession>),
    Stream(Box<Established>),
}

pub struct Link {
    pub peer: Peer,
    pub dialed: bool,
    pub serial: u64,
    pub tx: mpsc::Sender<Queued>,
    pub last: Arc<AtomicI64>,
    pub latency: Arc<AtomicI64>,
    pub protocol: Arc<OnceLock<Transport>>,
    task: JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Link {
    pub fn start(
        local: Arc<Local>,
        peer: Peer,
        start: Start,
        serial: u64,
        inbound: mpsc::Sender<Incoming>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        let last = Arc::new(AtomicI64::new(0));
        let latency = Arc::new(AtomicI64::new(0));
        let protocol = Arc::new(OnceLock::new());
        let worker = Worker {
            protocol: protocol.clone(),
            local,
            peer: peer.clone(),
            serial,
            rx,
            inbound,
            last: last.clone(),
            latency: latency.clone(),
        };
        let dialed = matches!(start, Start::Dial);
        let task = tokio::spawn(async move {
            if let Err(e) = worker.run(start).await
                && std::env::var_os("MESHTERN_TRACE").is_some()
            {
                eprintln!("Transport ended: {e:#}");
            }
        });
        Link {
            peer,
            dialed,
            serial,
            tx,
            last,
            latency,
            protocol,
            task,
        }
    }

    pub fn available(&self, at: Time) -> bool {
        let last = self.last.load(Ordering::Relaxed);
        !self.task.is_finished() && last > 0 && at.tick - last < 2500
    }
    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }
}

#[derive(Default)]
pub(super) struct ReplayWindow {
    top: u64,
    seen: u128,
}

impl ReplayWindow {
    // Advance only after the packet has authenticated under this session's key.
    pub(super) fn accept(&mut self, number: u64) -> bool {
        if number == 0 {
            return false;
        }
        if number > self.top {
            let shift = (number - self.top).min(128) as u32;
            self.seen = self.seen.checked_shl(shift).unwrap_or(0) | 1;
            self.top = number;
            return true;
        }
        let distance = self.top - number;
        if distance >= 128 || self.seen & (1 << distance) != 0 {
            return false;
        }
        self.seen |= 1 << distance;
        true
    }
}

struct Worker {
    protocol: Arc<OnceLock<Transport>>,
    local: Arc<Local>,
    peer: Peer,
    serial: u64,
    rx: mpsc::Receiver<Queued>,
    inbound: mpsc::Sender<Incoming>,
    last: Arc<AtomicI64>,
    latency: Arc<AtomicI64>,
}

pub(super) fn frame(bytes: &[u8]) -> ZCPacket {
    let mut p = ZCPacket::new_with_payload(bytes);
    p.fill_peer_manager_hdr(0, 0, 0);
    p
}

pub(super) fn payload(packet: &ZCPacket) -> Result<&[u8]> {
    ensure!(
        packet.buf_len() >= packet.payload_offset(),
        "Short tunnel frame"
    );
    Ok(packet.payload())
}

impl Local {
    pub(super) async fn authenticate(
        &self,
        peer: &Peer,
        mut tunnel: SplitTunnel,
        protocol: Transport,
        dialing: bool,
    ) -> Result<Established> {
        let here = (&self.device, self.binding);
        let there = (&peer.device, peer.binding);
        let (src, dst) = match dialing {
            true => (here, there),
            false => (there, here),
        };
        let label = match protocol {
            Transport::Udp => "meshtern/link/v1",
            Transport::Tcp => "meshtern/link/tcp/v1",
            Transport::Wss => "meshtern/link/wss/v1",
        };
        let context = serde_json::to_vec(&(label, &self.tenant, src, dst))?;
        let remote = B64.decode(&peer.data_key)?;
        let builder = noise()
            .local_private_key(&self.private)?
            .prologue(&context)?;
        let mut state = match dialing {
            true => builder.remote_public_key(&remote)?.build_initiator()?,
            false => builder.build_responder()?,
        };
        let mut buf = [0; 2048];
        if dialing {
            let size = state.write_message(&[], &mut buf)?;
            tunnel.1.send(frame(&buf[..size])).await?;
        }
        let message = tunnel.0.next().await.context("Handshake closed")??;
        state.read_message(payload(&message)?, &mut buf)?;
        ensure!(
            state.get_remote_static() == Some(remote.as_slice()),
            "Binding mismatch"
        );
        if !dialing {
            let size = state.write_message(&[], &mut buf)?;
            tunnel.1.send(frame(&buf[..size])).await?;
        }
        let cipher = state.into_stateless_transport_mode()?;
        // Complete the stream handshake before it can displace a pending dial.
        // Application frames start at nonce 1.
        if protocol != Transport::Udp {
            match dialing {
                true => {
                    let size = cipher.write_message(0, &[], &mut buf)?;
                    tunnel.1.send(frame(&buf[..size])).await?;
                }
                false => {
                    let ack = tunnel
                        .0
                        .next()
                        .await
                        .context("Stream closed before confirmation")??;
                    ensure!(
                        cipher.read_message(0, payload(&ack)?, &mut buf)? == 0,
                        "Invalid stream confirmation"
                    );
                }
            }
        }
        Ok(Established {
            protocol,
            tunnel,
            cipher,
        })
    }

    async fn udp(&self, peer: &Peer, session: UdpSession, dialing: bool) -> Result<Established> {
        ensure!(
            Some(session.peer_addr()?) == peer.udp_endpoint(),
            "Unexpected endpoint"
        );
        let tunnel = UdpTunnelUpgrader::new(Default::default())
            .upgrade(session)?
            .split();
        self.authenticate(peer, tunnel, Transport::Udp, dialing)
            .await
    }

    async fn dial(&self, peer: &Peer) -> Result<Established> {
        for &protocol in &peer.transports {
            if protocol == Transport::Udp && self.device > peer.device {
                continue;
            }
            let connect = async {
                if protocol == Transport::Udp {
                    let endpoint = peer.udp_endpoint().context("No UDP endpoint")?;
                    return self
                        .udp(peer, self.layer.connect(endpoint).await?, true)
                        .await;
                }
                let tunnel = self.streams.connect(peer, protocol).await?;
                self.authenticate(peer, tunnel, protocol, true).await
            };
            let result = timeout(Duration::from_secs(3), connect)
                .await
                .context("Handshake timed out")
                .and_then(|result| result);
            match result {
                Ok(ready) => return Ok(ready),
                Err(e) if std::env::var_os("MESHTERN_TRACE").is_some() => {
                    eprintln!("{protocol:?} connection failed: {e:#}");
                }
                Err(_) => {}
            }
        }
        anyhow::bail!("No permitted tunnel could connect")
    }
}

impl Worker {
    async fn run(mut self, start: Start) -> Result<()> {
        let Established {
            protocol,
            mut tunnel,
            cipher,
        } = match start {
            Start::Dial => self.local.dial(&self.peer).await?,
            Start::Udp(session) => {
                timeout(
                    Duration::from_secs(3),
                    self.local.udp(&self.peer, *session, false),
                )
                .await??
            }
            Start::Stream(ready) => *ready,
        };
        self.protocol.set(protocol).expect("one transport per link");
        self.last.store(Time::sample().tick, Ordering::Relaxed);
        let mut sent = 0u64;
        let mut received = ReplayWindow::default();
        let mut out = [0; 4096];
        let mut buf = [0; 4096];
        let mut beat = interval(Duration::from_millis(600));
        loop {
            let hop = tokio::select! {
                queued=self.rx.recv()=>{
                    let q=queued.context("Link removed")?;
                    #[cfg(all(feature = "lab", debug_assertions))]
                    self.local.observer.hold(&q).await;
                    let state=self.local.state.read();
                    if q.session != state.session || q.permit.upgrade().is_none() || Time::sample().tick>=q.until {continue}
                    q.hop
                }
                _=beat.tick()=>{
                    let at=Time::sample().tick;
                    ensure!(at-self.last.load(Ordering::Relaxed)<3600,"Peer heartbeat timed out");
                    Hop{kind:Kind::Ping.into(),nonce:at as u64,..Default::default()}
                }
                packet=tunnel.0.next()=>{
                    let p=packet.context("Link closed")??;
                    let Some((header,body))=payload(&p)?.split_first_chunk::<8>() else {continue};
                    let number=u64::from_be_bytes(*header);
                    if body.len()>buf.len(){continue}
                    let Ok(size)=cipher.read_message(number,body,&mut buf) else{continue};
                    if !received.accept(number) {continue}
                    let hop=Hop::decode(&buf[..size])?;
                    let at=Time::sample().tick;
                    self.last.store(at,Ordering::Relaxed);
                    match Kind::try_from(hop.kind)?{
                        Kind::Ping=>Hop{kind:Kind::Pong.into(),nonce:hop.nonce,..Default::default()},
                        Kind::Pong=>{
                            if hop.nonce<=at as u64 {
                                self.latency.store(at-hop.nonce as i64,Ordering::Relaxed);
                            }
                            continue
                        }
                        _=>{
                            let _=self.inbound.try_send(Incoming{peer:self.peer.device.clone(),serial:self.serial,hop});
                            continue
                        }
                    }
                }
            };
            sent = sent.checked_add(1).context("Session exhausted")?;
            out[..8].copy_from_slice(&sent.to_be_bytes());
            let size = cipher.write_message(sent, &hop.encode_to_vec(), &mut out[8..])?;
            timeout(
                Duration::from_millis(2400),
                tunnel.1.send(frame(&out[..size + 8])),
            )
            .await??;
        }
    }
}

#[test]
fn permits_reordering_but_not_replay_across_window_edges() {
    let mut window = ReplayWindow::default();
    for (number, valid) in [
        (0, false),
        (2, true),
        (1, true),
        (2, false),
        (1, false),
        (130, true),
        (3, true),
        (3, false),
        (2, false),
        (132, true),
        (130, false),
        (131, true),
        (u64::MAX - 1, true),
        (130, false),
    ] {
        assert_eq!(window.accept(number), valid, "sequence {number}");
    }
}
