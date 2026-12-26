use crate::{client::State, identity::noise, lease::Time, policy::Peer};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use easytier_core::{
    packet::{PEER_MANAGER_HEADER_SIZE, ZCPacket},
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
        Arc, Weak,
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
    pub candidates: RwLock<HashSet<SocketAddr>>,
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
        self.udp.send_to(bytes, addr).await
    }
    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.udp.recv_from(bytes).await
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
    pub hop: Hop,
    pub permit: Weak<()>,
    pub until: i64,
}

pub struct Incoming {
    pub peer: String,
    pub serial: u64,
    pub hop: Hop,
}

pub struct Link {
    pub peer: Peer,
    pub serial: u64,
    pub tx: mpsc::Sender<Queued>,
    pub last: Arc<AtomicI64>,
    pub latency: Arc<AtomicI64>,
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
        accepted: Option<UdpSession>,
        serial: u64,
        inbound: mpsc::Sender<Incoming>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        let last = Arc::new(AtomicI64::new(0));
        let latency = Arc::new(AtomicI64::new(0));
        let worker = Worker {
            local,
            peer: peer.clone(),
            serial,
            rx,
            inbound,
            last: last.clone(),
            latency: latency.clone(),
        };
        let task = tokio::spawn(async move {
            if let Err(e) = worker.run(accepted).await
                && std::env::var_os("MESHTERN_TRACE").is_some()
            {
                eprintln!("Transport ended: {e:#}");
            }
        });
        Link {
            peer,
            serial,
            tx,
            last,
            latency,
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

struct Worker {
    local: Arc<Local>,
    peer: Peer,
    serial: u64,
    rx: mpsc::Receiver<Queued>,
    inbound: mpsc::Sender<Incoming>,
    last: Arc<AtomicI64>,
    latency: Arc<AtomicI64>,
}

fn frame(bytes: &[u8]) -> ZCPacket {
    let mut p = ZCPacket::new_with_payload(bytes);
    p.fill_peer_manager_hdr(0, 0, 0);
    p
}

fn payload(packet: &ZCPacket) -> Result<&[u8]> {
    ensure!(
        packet.udp_payload().len() >= PEER_MANAGER_HEADER_SIZE,
        "Short tunnel frame"
    );
    Ok(packet.payload())
}

impl Worker {
    async fn authenticate(
        &self,
        tunnel: &mut SplitTunnel,
        dialing: bool,
    ) -> Result<StatelessTransportState> {
        let here = (&self.local.device, self.local.binding);
        let there = (&self.peer.device, self.peer.binding);
        let (src, dst) = match dialing {
            true => (here, there),
            false => (there, here),
        };
        let context = serde_json::to_vec(&("meshtern/link/v1", &self.local.tenant, src, dst))?;
        let remote = B64.decode(&self.peer.data_key)?;
        let builder = noise()
            .local_private_key(&self.local.private)?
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
        Ok(state.into_stateless_transport_mode()?)
    }

    async fn run(mut self, accepted: Option<UdpSession>) -> Result<()> {
        let dialing = accepted.is_none();
        let endpoint = self.peer.endpoint.context("No endpoint")?;
        let session = match accepted {
            Some(s) => s,
            None => timeout(Duration::from_secs(4), self.local.layer.connect(endpoint)).await??,
        };
        ensure!(session.peer_addr()? == endpoint, "Unexpected endpoint");
        let mut tunnel = UdpTunnelUpgrader::new(Default::default())
            .upgrade(session)?
            .split();
        let cipher = timeout(
            Duration::from_secs(3),
            self.authenticate(&mut tunnel, dialing),
        )
        .await??;
        self.last.store(Time::sample().tick, Ordering::Relaxed);
        let mut sent = 0u64;
        let mut received = 0;
        let mut out = [0; 4096];
        let mut buf = [0; 4096];
        let mut beat = interval(Duration::from_millis(600));
        loop {
            let hop = tokio::select! {
                queued=self.rx.recv()=>{
                    let q=queued.context("Link removed")?;
                    #[cfg(all(feature = "lab", debug_assertions))]
                    self.local.observer.hold(&q).await;
                    let _barrier=self.local.state.read();
                    if q.permit.upgrade().is_none() || Time::sample().tick>=q.until{continue}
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
                    if number<=received || body.len()>buf.len(){continue}
                    let Ok(size)=cipher.read_message(number,body,&mut buf) else{continue};
                    received=number;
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
            tunnel.1.send(frame(&out[..size + 8])).await?;
        }
    }
}
