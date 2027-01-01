use crate::{
    client::State,
    identity::noise,
    infra::limits::RateLimit,
    lease::Time,
    policy::{CandidateKind, Peer, Transport},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use easytier_core::{
    packet::{UDPTunnelHeader, UdpPacketType, ZCPacket},
    socket::udp::{UdpSession, UdpSessionLayer, UdpSessionSocket, VirtualUdpSocket},
    tunnel::{SplitTunnel, udp::UdpTunnelUpgrader},
};
use futures::{SinkExt, StreamExt, stream::FuturesUnordered};
use prost::Message;
use sha2::{Digest, Sha256};
use snow::StatelessTransportState;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{interval, sleep, timeout},
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    WSAEHOSTDOWN, WSAEHOSTUNREACH, WSAENETRESET, WSAENETUNREACH, WSAETIMEDOUT,
};

#[cfg(any(windows, feature = "wireguard", test))]
pub(super) const MAX_IP_PACKET: usize = 3800;

pub(super) struct Admission {
    pub enabled: AtomicBool,
    global: RateLimit<()>,
    source: RateLimit<IpAddr>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            global: RateLimit::new(64, Duration::from_millis(50)),
            source: RateLimit::new(16, Duration::from_millis(200)),
        }
    }
}

impl Admission {
    fn allow_syn(&self, ip: IpAddr, length: usize, now: Instant) -> bool {
        length >= 16
            && self.enabled.load(Ordering::Relaxed)
            && self.global.has_budget(&(), now)
            && self.source.allow(ip, now)
            && self.global.allow((), now)
    }
}

pub struct Socket {
    pub udp: UdpSocket,
    pub(super) stun: super::stun::Binding,
    pub dual_stack: bool,
    pub(super) admission: Admission,
    pub(super) recv_failure: parking_lot::Mutex<Option<io::Error>>,
}

impl Socket {
    async fn recv_result<T>(&self, result: io::Result<T>) -> io::Result<Option<T>> {
        let error = match crate::client::listener_result(result).await {
            Ok(item) => return Ok(item),
            Err(error) => error,
        };
        // Winsock can report a previous datagram's path failure on the shared listener.
        #[cfg(windows)]
        if matches!(
            error.raw_os_error(),
            Some(WSAENETRESET | WSAENETUNREACH | WSAEHOSTUNREACH | WSAEHOSTDOWN | WSAETIMEDOUT)
        ) {
            sleep(Duration::from_millis(10)).await;
            return Ok(None);
        }
        // EasyTier closes its accept queue on receive failure and returns only EOF.
        *self.recv_failure.lock() = Some(match error.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => error.kind().into(),
        });
        Err(error)
    }

    fn accept_error(&self, error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return self.recv_failure.lock().take().unwrap_or(error);
        }
        error
    }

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
    fn allows_session_source(&self, _addr: SocketAddr) -> bool {
        self.admission.enabled.load(Ordering::Relaxed)
    }
    async fn send_to(&self, bytes: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.udp.send_to(bytes, self.destination(addr)).await
    }
    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (count, mut addr) = match self.recv_result(self.udp.recv_from(bytes).await).await? {
                Some(packet) => packet,
                None => continue,
            };
            addr.set_ip(addr.ip().to_canonical());
            let packet = &bytes[..count];
            if self.handle_stun(packet, addr).await {
                continue;
            }
            // EasyTier calls allows_session_source for data and SACKs too. Only
            // SYNs allocate new mux sessions, so charge them before dispatch.
            if packet.get(std::mem::offset_of!(UDPTunnelHeader, msg_type))
                == Some(&(UdpPacketType::Syn as u8))
                && !self.admission.allow_syn(addr.ip(), count, Instant::now())
            {
                continue;
            }
            return Ok((count, addr));
        }
    }
}

pub struct Local {
    pub tenant: String,
    pub device: String,
    pub binding: u64,
    pub private: Vec<u8>,
    pub udp_hint: (u32, u32),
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
    // A heartbeat reply with a grant generation advertises only its active services.
    #[prost(string, repeated, tag = "7")]
    pub router_services: Vec<String>,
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
    pub protocol: Transport,
    pub addr: SocketAddr,
    tunnel: SplitTunnel,
    cipher: StatelessTransportState,
    confirm_udp: bool,
}

// The v1 IK prologue contains both device IDs and bindings. Route message
// one using the otherwise unused EasyTier peer IDs, leaving its payload intact.
// The hint never authorizes a peer. Noise verifies the full static key.
pub(super) fn udp_hint(public: &str) -> (u32, u32) {
    let hash = Sha256::digest(public);
    (
        u32::from_be_bytes(hash[..4].try_into().unwrap()),
        u32::from_be_bytes(hash[4..8].try_into().unwrap()),
    )
}

pub(super) fn is_lan_address(addr: SocketAddr) -> bool {
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            ip.is_private()
                || ip.is_link_local()
                || ip.is_loopback()
                || a == 100 && (64..128).contains(&b)
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback(),
    }
}

fn direct_kind(addr: SocketAddr) -> &'static str {
    match is_lan_address(addr) {
        true => "lan",
        false => "public",
    }
}

fn dial_candidates(
    candidates: &[(SocketAddr, CandidateKind)],
    protocol: Transport,
) -> impl Iterator<Item = SocketAddr> {
    candidates.iter().filter_map(move |&(addr, kind)| {
        let allowed = match protocol {
            Transport::Udp => true,
            Transport::Tcp | Transport::Wss => {
                matches!(kind, CandidateKind::Endpoint | CandidateKind::Lan)
            }
        };
        allowed.then_some(addr)
    })
}

pub struct Link {
    pub peer: Peer,
    pub dialed: bool,
    pub serial: u64,
    pub tx: mpsc::Sender<Queued>,
    pub last: Arc<AtomicI64>,
    pub latency: Arc<AtomicI64>,
    pub protocol: Transport,
    pub direct_kind: &'static str,
    pub ipv6: bool,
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
        ready: Established,
        dialed: bool,
        serial: u64,
        inbound: mpsc::Sender<Incoming>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        let last = Arc::new(AtomicI64::new(Time::sample().tick));
        let latency = Arc::new(AtomicI64::new(0));
        let protocol = ready.protocol;
        let direct_kind = direct_kind(ready.addr);
        let ipv6 = ready.addr.ip().to_canonical().is_ipv6();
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
            if let Err(e) = worker.run(ready).await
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
            direct_kind,
            ipv6,
            task,
        }
    }

    pub fn address_family(&self) -> &'static str {
        match self.ipv6 {
            true => "ipv6",
            false => "ipv4",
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
        addr: SocketAddr,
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
            let mut first = frame(&buf[..size]);
            if protocol == Transport::Udp {
                first.fill_peer_manager_hdr(self.udp_hint.0, self.udp_hint.1, 0);
            }
            tunnel.1.send(first).await?;
        }
        let message = tunnel.0.next().await.context("Handshake closed")??;
        state.read_message(payload(&message)?, &mut buf)?;
        ensure!(
            state.get_remote_static() == Some(remote.as_slice()),
            "Binding mismatch"
        );
        // Zero peer IDs identify legacy v1 UDP frames, which omit confirmation.
        let confirm_udp = protocol == Transport::Udp
            && message
                .peer_manager_header()
                .is_some_and(|h| h.from_peer_id.get() != 0 || h.to_peer_id.get() != 0);
        if !dialing {
            let size = state.write_message(&[], &mut buf)?;
            let mut reply = frame(&buf[..size]);
            if confirm_udp {
                reply.fill_peer_manager_hdr(self.udp_hint.0, self.udp_hint.1, 0);
            }
            tunnel.1.send(reply).await?;
        }
        let cipher = state.into_stateless_transport_mode()?;
        if protocol != Transport::Udp || confirm_udp {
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
                        .context("Tunnel closed before confirmation")??;
                    ensure!(
                        cipher.read_message(0, payload(&ack)?, &mut buf)? == 0,
                        "Invalid tunnel confirmation"
                    );
                }
            }
        }
        Ok(Established {
            confirm_udp,
            addr,
            protocol,
            tunnel,
            cipher,
        })
    }

    pub(super) async fn accept_udp(
        &self,
        shared: &super::Shared,
        session: UdpSession,
    ) -> Result<(Peer, Established)> {
        let addr = session.peer_addr()?;
        let mut tunnel = UdpTunnelUpgrader::new(Default::default())
            .upgrade(session)?
            .split();
        let first = tunnel
            .0
            .next()
            .await
            .context("UDP closed before handshake")??;
        let header = first
            .peer_manager_header()
            .context("Missing UDP peer IDs")?;
        let hint = (header.from_peer_id.get(), header.to_peer_id.get());
        let peer = shared
            .node
            .lock()
            .peers
            .values()
            .find(|p| {
                p.transports.contains(&Transport::Udp)
                    && match hint {
                        (0, 0) => p
                            .direct_candidates()
                            .iter()
                            .any(|&(candidate, _)| candidate == addr),
                        _ => udp_hint(&p.data_key) == hint,
                    }
            })
            .cloned()
            .context("Unknown UDP peer")?;
        tunnel.0 = Box::pin(futures::stream::iter([Ok(first)]).chain(tunnel.0));
        let ready = self
            .authenticate(&peer, tunnel, Transport::Udp, false, addr)
            .await?;
        Ok((peer, ready))
    }

    pub(super) async fn dial(
        &self,
        peer: &Peer,
        candidates: &[(SocketAddr, CandidateKind)],
        upgrade: bool,
    ) -> Result<Established> {
        if peer.transports.contains(&Transport::Udp) {
            for addr in dial_candidates(candidates, Transport::Udp) {
                let _ = self.socket.send_to(b"MeshTern", addr).await;
            }
        }
        // Both peers punch before the lower ID gets a head start. Either
        // endpoint may be the only one that can reach the other's listener.
        if self.device > peer.device {
            sleep(Duration::from_millis(500)).await;
        }
        for &protocol in &peer.transports {
            if upgrade && protocol != Transport::Udp {
                continue;
            }
            let mut attempts = FuturesUnordered::new();
            for (index, addr) in dial_candidates(candidates, protocol).enumerate() {
                attempts.push(async move {
                    // Stagger starts in candidate order within a single transport budget.
                    if index > 0 {
                        sleep(Duration::from_millis(index as u64 * 100)).await;
                    }
                    if protocol == Transport::Udp {
                        let session = self.layer.connect(addr).await?;
                        let remote = session.peer_addr()?;
                        let tunnel = UdpTunnelUpgrader::new(Default::default())
                            .upgrade(session)?
                            .split();
                        return self
                            .authenticate(peer, tunnel, protocol, true, remote)
                            .await;
                    }
                    let tunnel = self.streams.connect(peer, protocol, addr).await?;
                    self.authenticate(peer, tunnel, protocol, true, addr).await
                });
            }
            let race = async {
                while let Some(result) = attempts.next().await {
                    match result {
                        Ok(ready) => return Some(ready),
                        Err(e) if std::env::var_os("MESHTERN_TRACE").is_some() => {
                            eprintln!("{protocol:?} connection failed: {e:#}");
                        }
                        Err(_) => {}
                    }
                }
                None
            };
            if let Ok(Some(mut ready)) = timeout(Duration::from_secs(3), race).await {
                drop(attempts);
                if ready.confirm_udp {
                    // Only an installed responder sends this confirmation. A
                    // losing simultaneous dial must never replace a live stream.
                    let ack = timeout(Duration::from_secs(1), ready.tunnel.0.next())
                        .await?
                        .context("UDP closed before confirmation")??;
                    let mut buf = [0; 32];
                    ensure!(
                        ready.cipher.read_message(0, payload(&ack)?, &mut buf)? == 0,
                        "Invalid UDP confirmation"
                    );
                    ready.confirm_udp = false;
                }
                return Ok(ready);
            }
        }
        anyhow::bail!("No permitted tunnel could connect")
    }
}

pub(super) async fn serve(shared: super::Shared, local: Arc<Local>) -> Result<()> {
    let mut pending = JoinSet::new();
    loop {
        tokio::select! {
            session = local.layer.accept() => {
                let session = session.map_err(|error| local.socket.accept_error(error))?;
                if pending.len() >= 128 {
                    continue;
                }
                let shared = shared.clone();
                let local = local.clone();
                pending.spawn(async move {
                    let (peer, ready) = timeout(Duration::from_secs(3), local.accept_udp(&shared, session)).await??;
                    shared.node.lock().install_link(peer, ready, false);
                    Ok::<_, anyhow::Error>(())
                });
            }
            Some(result) = pending.join_next() => {
                if let Err(e) = result? && std::env::var_os("MESHTERN_TRACE").is_some() {
                    eprintln!("UDP handshake rejected: {e:#}");
                }
            }
        }
    }
}

impl Worker {
    async fn run(mut self, ready: Established) -> Result<()> {
        let Established {
            mut tunnel,
            cipher,
            confirm_udp,
            ..
        } = ready;
        let mut sent = 0u64;
        let mut received = ReplayWindow::default();
        let mut out = [0; 4096];
        let mut buf = [0; 4096 - 8];
        if confirm_udp {
            let size = cipher.write_message(0, &[], &mut out)?;
            tunnel.1.send(frame(&out[..size])).await?;
        }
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
            let encoded = hop.encode_to_vec();
            if encoded.len() + 16 > out.len() - 8 {
                eprintln!("Dropping oversized tunnel hop ({} bytes)", encoded.len());
                continue;
            }
            sent = sent.checked_add(1).context("Session exhausted")?;
            out[..8].copy_from_slice(&sent.to_be_bytes());
            let size = cipher.write_message(sent, &encoded, &mut out[8..])?;
            timeout(
                Duration::from_millis(2400),
                tunnel.1.send(frame(&out[..size + 8])),
            )
            .await??;
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn udp_path_errors_keep_the_listener_and_fatal_errors_survive_eof() -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{WSAEACCES, WSAENOTSOCK};

    let socket = Socket {
        udp: UdpSocket::bind("127.0.0.1:0").await?,
        dual_stack: false,
        stun: Default::default(),
        admission: Default::default(),
        recv_failure: Default::default(),
    };
    for code in [
        WSAENETRESET,
        WSAENETUNREACH,
        WSAEHOSTUNREACH,
        WSAEHOSTDOWN,
        WSAETIMEDOUT,
    ] {
        let error = io::Error::from_raw_os_error(code);
        assert!(socket.recv_result::<()>(Err(error)).await?.is_none());
    }
    assert!(socket.recv_failure.lock().is_none());
    socket.send_to(b"ok", socket.local_addr()?).await?;
    let mut buf = [0; 16];
    let (len, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..len], b"ok");
    for code in [WSAEACCES, WSAENOTSOCK] {
        let error = io::Error::from_raw_os_error(code);
        assert!(socket.recv_result::<()>(Err(error)).await.is_err());
        let cause = socket.accept_error(io::ErrorKind::UnexpectedEof.into());
        assert_eq!(cause.raw_os_error(), Some(code));
        assert!(socket.recv_failure.lock().is_none());
    }
    Ok(())
}

#[test]
fn udp_admission_requires_authorization_and_limits_both_budgets() {
    let admission = Admission::default();
    let now = Instant::now();
    let ip = IpAddr::from([192, 0, 2, 1]);
    assert!(!admission.allow_syn(ip, 16, now));
    admission.enabled.store(true, Ordering::Relaxed);
    for length in 0..16 {
        assert!(!admission.allow_syn(ip, length, now));
    }
    for _ in 0..16 {
        assert!(admission.allow_syn(ip, 16, now));
    }
    for _ in 0..64 {
        assert!(!admission.allow_syn(ip, 16, now));
    }
    for host in 2..50 {
        assert!(admission.allow_syn(IpAddr::from([192, 0, 2, host]), 16, now));
    }
    assert!(!admission.allow_syn(IpAddr::from([192, 0, 2, 50]), 16, now));
    assert!(admission.allow_syn(ip, 16, now + Duration::from_millis(200)));
}

#[test]
fn spoofed_syn_sources_cannot_fill_the_table_after_global_exhaustion() {
    let admission = Admission::default();
    admission.enabled.store(true, Ordering::Relaxed);
    let now = Instant::now();
    for host in 1..=9000 {
        admission.allow_syn(std::net::Ipv4Addr::from(host).into(), 16, now);
    }
    assert!(admission.allow_syn(
        IpAddr::from([192, 0, 2, 1]),
        16,
        now + Duration::from_millis(50)
    ));
}

#[test]
fn streams_use_only_listeners_and_locality_follows_the_connected_address() {
    let candidates = [
        ("203.0.113.1:1".parse().unwrap(), CandidateKind::Lan),
        ("192.168.0.2:2".parse().unwrap(), CandidateKind::Endpoint),
        ("203.0.113.1:3".parse().unwrap(), CandidateKind::Reflected),
        ("203.0.113.1:4".parse().unwrap(), CandidateKind::Observed),
    ];
    for protocol in [Transport::Tcp, Transport::Wss] {
        let addresses = dial_candidates(&candidates, protocol).collect::<Vec<_>>();
        assert_eq!(addresses, [candidates[0].0, candidates[1].0]);
        assert_eq!(direct_kind(addresses[0]), "public");
        assert_eq!(direct_kind(addresses[1]), "lan");
    }
    assert_eq!(dial_candidates(&candidates, Transport::Udp).count(), 4);
    for local in [
        "100.64.1.1:1",
        "169.254.1.1:1",
        "[fd00::1]:1",
        "[fe80::1]:1",
    ] {
        assert_eq!(direct_kind(local.parse().unwrap()), "lan");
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
