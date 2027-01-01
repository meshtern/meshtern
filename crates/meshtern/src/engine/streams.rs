use super::{
    Shared,
    routes::Uplink,
    transport::{Established, Local, frame, payload},
};
use crate::{
    identity::tunnel_host,
    policy::{Peer, Transport},
    store::digest,
};
use anyhow::{Context, Result, bail, ensure};
use easytier_core::{
    packet::ZCPacket,
    tunnel::{
        SplitTunnel, TunnelError,
        framed::{FramedReader, FramedWriter},
    },
};
use futures::{SinkExt, StreamExt, future::ready};
use parking_lot::RwLock;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    WebSocketStream, accept_async_with_config, client_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

pub(super) struct Streams {
    pub(super) listener: TcpListener,
    uplink: RwLock<Option<Uplink>>,
    connector: TlsConnector,
    acceptor: RwLock<Option<TlsAcceptor>>,
    hint: String,
}

fn tcp(stream: TcpStream) -> SplitTunnel {
    let (reader, writer) = stream.into_split();
    (
        Box::pin(FramedReader::new(reader, 4200)),
        Box::pin(FramedWriter::new(writer)),
    )
}

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(8192)
        .write_buffer_size(0)
        .max_write_buffer_size(16384)
        .max_message_size(Some(4096))
        .max_frame_size(Some(4096))
}

fn websocket<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: WebSocketStream<S>,
) -> SplitTunnel {
    let (writer, reader) = socket.split();
    let reader = reader.filter_map(|item| {
        ready(match item {
            Ok(Message::Binary(bytes)) => Some(Ok(frame(&bytes))),
            Ok(Message::Ping(_) | Message::Pong(_)) => None,
            Ok(Message::Close(_)) => Some(Err(TunnelError::Shutdown)),
            Ok(_) => Some(Err(TunnelError::InvalidPacket(
                "Expected binary WebSocket message".into(),
            ))),
            Err(e) => Some(Err(TunnelError::Anyhow(e.into()))),
        })
    });
    let writer = writer
        .sink_map_err(|e| TunnelError::Anyhow(e.into()))
        .with(|p: ZCPacket| ready(Ok(Message::Binary(p.payload_bytes().freeze()))));
    (Box::pin(reader), Box::pin(writer))
}

impl Streams {
    pub async fn bind(
        address: SocketAddr,
        dual_stack: bool,
        ca: &str,
        public: &str,
    ) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(ca.as_bytes())?)?;
        let client = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .context("TLS not configured")?
                .clone(),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let listener = match dual_stack {
            true => {
                let tcp = TcpSocket::new_v6()?;
                socket2::SockRef::from(&tcp).set_only_v6(false)?;
                #[cfg(unix)]
                tcp.set_reuseaddr(true)?;
                tcp.bind(address)?;
                tcp.listen(1024)?
            }
            false => TcpListener::bind(address).await?,
        };
        Ok(Self {
            listener,
            uplink: RwLock::new(None),
            connector: TlsConnector::from(Arc::new(client)),
            acceptor: RwLock::new(None),
            hint: digest(public),
        })
    }

    pub fn uplink(&self) -> Option<Uplink> {
        *self.uplink.read()
    }

    pub fn update_uplink(&self, uplink: Uplink, pin_v6: bool) -> Result<bool> {
        uplink.pin(&self.listener, pin_v6)?;
        Ok(self
            .uplink
            .write()
            .replace(uplink)
            .is_some_and(|old| old != uplink))
    }

    pub fn configure(&self, certificate: &str, key: &str) -> Result<()> {
        let server = ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .context("TLS not configured")?
                .clone(),
        )
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(certificate.as_bytes())?],
            PrivateKeyDer::from_pem_slice(key.as_bytes())?,
        )?;
        *self.acceptor.write() = Some(TlsAcceptor::from(Arc::new(server)));
        Ok(())
    }

    pub async fn connect(
        &self,
        peer: &Peer,
        protocol: Transport,
        addr: SocketAddr,
    ) -> Result<SplitTunnel> {
        let socket = match addr.is_ipv4() {
            true => TcpSocket::new_v4()?,
            false => TcpSocket::new_v6()?,
        };
        self.uplink()
            .context("Missing uplink")?
            .pin(&socket, addr.is_ipv6())?;
        let mut stream = socket.connect(addr).await?;
        stream.set_nodelay(true)?;
        let mut tunnel = match protocol {
            Transport::Tcp => {
                stream.write_all(b"M").await?;
                tcp(stream)
            }
            Transport::Wss => {
                let host = tunnel_host(&peer.device);
                let tls = self
                    .connector
                    .connect(ServerName::try_from(host.clone())?, stream)
                    .await?;
                let (ws, _) = client_async_with_config(
                    format!("wss://{host}:{}/meshtern", addr.port()),
                    tls,
                    Some(config()),
                )
                .await?;
                websocket(ws)
            }
            Transport::Udp => unreachable!(),
        };
        tunnel.1.send(frame(self.hint.as_bytes())).await?;
        Ok(tunnel)
    }

    async fn accept(&self, shared: &Shared, mut stream: TcpStream) -> Result<(Peer, Established)> {
        let addr = stream.peer_addr()?;
        let mut prefix = [0u8; 1];
        stream.peek(&mut prefix).await?;
        let protocol = match prefix[0] {
            b'M' => Transport::Tcp,
            0x16 => Transport::Wss,
            _ => bail!("Unknown tunnel protocol"),
        };
        let allowed = |peer: &Peer| peer.transports.contains(&protocol);
        let local = {
            let node = shared.node.lock();
            ensure!(
                node.peers.values().any(allowed),
                "Unapproved stream protocol"
            );
            node.local.clone()
        };
        stream.set_nodelay(true)?;
        let mut tunnel = match protocol {
            Transport::Tcp => {
                stream.read_u8().await?;
                tcp(stream)
            }
            Transport::Wss => {
                let acceptor = self.acceptor.read().clone().context("No WSS certificate")?;
                let tls = acceptor.accept(stream).await?;
                websocket(accept_async_with_config(tls, Some(config())).await?)
            }
            Transport::Udp => unreachable!(),
        };
        let first = tunnel
            .0
            .next()
            .await
            .context("Stream closed before handshake")??;
        let hint = payload(&first)?;
        let peer = shared
            .node
            .lock()
            .peers
            .values()
            .find(|p| allowed(p) && digest(&p.data_key).as_bytes() == hint)
            .cloned()
            .context("No matching link")?;
        let ready = local
            .authenticate(&peer, tunnel, protocol, false, addr)
            .await?;
        Ok((peer, ready))
    }
}

pub(super) async fn serve(shared: Shared, local: Arc<Local>) -> Result<()> {
    let mut pending = JoinSet::new();
    loop {
        tokio::select! {
            accepted = local.streams.listener.accept(), if pending.len() < 128 => {
                let Some((stream, _)) = crate::client::listener_result(accepted).await? else { continue };
                if !shared.node.lock().peers.values().any(|peer| {
                    peer.transports.iter().any(|p| *p != Transport::Udp)
                }) {
                    continue;
                }
                let shared = shared.clone();
                let local = local.clone();
                pending.spawn(async move {
                    let incoming = local.streams.accept(&shared, stream);
                    let (peer, ready) = timeout(Duration::from_secs(4), incoming).await??;
                    shared.node.lock().install_link(peer, ready, false);
                    Ok::<(),anyhow::Error>(())
                });
            }
            Some(result) = pending.join_next() => {
                if let Err(e) = result? && std::env::var_os("MESHTERN_TRACE").is_some() {
                    eprintln!("Stream handshake rejected: {e:#}");
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use crate::{
        client::configure_tls,
        engine::{Node, routes::Interface, transport::Socket},
        identity::noise,
        lease::Time,
        policy::ObservedEndpoint,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use easytier_core::socket::udp::UdpSessionLayer;
    use tokio::{net::UdpSocket, sync::mpsc};

    pub(in crate::engine) async fn endpoint(device: &str, ca: &str) -> Result<(Local, Peer)> {
        let keys = noise().generate_keypair()?;
        let public = URL_SAFE_NO_PAD.encode(keys.public);
        let address = "127.0.0.1:0".parse::<SocketAddr>()?;
        let socket = Arc::new(Socket {
            udp: UdpSocket::bind(address).await?,
            dual_stack: false,
            admission: Default::default(),
            recv_failure: Default::default(),
            stun: Default::default(),
        });
        let local = Local {
            tenant: "tenant".into(),
            device: device.into(),
            binding: 1,
            private: keys.private,
            udp_hint: crate::engine::transport::udp_hint(&public),
            streams: Streams::bind(address, false, ca, &public).await?,
            layer: UdpSessionLayer::new(socket.clone()),
            socket,
            state: Default::default(),
            #[cfg(all(feature = "lab", debug_assertions))]
            observer: Default::default(),
        };
        let peer = Peer {
            wireguard: false,
            device: device.into(),
            network: "net".into(),
            membership: device.into(),
            address: "100.64.0.1".parse()?,
            binding: 1,
            data_key: public,
            endpoint: Some(local.streams.listener.local_addr()?),
            observed: None,
            local_endpoints: Vec::new(),
            reflected_endpoints: Vec::new(),
            nat_symmetric: false,
            transports: [Transport::Tcp].into(),
        };
        Ok((local, peer))
    }

    fn shared_node(server: Arc<Local>, source: Peer, tun: Interface) -> Shared {
        let mut node = Node {
            #[cfg(feature = "wireguard")]
            wireguard: None,
            #[cfg(all(test, feature = "center", feature = "wireguard", unix))]
            tun_sink: None,
            local: server.clone(),
            peers: Default::default(),
            tun,
            resolver: mpsc::channel(1).0,
            incoming: mpsc::channel(1).0,
            session: 0,
            dns_available: false,
            requests: Default::default(),
            ambiguous: Default::default(),
            dials: Default::default(),
            lan_subnets: Vec::new(),
            reachability: Default::default(),
            mapping: None,
            links: Default::default(),
            relay: Default::default(),
            selected_relays: Default::default(),
            server_version: None,
            meters: Default::default(),
            permits: Default::default(),
            flows: Default::default(),
            #[cfg(target_os = "linux")]
            router: None,
            forwarding: Default::default(),
            #[cfg(target_os = "linux")]
            destinations: Default::default(),
            conflicts: Default::default(),
            reports: Default::default(),
            checked: 0,
            serial: 0,
            stats: Default::default(),
            preference_file: Default::default(),
            preferences: Default::default(),
            exit_status: "local",
            managed_down: false,
            last_attempt: 0,
            last_error: None,
            connected: true,
        };
        node.update_peers([(source.device.clone(), source)].into());
        Shared {
            state: server.state.clone(),
            node: Arc::new(parking_lot::Mutex::new(node)),
            reconnect: Default::default(),
        }
    }

    #[tokio::test]
    async fn delayed_accept_survives_forgery_and_handshake_retry() -> Result<()> {
        use crate::engine::{relay::EndToEnd, transport::Business};
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (a, source) = endpoint("source", &ca).await?;
        let (b, target) = endpoint("target", &ca).await?;
        for rtt in [900, 1500] {
            let mut send = EndToEnd::default();
            let mut recv = EndToEnd::default();
            let open = send.poll("route", &a.private, &target, 100)?.unwrap();
            assert_ne!(open.nonce, 0);
            let accept = recv.accept(&open, &b.private, &source, 200)?;
            assert_eq!(accept.nonce, open.nonce);
            let mut forged = accept.clone();
            forged.nonce = 0;
            assert!(send.finish(&forged, 300).is_err());
            forged.nonce = open.nonce;
            forged.payload[0] ^= 1;
            assert!(send.finish(&forged, 400).is_err());
            assert!(send.poll("route", &a.private, &target, 800)?.is_none());
            if rtt > 1200 {
                let retry = send.poll("route", &a.private, &target, 1300)?.unwrap();
                assert_ne!(retry.nonce, open.nonce);
            }
            send.finish(&accept, 100 + rtt)?;
            assert_eq!(send.rtt_ms, Some(rtt));
            assert!(send.finish(&accept, 101 + rtt).is_err());
            let probe = send.seal("route", &Business::default(), 102 + rtt)?;
            recv.open(&probe, 103 + rtt)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn oversized_hop_does_not_tear_down_the_relay() -> Result<()> {
        use crate::engine::transport::{Hop, Queued};
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (server, target) = endpoint("server", &ca).await?;
        let (shared, _link, mut incoming) = linked_relay(server, target, &ca).await?;
        let permit = Arc::new(());
        for size in [4096, 4069] {
            shared.node.lock().links["relay"]
                .tx
                .try_send(Queued {
                    session: 0,
                    permit: Arc::downgrade(&permit),
                    until: i64::MAX,
                    hop: Hop {
                        payload: vec![1; size],
                        ..Default::default()
                    },
                })
                .ok()
                .context("Queue unavailable")?;
        }
        let packet = timeout(Duration::from_secs(2), incoming.recv())
            .await?
            .context("Link closed")?;
        assert_eq!(packet.hop.payload.len(), 4069);
        Ok(())
    }

    #[tokio::test]
    async fn relay_rtt_matches_only_sealed_probe_replies_and_status_compares_versions() -> Result<()>
    {
        use crate::engine::{Action, ipc, relay::EndToEnd, transport::Business};
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (a, source) = endpoint("source", &ca).await?;
        let (b, target) = endpoint("target", &ca).await?;
        let mut send = EndToEnd::default();
        let mut recv = EndToEnd::default();
        let open = send.poll("route", &a.private, &target, 100)?.unwrap();
        let accept = recv.accept(&open, &b.private, &source, 110)?;
        send.finish(&accept, 120)?;
        assert_eq!(send.rtt_ms, Some(20));
        let probe = send.poll("route", &a.private, &target, 1000)?.unwrap();
        let body = recv.open(&probe, 1005)?;
        let reply = |flow| Business {
            reply: true,
            flow,
            ..Default::default()
        };
        let stale = recv.seal("route", &reply(999), 1006)?;
        send.open(&stale, 1007)?;
        assert_eq!(send.rtt_ms, Some(20));
        let pong = recv.seal("route", &reply(body.flow), 1008)?;
        assert!(send.poll("route", &a.private, &target, 1699)?.is_none());
        let next = send.poll("route", &a.private, &target, 1700)?.unwrap();
        send.open(&pong, 1900)?;
        assert_eq!(send.rtt_ms, Some(900));
        assert!(send.open(&pong, 1901).is_err());
        let duplicate = recv.seal("route", &reply(body.flow), 1902)?;
        send.open(&duplicate, 1903)?;
        assert_eq!(send.rtt_ms, Some(900));
        let next = recv.open(&next, 1904)?;
        let pong = recv.seal("route", &reply(next.flow), 1905)?;
        send.open(&pong, 1910)?;
        assert_eq!(send.rtt_ms, Some(210));
        let shared = shared_node(
            Arc::new(a),
            target,
            Interface::vpn_service(Default::default()),
        );
        shared.node.lock().server_version = Some("999.0.0".into());
        let status = ipc::execute(shared, Action::Status).await.unwrap();
        assert_eq!(status["update_available"], true);
        assert_eq!(status["server_version"], "999.0.0");
        Ok(())
    }

    pub(in crate::engine) async fn linked_relay(
        server: Local,
        target: Peer,
        ca: &str,
    ) -> Result<(
        Shared,
        crate::engine::transport::Link,
        mpsc::Receiver<crate::engine::transport::Incoming>,
    )> {
        use crate::engine::transport::Link;
        let (relay, peer) = endpoint("relay", ca).await?;
        let server = Arc::new(server);
        let shared = shared_node(
            server.clone(),
            peer.clone(),
            Interface::vpn_service(Default::default()),
        );
        let addr = target.endpoint.unwrap();
        let stream = TcpStream::connect(addr).await?;
        let (accepted, remote) = server.streams.listener.accept().await?;
        let (local, ready) = tokio::try_join!(
            server.authenticate(&peer, tcp(accepted), Transport::Tcp, false, remote),
            relay.authenticate(&target, tcp(stream), Transport::Tcp, true, addr),
        )?;
        shared.node.lock().install_link(peer, local, false);
        let (tx, rx) = mpsc::channel(4);
        let link = Link::start(Arc::new(relay), target, ready, true, 1, tx);
        Ok((shared, link, rx))
    }

    #[cfg(feature = "center")]
    #[tokio::test]
    async fn employee_rpc_only_uses_an_active_uplink() -> Result<()> {
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (local, peer) = endpoint("client", &ca).await?;
        let tun = Interface::vpn_service(Default::default());
        let uplink = Uplink::new(peer.endpoint.unwrap(), &tun)?;
        let agent = crate::engine::Instance {
            shared: shared_node(Arc::new(local), peer, tun),
            workers: JoinSet::new(),
            worker_names: Default::default(),
        };
        assert!(agent.uplink().is_none());
        agent
            .shared
            .node
            .lock()
            .local
            .streams
            .update_uplink(uplink, false)?;
        assert!(agent.uplink() == Some(uplink));
        agent.shared.node.lock().connected = false;
        assert!(agent.uplink().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn tcp_accepts_translated_source_only_with_the_authorized_key() -> Result<()> {
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (server, target) = endpoint("server", &ca).await?;
        let (mut client, mut source) = endpoint("client", &ca).await?;
        source.endpoint = None;
        source.observed = Some(ObservedEndpoint {
            source: "192.0.2.10".parse()?,
            udp_port: None,
        });
        let tun = Interface::vpn_service(Default::default());
        client
            .streams
            .update_uplink(Uplink::new(target.endpoint.unwrap(), &tun)?, false)?;
        let server = Arc::new(server);
        let shared = shared_node(server.clone(), source.clone(), tun);
        let handshake = async |client: &Local| {
            let tunnel = client
                .streams
                .connect(&target, Transport::Tcp, target.endpoint.unwrap())
                .await?;
            let (stream, addr) = server.streams.listener.accept().await?;
            assert_ne!(addr.ip(), source.observed.unwrap().source);
            let (accepted, dialed) = tokio::join!(
                server.streams.accept(&shared, stream),
                client.authenticate(
                    &target,
                    tunnel,
                    Transport::Tcp,
                    true,
                    target.endpoint.unwrap()
                )
            );
            Ok::<_, anyhow::Error>((accepted, dialed))
        };
        let (accepted, dialed) = timeout(Duration::from_secs(4), handshake(&client)).await??;
        assert_eq!(accepted?.0, source);
        dialed?;

        // Keep the authorized hint but authenticate with a different static key.
        client.private = noise().generate_keypair()?.private;
        let (accepted, dialed) = timeout(Duration::from_secs(4), handshake(&client)).await??;
        assert_eq!(accepted.err().unwrap().to_string(), "Binding mismatch");
        assert!(dialed.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn udp_accepts_translated_source_and_rejects_unknown_or_mismatched_static() -> Result<()>
    {
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (server, mut target) = endpoint("a-satellite", &ca).await?;
        let (mut client, mut source) = endpoint("z-client", &ca).await?;
        target.transports = [Transport::Udp].into();
        target.endpoint = Some(server.socket.udp.local_addr()?);
        source.transports = [Transport::Udp].into();
        source.endpoint = None;
        source.observed = Some(ObservedEndpoint {
            source: "192.0.2.10".parse()?,
            udp_port: Some(42001),
        });
        let server = Arc::new(server);
        let shared = shared_node(
            server.clone(),
            source.clone(),
            Interface::vpn_service(Default::default()),
        );
        client
            .socket
            .admission
            .enabled
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let accept = async || {
            let session = server.layer.accept().await?;
            server.accept_udp(&shared, session).await
        };
        let candidates = target.direct_candidates();
        let handshake = async |client: &Local| {
            tokio::select! {
                accepted = accept() => accepted,
                _ = client.dial(&target, &candidates, false) => bail!("Dial ended before server accepted"),
            }
        };
        let (peer, ready) = timeout(Duration::from_secs(2), handshake(&client)).await??;
        assert_eq!(peer, source);
        assert_ne!(ready.addr.ip(), source.observed.unwrap().source);
        assert_eq!(ready.protocol, Transport::Udp);
        drop(ready);
        client.private = noise().generate_keypair()?.private;
        let error = timeout(Duration::from_secs(2), handshake(&client))
            .await?
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Binding mismatch");
        client.udp_hint = (1, 2);
        let error = timeout(Duration::from_secs(2), handshake(&client))
            .await?
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Unknown UDP peer");
        assert_eq!(server.layer.active_session_count(), 0);
        assert!(shared.node.lock().links.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn fresh_lan_candidate_upgrades_live_tcp_despite_unreachable_observed_udp() -> Result<()>
    {
        configure_tls();
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem();
        let (server, mut target) = endpoint("server", &ca).await?;
        let (client, mut source) = endpoint("client", &ca).await?;
        source.transports.insert(Transport::Udp);
        target.transports.insert(Transport::Udp);
        target.observed = Some(ObservedEndpoint {
            source: "198.51.100.1".parse()?,
            udp_port: Some(31000),
        });
        let tun = Interface::vpn_service(Default::default());
        client
            .streams
            .update_uplink(Uplink::new(target.endpoint.unwrap(), &tun)?, false)?;
        let server = Arc::new(server);
        let local = shared_node(Arc::new(client), target.clone(), tun);
        let remote = shared_node(
            server.clone(),
            source,
            Interface::vpn_service(Default::default()),
        );
        let mut listeners = JoinSet::new();
        listeners.spawn(serve(remote.clone(), server.clone()));
        listeners.spawn(crate::engine::transport::serve(
            remote.clone(),
            server.clone(),
        ));
        let dial = || {
            local.node.lock().dial_peers(
                &local,
                Time::sample(),
                &local.state.read(),
                &Default::default(),
            )
        };
        let connected = async |protocol| {
            loop {
                if local
                    .node
                    .lock()
                    .links
                    .get("server")
                    .is_some_and(|l| l.protocol == protocol && l.available(Time::sample()))
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        // The listener's TCP port has no UDP service until the LAN address arrives.
        dial();
        timeout(Duration::from_secs(6), connected(Transport::Tcp)).await?;
        let serial = local.node.lock().links["server"].serial;
        target.local_endpoints.push(server.socket.udp.local_addr()?);
        local
            .node
            .lock()
            .update_peers([(target.device.clone(), target)].into());
        assert_eq!(local.node.lock().links["server"].serial, serial);
        dial();
        timeout(Duration::from_secs(2), connected(Transport::Udp)).await?;
        let serial = local.node.lock().links["server"].serial;
        local.node.lock().uplink_changed(Time::sample());
        assert_eq!(local.node.lock().links["server"].serial, serial);
        assert_eq!(local.node.lock().links["server"].direct_kind, "lan");
        assert_eq!(remote.node.lock().links["client"].protocol, Transport::Udp);
        Ok(())
    }
}
