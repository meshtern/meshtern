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
    listener: TcpListener,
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

    pub async fn connect(&self, peer: &Peer, protocol: Transport) -> Result<SplitTunnel> {
        let addr = peer.endpoint.context("No stream endpoint")?;
        let socket = match addr.is_ipv4() {
            true => TcpSocket::new_v4()?,
            false => TcpSocket::new_v6()?,
        };
        self.uplink
            .read()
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
        let ready = local.authenticate(&peer, tunnel, protocol, false).await?;
        Ok((peer, ready))
    }
}

pub(super) async fn serve(shared: Shared, local: Arc<Local>) -> Result<()> {
    let mut pending = JoinSet::new();
    loop {
        tokio::select! {
            accepted = local.streams.listener.accept(), if pending.len() < 128 => {
                let (stream, _) = accepted?;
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
                    shared.node.lock().accept_stream(peer, ready);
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
mod tests {
    use super::*;
    use crate::{
        client::configure_tls,
        engine::{Node, routes::Interface, transport::Socket},
        identity::noise,
        policy::ObservedEndpoint,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use easytier_core::socket::udp::UdpSessionLayer;
    use tokio::{net::UdpSocket, sync::mpsc};

    async fn endpoint(device: &str, ca: &str) -> Result<(Local, Peer)> {
        let keys = noise().generate_keypair()?;
        let public = URL_SAFE_NO_PAD.encode(keys.public);
        let address = "127.0.0.1:0".parse::<SocketAddr>()?;
        let socket = Arc::new(Socket {
            udp: UdpSocket::bind(address).await?,
            dual_stack: false,
            candidates: Default::default(),
            stun: Default::default(),
        });
        let local = Local {
            tenant: "tenant".into(),
            device: device.into(),
            binding: 1,
            private: keys.private,
            streams: Streams::bind(address, false, ca, &public).await?,
            layer: UdpSessionLayer::new(socket.clone()),
            socket,
            state: Default::default(),
            #[cfg(all(feature = "lab", debug_assertions))]
            observer: Default::default(),
        };
        let peer = Peer {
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
        let node = Node {
            local: server.clone(),
            peers: [(source.device.clone(), source.clone())].into(),
            tun,
            resolver: mpsc::channel(1).0,
            incoming: mpsc::channel(1).0,
            session: 0,
            dns_available: false,
            requests: Default::default(),
            ambiguous: Default::default(),
            reverse_after: Default::default(),
            links: Default::default(),
            relay: Default::default(),
            meters: Default::default(),
            permits: Default::default(),
            flows: Default::default(),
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
        let shared = Shared {
            state: server.state.clone(),
            node: Arc::new(parking_lot::Mutex::new(node)),
            reconnect: Default::default(),
        };
        let handshake = async |client: &Local| {
            let tunnel = client.streams.connect(&target, Transport::Tcp).await?;
            let (stream, addr) = server.streams.listener.accept().await?;
            assert_ne!(addr.ip(), source.observed.unwrap().source);
            let (accepted, dialed) = tokio::join!(
                server.streams.accept(&shared, stream),
                client.authenticate(&target, tunnel, Transport::Tcp, true)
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
}
