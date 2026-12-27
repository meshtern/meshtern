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

    fn from_peer(peer: &Peer, addr: SocketAddr) -> bool {
        let source = addr.ip().to_canonical();
        peer.endpoint.is_some_and(|ep| ep.ip() == source)
            || peer
                .observed
                .is_some_and(|observed| observed.source == source)
    }

    async fn accept(
        &self,
        shared: &Shared,
        mut stream: TcpStream,
        addr: SocketAddr,
    ) -> Result<(Peer, Established)> {
        let mut prefix = [0u8; 1];
        stream.peek(&mut prefix).await?;
        let protocol = match prefix[0] {
            b'M' => Transport::Tcp,
            0x16 => Transport::Wss,
            _ => bail!("Unknown tunnel protocol"),
        };
        let allowed =
            |peer: &Peer| peer.transports.contains(&protocol) && Self::from_peer(peer, addr);
        let local = {
            let node = shared.node.lock();
            ensure!(node.peers.values().any(allowed), "Unapproved stream source");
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
                let (stream, addr) = accepted?;
                if !shared.node.lock().peers.values().any(|peer| {
                    Streams::from_peer(peer, addr)
                        && peer.transports.iter().any(|p| *p != Transport::Udp)
                }) {
                    continue;
                }
                let shared = shared.clone();
                let local = local.clone();
                pending.spawn(async move {
                    let incoming = local.streams.accept(&shared, stream, addr);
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
