//! Windows subnet flows terminate on a per-session IP stack and a pinned LAN socket.
use super::packet::{Flow, Packet};
use crate::policy::Protocol;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr},
};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    task::JoinHandle,
    time::{sleep, timeout},
};

pub(super) type Reply = (mpsc::WeakSender<Vec<u8>>, Packet);

pub(super) struct Proxy {
    input: mpsc::Sender<Vec<u8>>,
    worker: JoinHandle<io::Result<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct Bridge {
    input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Reply>,
    source: mpsc::WeakSender<Vec<u8>>,
}

impl Proxy {
    pub(super) fn start(flow: Flow, _index: u32, output: mpsc::Sender<Reply>) -> Option<Self> {
        if !matches!(flow.protocol, Protocol::Tcp | Protocol::Udp) {
            return None;
        }
        static SLOTS: Semaphore = Semaphore::const_new(1024);
        let slot = SLOTS.try_acquire().ok()?;
        let (input, rx) = mpsc::channel(64);
        let bridge = Bridge {
            input: rx,
            output,
            source: input.downgrade(),
        };
        let dst = SocketAddr::new(flow.dst, flow.port);
        let worker = tokio::spawn(async move {
            let _slot = slot;
            match flow.protocol {
                Protocol::Tcp => {
                    let socket = match dst {
                        SocketAddr::V4(_) => TcpSocket::new_v4()?,
                        SocketAddr::V6(_) => TcpSocket::new_v6()?,
                    };
                    #[cfg(windows)]
                    super::windows::pin(&socket, _index, dst.is_ipv6())?;
                    let stream = timeout(Duration::from_secs(10), socket.connect(dst)).await??;
                    bridge.tcp(stream, dst).await
                }
                Protocol::Udp => {
                    let socket =
                        UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
                    #[cfg(windows)]
                    crate::client::configure_udp(&socket)?;
                    #[cfg(windows)]
                    super::windows::pin(&socket, _index, dst.is_ipv6())?;
                    socket.connect(dst).await?;
                    bridge.udp(socket, flow).await
                }
                _ => unreachable!(),
            }
        });
        Some(Self { input, worker })
    }

    pub(super) fn send(&self, packet: Vec<u8>) -> Option<()> {
        self.input.try_send(packet).ok()
    }
}

impl Bridge {
    fn reply(&self, bytes: Vec<u8>) {
        if let Some(packet) = Packet::parse(bytes) {
            let _ = self.output.try_send((self.source.clone(), packet));
        }
    }

    async fn udp(mut self, socket: UdpSocket, flow: Flow) -> io::Result<()> {
        let header = if flow.dst.is_ipv4() { 28 } else { 48 };
        let mut buffer = [0; 4096];
        loop {
            tokio::select! {
                Some(packet) = self.input.recv() => {
                    socket.send(&packet[header..]).await?;
                }
                size = socket.recv(&mut buffer) => {
                    let Some(size) = crate::client::listener_result(size).await? else { continue };
                    if size + header > super::transport::MAX_IP_PACKET { continue }
                    let builder = match (flow.dst, flow.src) {
                        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) =>
                            etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64),
                        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) =>
                            etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 64),
                        _ => unreachable!(),
                    }.udp(flow.port, flow.sport);
                    let mut bytes = Vec::new();
                    builder.write(&mut bytes, &buffer[..size]).map_err(io::Error::other)?;
                    self.reply(bytes);
                }
            }
        }
    }

    async fn tcp(mut self, mut stream: TcpStream, dst: SocketAddr) -> io::Result<()> {
        let mut device = VirtualIp::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(dst.ip().into(), 0)).unwrap());
        let buffer = || tcp::SocketBuffer::new(vec![0; 65535]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.listen(dst).map_err(io::Error::other)?;
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        let mut write_closed = false;
        let mut read_closed = false;
        loop {
            let now = Instant::now();
            iface.poll(now, &mut device, &mut sockets);
            for bytes in device.output.drain(..) {
                self.reply(bytes);
            }
            let delay = iface
                .poll_delay(now, &sockets)
                .map_or(Duration::from_secs(60), Duration::from);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if !socket.is_open() {
                return Ok(());
            }
            if !write_closed && !socket.may_recv() && socket.state() == tcp::State::CloseWait {
                stream.shutdown().await?;
                write_closed = true;
            }
            tokio::select! {
                Some(bytes) = self.input.recv() => device.input = Some(bytes),
                _ = sleep(delay) => {}
                ready = stream.readable(), if !read_closed && socket.can_send() => {
                    ready?;
                    let result = socket.send(|data| {
                        let read = stream.try_read(data);
                        (read.as_ref().copied().unwrap_or_default(), read)
                    }).map_err(io::Error::other)?;
                    match result {
                        Ok(0) => {
                            read_closed = true;
                            socket.close();
                        }
                        Err(e) if e.kind() != io::ErrorKind::WouldBlock => socket.abort(),
                        _ => {}
                    }
                }
                ready = stream.writable(), if socket.can_recv() => {
                    ready?;
                    let result = socket.recv(|data| {
                        let written = stream.try_write(data);
                        (written.as_ref().copied().unwrap_or_default(), written)
                    }).map_err(io::Error::other)?;
                    if result.is_err_and(|e| e.kind() != io::ErrorKind::WouldBlock) {
                        socket.abort();
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct VirtualIp {
    input: Option<Vec<u8>>,
    output: Vec<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl Device for VirtualIp {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps
    }

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.input.take()?), Tx(&mut self.output)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.output))
    }
}

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.0.push(bytes);
        result
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use etherparse::{PacketBuilder, TcpHeaderSlice};
    use tokio::{io::AsyncReadExt, net::TcpListener};

    #[tokio::test]
    async fn proxy_exchanges_udp_datagrams_with_the_original_tuple() -> anyhow::Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let mut bytes = Vec::new();
        PacketBuilder::ipv4([100, 64, 0, 1], [127, 0, 0, 1], 64)
            .udp(40001, backend.local_addr()?.port())
            .write(&mut bytes, b"query")?;
        let packet = Packet::parse(bytes).unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let proxy = Proxy::start(packet.flow, 0, tx).unwrap();
        proxy.send(packet.bytes).unwrap();
        timeout(Duration::from_secs(3), async {
            let mut buf = [0; 32];
            let (n, src) = backend.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"query");
            backend
                .send_to(&[0; crate::engine::transport::MAX_IP_PACKET], src)
                .await
                .unwrap();
            backend.send_to(b"reply", src).await.unwrap();
            let (_, reply) = rx.recv().await.unwrap();
            assert_eq!(reply.flow, packet.flow.reverse());
            assert_eq!(&reply.bytes[28..], b"reply");
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn proxy_terminates_tcp_and_relays_both_directions() -> anyhow::Result<()> {
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let port = backend.local_addr()?.port();
        let header = |seq| {
            PacketBuilder::ipv4([100, 64, 0, 1], [127, 0, 0, 1], 64).tcp(40002, port, seq, 4096)
        };
        let mut bytes = Vec::new();
        header(100).syn().write(&mut bytes, &[])?;
        let packet = Packet::parse(bytes).unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let proxy = Proxy::start(packet.flow, 0, tx).unwrap();
        proxy.send(packet.bytes).unwrap();
        timeout(Duration::from_secs(3), async {
            let (mut stream, _) = backend.accept().await.unwrap();
            let (_, reply) = rx.recv().await.unwrap();
            assert_eq!(reply.flow, packet.flow.reverse());
            let syn = TcpHeaderSlice::from_slice(&reply.bytes[20..]).unwrap();
            assert!(syn.syn() && syn.ack());
            let mut bytes = Vec::new();
            header(101)
                .ack(syn.sequence_number().wrapping_add(1))
                .write(&mut bytes, b"hello")
                .unwrap();
            proxy.send(bytes).unwrap();
            let mut buf = [0; 5];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            stream.write_all(b"world").await.unwrap();
            loop {
                let (_, reply) = rx.recv().await.unwrap();
                if reply.bytes.ends_with(b"world") {
                    break;
                }
            }
        })
        .await?;
        Ok(())
    }
}
