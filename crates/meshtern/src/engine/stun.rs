use super::transport::Socket;
use crate::infra::limits::RateLimit;
use easytier_core::socket::udp::VirtualUdpSocket;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::{sync::oneshot, time::timeout};

const COOKIE: [u8; 4] = 0x2112_a442u32.to_be_bytes();
const REQUEST: [u8; 2] = [0, 1];
const SUCCESS: [u8; 2] = [1, 1];
const XOR_MAPPED: [u8; 2] = [0, 0x20];
type TxId = [u8; 12];

fn message(packet: &[u8], kind: [u8; 2]) -> Option<(TxId, Option<&[u8]>)> {
    let (header, mut body) = packet.split_first_chunk::<20>()?;
    if header[..2] != kind
        || header[4..8] != COOKIE
        || usize::from(u16::from_be_bytes([header[2], header[3]])) != body.len()
    {
        return None;
    }
    let mut mapped = None;
    while !body.is_empty() {
        let (attr, rest) = body.split_first_chunk::<4>()?;
        let len = usize::from(u16::from_be_bytes([attr[2], attr[3]]));
        if attr[..2] == XOR_MAPPED && mapped.is_none() {
            mapped = Some(rest.get(..len)?);
        }
        body = rest.get(len.next_multiple_of(4)..)?;
    }
    Some((header[8..].try_into().ok()?, mapped))
}

pub(super) fn is_stun_request(packet: &[u8]) -> Option<TxId> {
    Some(message(packet, REQUEST)?.0)
}

pub(super) fn is_stun_response(packet: &[u8], expected_txid: &TxId) -> Option<SocketAddr> {
    let (txid, mapped) = message(packet, SUCCESS)?;
    if txid != *expected_txid {
        return None;
    }
    let (fields, bytes) = mapped?.split_first_chunk::<4>()?;
    let port = u16::from_be_bytes([fields[2] ^ COOKIE[0], fields[3] ^ COOKIE[1]]);
    let mut ip = [0; 16];
    for ((dest, byte), mask) in ip.iter_mut().zip(bytes).zip(&packet[4..20]) {
        *dest = byte ^ mask;
    }
    let address = match (fields[1], bytes.len()) {
        (1, 4) => IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(ip)),
        _ => return None,
    };
    Some(SocketAddr::new(address, port))
}

pub(super) fn encode_request(txid: TxId) -> [u8; 20] {
    let mut packet = [0; 20];
    packet[..2].copy_from_slice(&REQUEST);
    packet[4..8].copy_from_slice(&COOKIE);
    packet[8..].copy_from_slice(&txid);
    packet
}

pub(super) fn encode_response(txid: TxId, mapped: SocketAddr) -> Vec<u8> {
    let mut packet = Vec::with_capacity(44);
    let (family, len) = match mapped {
        SocketAddr::V4(_) => (1, 8),
        SocketAddr::V6(_) => (2, 20),
    };
    packet.extend_from_slice(&SUCCESS);
    packet.extend_from_slice(&[0, len + 4]);
    packet.extend_from_slice(&COOKIE);
    packet.extend_from_slice(&txid);
    packet.extend_from_slice(&XOR_MAPPED);
    packet.extend_from_slice(&[0, len, 0, family]);
    packet.extend_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
    match mapped.ip() {
        IpAddr::V4(ip) => packet.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => packet.extend_from_slice(&ip.octets()),
    }
    for i in 28..packet.len() {
        packet[i] ^= packet[i - 24];
    }
    packet
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mapping {
    #[default]
    Unknown,
    Consistent,
    Variable,
}

// Compare observations from independent destinations before deduplicating
// addresses. This describes the mapping only, not the NAT's filtering policy.
pub(super) fn classify(observations: impl IntoIterator<Item = SocketAddr>) -> Mapping {
    let mut v4 = observations.into_iter().filter(SocketAddr::is_ipv4);
    let first = match v4.next() {
        Some(first) => first,
        None => return Mapping::Unknown,
    };
    let mut mapping = Mapping::Unknown;
    for addr in v4 {
        if addr != first {
            return Mapping::Variable;
        }
        mapping = Mapping::Consistent;
    }
    mapping
}

pub(super) struct Binding {
    pub enabled: AtomicBool,
    global: RateLimit<()>,
    source: RateLimit<IpAddr>,
    pending: Mutex<HashMap<(TxId, SocketAddr), oneshot::Sender<SocketAddr>>>,
}

impl Default for Binding {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            global: RateLimit::new(128, Duration::from_millis(10)),
            source: RateLimit::new(8, Duration::from_secs(1)),
            pending: Mutex::default(),
        }
    }
}

impl Binding {
    fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        self.global.has_budget(&(), now) && self.source.allow(ip, now) && self.global.allow((), now)
    }
}

impl Socket {
    pub(super) async fn probe(&self, assistant: SocketAddr) -> Option<SocketAddr> {
        let txid = rand::random();
        let key = (txid, assistant);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.stun.pending.lock();
            pending.retain(|_, tx| !tx.is_closed());
            if pending.len() >= 32 {
                return None;
            }
            pending.insert(key, tx);
        }
        let result = timeout(Duration::from_secs(2), async {
            self.send_to(&encode_request(txid), assistant).await.ok()?;
            rx.await.ok()
        })
        .await;
        self.stun.pending.lock().remove(&key);
        result.ok().flatten()
    }

    pub(super) async fn handle_stun(&self, packet: &[u8], source: SocketAddr) -> bool {
        if packet.get(4..8) != Some(&COOKIE) {
            return false;
        }
        if packet.starts_with(&REQUEST) {
            let now = Instant::now();
            if self.stun.enabled.load(Ordering::Relaxed)
                && let Some(txid) = is_stun_request(packet)
                && self.stun.allow(source.ip(), now)
            {
                let _ = self.send_to(&encode_response(txid, source), source).await;
            }
            return true;
        }
        if !packet.starts_with(&SUCCESS) {
            return false;
        }
        if let Some(txid) = packet.get(8..20).and_then(|id| TxId::try_from(id).ok()) {
            let mut pending = self.stun.pending.lock();
            if let std::collections::hash_map::Entry::Occupied(entry) =
                pending.entry((txid, source))
                && let Some(mapped) = is_stun_response(packet, &txid)
            {
                let _ = entry.remove().send(mapped);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    const TXID: TxId = [
        0xb7, 0xe7, 0xa7, 1, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    ];

    #[test]
    fn spoofed_stun_sources_cannot_fill_the_table_after_global_exhaustion() {
        let binding = Binding::default();
        let now = Instant::now();
        for host in 1..=9000 {
            binding.allow(Ipv4Addr::from(host).into(), now);
        }
        assert!(binding.allow(
            IpAddr::from([192, 0, 2, 1]),
            now + Duration::from_millis(10)
        ));
    }

    #[test]
    fn binding_matches_rfc5769_xor_address_vectors() {
        let request = encode_request(TXID);
        assert_eq!(&request[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(is_stun_request(&request), Some(TXID));
        for (address, attribute) in [
            (
                "192.0.2.1:32853",
                &[0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43][..],
            ),
            (
                "[2001:db8:1234:5678:11:2233:4455:6677]:32853",
                &[
                    0, 0x20, 0, 20, 0, 2, 0xa1, 0x47, 1, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79,
                    0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
                ][..],
            ),
        ] {
            let addr = address.parse().unwrap();
            let mut packet = encode_response(TXID, addr);
            assert_eq!(&packet[20..], attribute);
            assert_eq!(is_stun_response(&packet, &TXID), Some(addr));
            packet.splice(20..20, [0x80, 0x22, 0, 1, b'x', 0, 0, 0]);
            packet[3] += 8;
            assert_eq!(is_stun_response(&packet, &TXID), Some(addr));
        }
    }

    #[test]
    fn rejects_wrong_header_transaction_and_incomplete_attributes() {
        let request = encode_request(TXID);
        let mut response = encode_response(TXID, "192.0.2.1:32853".parse().unwrap());
        assert!(is_stun_response(&response, &[0; 12]).is_none());
        for i in 0..request.len() {
            assert!(is_stun_request(&request[..i]).is_none());
        }
        for i in 0..response.len() {
            assert!(is_stun_response(&response[..i], &TXID).is_none());
        }
        for i in [0, 3, 4] {
            let mut bad = request;
            bad[i] ^= 0x80;
            assert!(is_stun_request(&bad).is_none());
            let mut bad = response.clone();
            bad[i] ^= 0x80;
            assert!(is_stun_response(&bad, &TXID).is_none());
        }
        response[23] = 9;
        assert!(is_stun_response(&response, &TXID).is_none());
    }

    async fn socket(enabled: bool) -> Socket {
        let socket = Socket {
            udp: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            dual_stack: false,
            admission: Default::default(),
            recv_failure: Default::default(),
            stun: Binding::default(),
        };
        socket.stun.enabled.store(enabled, Ordering::Relaxed);
        socket
    }

    #[tokio::test]
    async fn two_satellites_reflect_the_tunnel_socket_and_preserve_datagrams() {
        let client = socket(false).await;
        let east = socket(true).await;
        let west = socket(true).await;
        let local = client.local_addr().unwrap();
        let exchange = async {
            let (a, b) = tokio::join!(
                client.probe(east.local_addr().unwrap()),
                client.probe(west.local_addr().unwrap())
            );
            assert_eq!((a, b), (Some(local), Some(local)));
            assert_eq!(classify([a.unwrap(), b.unwrap()]), Mapping::Consistent);
            assert!(client.stun.pending.lock().is_empty());
            client
                .send_to(b"tunnel", east.local_addr().unwrap())
                .await
                .unwrap();
            client
                .send_to(b"tunnel", west.local_addr().unwrap())
                .await
                .unwrap();
            east.send_to(b"tunnel", local).await.unwrap();
        };
        let receive = async |socket: &Socket| {
            let mut bytes = [0; 128];
            let (n, _) = socket.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"tunnel");
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(exchange, receive(&east), receive(&west), receive(&client));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ordinary_device_consumes_requests_without_replying() {
        let device = socket(false).await;
        let sender = socket(false).await;
        let addr = device.local_addr().unwrap();
        sender.send_to(&encode_request(TXID), addr).await.unwrap();
        sender.send_to(b"normal", addr).await.unwrap();
        let mut bytes = [0; 128];
        let (n, _) = timeout(Duration::from_secs(1), device.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], b"normal");
        assert!(
            timeout(Duration::from_millis(100), sender.udp.recv_from(&mut bytes))
                .await
                .is_err()
        );
    }

    #[test]
    fn mapping_needs_two_ipv4_destinations_and_compares_address_and_port() {
        let first = "192.0.2.1:41234".parse().unwrap();
        let second = "192.0.2.1:41235".parse().unwrap();
        let other = "192.0.2.2:41234".parse().unwrap();
        let v6 = "[2001:db8::1]:31000".parse().unwrap();
        assert_eq!(classify([]), Mapping::Unknown);
        assert_eq!(classify([first, v6]), Mapping::Unknown);
        assert_eq!(classify([first, first]), Mapping::Consistent);
        assert_eq!(classify([first, second]), Mapping::Variable);
        assert_eq!(classify([first, other, first]), Mapping::Variable);
    }
}
