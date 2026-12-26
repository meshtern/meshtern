use crate::policy::{Peer, Protocol};
use etherparse::{IpNumber, Ipv4Slice, Ipv6Slice, TcpHeaderSlice, UdpSlice};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub port: u16,
    pub protocol: Protocol,
}

impl Flow {
    pub fn reverse(self) -> Self {
        let (sport, port) = match (self.protocol, self.port) {
            (Protocol::Icmp, 8) => (self.sport, 0),
            (Protocol::Icmp, 0) => (self.sport, 8),
            (Protocol::Icmpv6, 128) => (self.sport, 129),
            (Protocol::Icmpv6, 129) => (self.sport, 128),
            _ => (self.port, self.sport),
        };
        Flow {
            src: self.dst,
            dst: self.src,
            sport,
            port,
            protocol: self.protocol,
        }
    }

    pub fn mapped(self, range: Option<IpNet>) -> Option<Self> {
        let Some(range) = range else {
            return Some(self);
        };
        let dst = match (self.dst, range) {
            (IpAddr::V4(ip), IpNet::V4(net)) => IpAddr::V4(
                (u32::from(net.network()) | (u32::from(ip) & u32::from(net.hostmask()))).into(),
            ),
            (IpAddr::V6(ip), IpNet::V6(net)) => IpAddr::V6(
                (u128::from(net.network()) | (u128::from(ip) & u128::from(net.hostmask()))).into(),
            ),
            _ => return None,
        };
        Some(Flow { dst, ..self })
    }
}

impl Peer {
    pub fn ip(&self, v6: bool) -> IpAddr {
        if !v6 {
            return self.address.into();
        }
        let [a, b, c, d] = self.address.octets();
        Ipv6Addr::new(
            0xfd77,
            0x4d54,
            0,
            0,
            0,
            0,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        )
        .into()
    }
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub flow: Flow,
    pub opening: bool,
    pub reset: bool,
    pub bytes: Vec<u8>,
}

impl Packet {
    pub fn parse(bytes: Vec<u8>) -> Option<Self> {
        let (src, dst, proto, data): (IpAddr, IpAddr, _, _) = match bytes.first()? >> 4 {
            4 => {
                let ip = Ipv4Slice::from_slice(&bytes).ok()?;
                let h = ip.header();
                if h.ihl() != 5
                    || h.total_len() as usize != bytes.len()
                    || ip.is_payload_fragmented()
                    || h.protocol() != ip.payload_ip_number()
                {
                    return None;
                }
                (
                    h.source_addr().into(),
                    h.destination_addr().into(),
                    h.protocol(),
                    &bytes[20..],
                )
            }
            6 => {
                let ip = Ipv6Slice::from_slice(&bytes).ok()?;
                let h = ip.header();
                if ip.is_payload_fragmented() || usize::from(h.payload_length()) + 40 != bytes.len()
                {
                    return None;
                }
                (
                    h.source_addr().into(),
                    h.destination_addr().into(),
                    h.next_header(),
                    &bytes[40..],
                )
            }
            _ => return None,
        };
        let (protocol, sport, port, opening, reset) = match proto {
            IpNumber::TCP => {
                let tcp = TcpHeaderSlice::from_slice(data).ok()?;
                (
                    Protocol::Tcp,
                    tcp.source_port(),
                    tcp.destination_port(),
                    tcp.syn() && !tcp.ack() && !tcp.rst(),
                    tcp.rst(),
                )
            }
            IpNumber::UDP => {
                let udp = UdpSlice::from_slice(data).ok()?;
                if udp.slice().len() != data.len() {
                    return None;
                }
                (
                    Protocol::Udp,
                    udp.source_port(),
                    udp.destination_port(),
                    false,
                    false,
                )
            }
            IpNumber::ICMP
                if src.is_ipv4() && data.len() >= 8 && matches!(data[0], 0 | 8) && data[1] == 0 =>
            {
                (
                    Protocol::Icmp,
                    u16::from_be_bytes([data[4], data[5]]),
                    data[0].into(),
                    data[0] == 8,
                    false,
                )
            }
            IpNumber::IPV6_ICMP
                if src.is_ipv6()
                    && data.len() >= 8
                    && matches!(data[0], 128 | 129)
                    && data[1] == 0 =>
            {
                (
                    Protocol::Icmpv6,
                    u16::from_be_bytes([data[4], data[5]]),
                    data[0].into(),
                    data[0] == 128,
                    false,
                )
            }
            _ => return None,
        };
        Some(Self {
            flow: Flow {
                src,
                dst,
                sport,
                port,
                protocol,
            },
            opening,
            reset,
            bytes,
        })
    }

    pub fn translate(&mut self, src: IpAddr, dst: IpAddr) -> Option<()> {
        if self.flow.src == src && self.flow.dst == dst {
            return Some(());
        }
        let b = &mut self.bytes;
        let start = match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                b[12..16].copy_from_slice(&s.octets());
                b[16..20].copy_from_slice(&d.octets());
                let sum = Ipv4Slice::from_slice(b)
                    .ok()?
                    .header()
                    .to_header()
                    .calc_header_checksum();
                b[10..12].copy_from_slice(&sum.to_be_bytes());
                20
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                b[8..24].copy_from_slice(&s.octets());
                b[24..40].copy_from_slice(&d.octets());
                40
            }
            _ => return None,
        };
        let data = &mut b[start..];
        let checksum = match self.flow.protocol {
            Protocol::Tcp => {
                let t = TcpHeaderSlice::from_slice(data).ok()?;
                let payload = &data[t.slice().len()..];
                let value = match (src, dst) {
                    (IpAddr::V4(s), IpAddr::V4(d)) => t
                        .calc_checksum_ipv4_raw(s.octets(), d.octets(), payload)
                        .ok()?,
                    (IpAddr::V6(s), IpAddr::V6(d)) => t
                        .calc_checksum_ipv6_raw(s.octets(), d.octets(), payload)
                        .ok()?,
                    _ => return None,
                };
                Some((16, value))
            }
            Protocol::Udp => {
                let u = UdpSlice::from_slice(data).ok()?;
                let h = u.to_header();
                let value = match (src, dst) {
                    (IpAddr::V4(s), IpAddr::V4(d)) => h
                        .calc_checksum_ipv4_raw(s.octets(), d.octets(), u.payload())
                        .ok()?,
                    (IpAddr::V6(s), IpAddr::V6(d)) => h
                        .calc_checksum_ipv6_raw(s.octets(), d.octets(), u.payload())
                        .ok()?,
                    _ => return None,
                };
                Some((6, value))
            }
            Protocol::Icmp => None,
            Protocol::Icmpv6 => {
                let (IpAddr::V6(source), IpAddr::V6(dest)) = (src, dst) else {
                    return None;
                };
                let mut sum = etherparse::checksum::Sum16BitWords::new()
                    .add_16bytes(source.octets())
                    .add_16bytes(dest.octets())
                    .add_4bytes((data.len() as u32).to_be_bytes())
                    .add_2bytes([0, 58]);
                data[2..4].fill(0);
                sum = sum.add_slice(data);
                Some((2, sum.ones_complement().to_be()))
            }
        };
        if let Some((offset, value)) = checksum {
            data[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        }
        self.flow.src = src;
        self.flow.dst = dst;
        Some(())
    }
}
