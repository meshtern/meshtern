use getifaddrs::{Address, Interface, InterfaceFlags, getifaddrs};
use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Gateway {
    pub index: u32,
    pub pmp: SocketAddrV4,
    pub ssdp: SocketAddrV4,
}

pub(super) async fn lookup(local: Ipv4Addr) -> Option<Gateway> {
    if !local.is_private() {
        return None;
    }
    tokio::time::timeout(
        super::REQUEST_TIMEOUT,
        tokio::task::spawn_blocking(move || for_address(local)),
    )
    .await
    .ok()?
    .ok()?
}

fn for_address(local: Ipv4Addr) -> Option<Gateway> {
    let mut candidates = getifaddrs().ok()?.filter(|iface| {
        iface.address == IpAddr::V4(local)
            && iface
                .flags
                .contains(InterfaceFlags::UP | InterfaceFlags::RUNNING)
            && !iface
                .flags
                .intersects(InterfaceFlags::LOOPBACK | InterfaceFlags::POINTTOPOINT)
    });
    let iface = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    let ip = default_gateway(&iface)?;
    let mask = match iface.address {
        Address::V4(address) => address.netmask?,
        _ => return None,
    };
    if !on_link(Ipv4Net::with_netmask(local, mask).ok()?, ip) {
        return None;
    }
    Some(Gateway {
        index: iface.index?,
        pmp: SocketAddrV4::new(ip, 5351),
        ssdp: SocketAddrV4::new(ip, 1900),
    })
}

fn on_link(network: Ipv4Net, ip: Ipv4Addr) -> bool {
    let host = |addr| addr != network.network() && addr != network.broadcast();
    network.network().is_private()
        && network.contains(&ip)
        && ip.is_private()
        && ip != network.addr()
        && host(ip)
        && host(network.addr())
}

#[cfg(windows)]
fn default_gateway(iface: &Interface) -> Option<Ipv4Addr> {
    let route = route_manager::RouteManager::new()
        .ok()?
        .list()
        .ok()?
        .into_iter()
        .filter(|r| {
            r.if_index() == iface.index
                && r.destination() == Ipv4Addr::UNSPECIFIED
                && r.prefix() == 0
        })
        .min_by_key(|r| r.metric().unwrap_or_default())?;
    match route.gateway()? {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

#[cfg(unix)]
fn default_gateway(iface: &Interface) -> Option<Ipv4Addr> {
    from_routes(
        &std::fs::read_to_string("/proc/net/route").ok()?,
        &iface.name,
    )
}

#[cfg(unix)]
fn from_routes(table: &str, name: &str) -> Option<Ipv4Addr> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            if fields.next()? != name || fields.next()? != "00000000" {
                return None;
            }
            let gateway = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u16::from_str_radix(fields.next()?, 16).ok()?;
            let metric = fields.nth(2)?.parse::<u32>().ok()?;
            // /proc/net/route uses native-endian hex. Require UP + GATEWAY and reject REJECT.
            if fields.next()? != "00000000" || flags & 0x203 != 0x3 {
                return None;
            }
            Some((metric, Ipv4Addr::from(gateway.to_ne_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, ip)| ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_distinct_private_host_on_the_selected_link_is_eligible() {
        let net = "192.168.3.8/24".parse().unwrap();
        assert!(on_link(net, Ipv4Addr::new(192, 168, 3, 1)));
        for invalid in ["192.168.3.0/24", "192.168.3.255/24", "192.168.3.8/0"] {
            assert!(!on_link(
                invalid.parse().unwrap(),
                Ipv4Addr::new(192, 168, 3, 1)
            ));
        }
        for ip in [
            "192.168.3.8",
            "192.168.3.0",
            "192.168.3.255",
            "192.168.2.1",
            "127.0.0.1",
            "8.8.8.8",
        ] {
            assert!(!on_link(net, ip.parse().unwrap()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn routes_must_be_live_defaults_on_the_requested_interface() {
        let table = format!(
            "eth1 00000000 0100A8C0 0003 0 0 1 00000000\n\
             eth0 00000000 0200A8C0 0203 0 0 2 00000000\n\
             eth0 00000000 0300A8C0 0001 0 0 3 00000000\n\
             eth0 00000000 0400A8C0 0003 0 0 4 00000080\n\
             eth0 00000000 0500A8C0 0003 0 0 50 00000000\n\
             eth0 00000000 {:08X} 0003 0 0 12 00000000",
            u32::from_ne_bytes([192, 168, 0, 6])
        );
        assert_eq!(
            from_routes(&table, "eth0"),
            Some(Ipv4Addr::new(192, 168, 0, 6))
        );
        assert_eq!(from_routes(&table, "eth2"), None);
    }
}
