#[cfg(feature = "center")]
use crate::{
    error::{Result, conflict, invalid},
    policy::{Kind, Resource},
};
use ipnet::IpNet;
#[cfg(feature = "center")]
use rusqlite::Connection;
use std::net::IpAddr;

pub fn overlaps(a: IpNet, b: IpNet) -> bool {
    a.contains(&b) || b.contains(&a)
}

pub fn translate(address: IpAddr, range: IpNet) -> Option<IpAddr> {
    match (address, range) {
        (IpAddr::V4(ip), IpNet::V4(net)) => Some(IpAddr::V4(
            (u32::from(net.network()) | (u32::from(ip) & u32::from(net.hostmask()))).into(),
        )),
        (IpAddr::V6(ip), IpNet::V6(net)) => Some(IpAddr::V6(
            (u128::from(net.network()) | (u128::from(ip) & u128::from(net.hostmask()))).into(),
        )),
        _ => None,
    }
}

#[cfg(feature = "center")]
pub fn assign<'a>(
    db: &Connection,
    tenant: &str,
    resource: &mut Resource,
    resources: impl Iterator<Item = &'a Resource>,
    device_addresses: impl Iterator<Item = IpNet>,
) -> Result<()> {
    use ipnet::{Ipv4Net, Ipv6Net};
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut used = db
        .prepare_cached("SELECT cidr FROM pool WHERE tenant=?")?
        .query_map([tenant], |row| {
            row.get::<_, String>(0)?
                .parse::<IpNet>()
                .map_err(|_| rusqlite::Error::InvalidQuery)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    used.extend(device_addresses);
    let mut previous = None;
    for r in resources.filter(|r| r.kind != Kind::Exit) {
        if r.id == resource.id {
            if r.kind == resource.kind && r.backend == resource.backend {
                previous = r.mapped;
            }
            continue;
        }
        used.extend(r.mapped);
    }
    let backend = resource.backend.ok_or(invalid("MISSING_BACKEND"))?;
    if let Some(net) = resource.mapped.or(previous) {
        if used.into_iter().any(|taken| overlaps(taken, net)) {
            return Err(conflict("MAPPING_CONFLICT"));
        }
        resource.mapped = Some(net);
        return Ok(());
    }
    used.push(backend);
    let prefix = backend.prefix_len();
    let mut ranges: Vec<_> = used
        .iter()
        .filter_map(|net| match (net, backend) {
            (IpNet::V4(n), IpNet::V4(_)) => Some((
                u32::from(n.network()) as u128,
                u32::from(n.broadcast()) as u128,
            )),
            (IpNet::V6(n), IpNet::V6(_)) => {
                Some((u128::from(n.network()), u128::from(n.broadcast())))
            }
            _ => None,
        })
        .collect();
    ranges.sort_unstable();
    let pools: &[&str] = match backend {
        IpNet::V4(_) => &[
            "10.201.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ],
        IpNet::V6(_) => &["fd77:201::/32"],
    };
    for pool in pools {
        let base = pool.parse::<IpNet>().unwrap();
        if prefix < base.prefix_len() {
            continue;
        }
        let (mut next, end, width) = match base {
            IpNet::V4(n) => (
                u128::from(u32::from(n.network())),
                u128::from(u32::from(n.broadcast())),
                32,
            ),
            IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast()), 128),
        };
        let size = 1u128 << (width - prefix);
        if *pool == "10.201.0.0/16" && prefix >= 24 {
            next += 256;
        }
        for &(start, stop) in &ranges {
            if start > end || start >= next + size {
                break;
            }
            if stop >= next {
                next = stop
                    .saturating_add(1)
                    .checked_next_multiple_of(size)
                    .unwrap_or(u128::MAX);
                if next > end {
                    break;
                }
            }
        }
        if next > end {
            continue;
        }
        resource.mapped = Some(match backend {
            IpNet::V4(_) => Ipv4Net::new(Ipv4Addr::from(next as u32), prefix)
                .unwrap()
                .into(),
            IpNet::V6(_) => Ipv6Net::new(Ipv6Addr::from(next), prefix).unwrap().into(),
        });
        return Ok(());
    }
    Err(conflict("MAPPING_EXHAUSTED"))
}
