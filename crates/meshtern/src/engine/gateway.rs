use super::{Shared, node::live_views};
use crate::{lease::Time, policy::Kind};
use anyhow::Result;
use ipnet::IpNet;

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::Duration,
};
use tokio::time::{MissedTickBehavior, interval};

#[cfg(target_os = "linux")]
#[derive(serde::Deserialize)]
struct Route {
    dst: String,
    dev: Option<String>,
    gateway: Option<IpAddr>,
    table: Option<serde_json::Value>,
    #[serde(default)]
    flags: Vec<String>,
}

#[derive(Default)]
pub(super) struct Destinations {
    local: Vec<IpNet>,
    connected: Vec<IpNet>,
    #[cfg(any(windows, test))]
    physical: Vec<(IpNet, u32, u64)>,
}

impl Destinations {
    #[cfg(target_os = "linux")]
    pub(super) fn owns(&self, ip: std::net::Ipv4Addr) -> bool {
        self.local.contains(&IpNet::from(IpAddr::V4(ip)))
    }

    pub(super) fn allows(&self, kind: Kind, dst: IpAddr) -> bool {
        let ip = dst.to_canonical();
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || self.local.iter().any(|net| net.contains(&ip))
        {
            return false;
        }
        if kind == Kind::Subnet {
            return true;
        }
        if self.connected.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        match ip {
            IpAddr::V4(v) => {
                let [a, b, ..] = v.octets();
                a != 0
                    && a < 224
                    && !v.is_private()
                    && !v.is_link_local()
                    && !(a == 100 && (64..128).contains(&b))
            }
            IpAddr::V6(v) => !v.is_unique_local() && !v.is_unicast_link_local(),
        }
    }
}

#[cfg(target_os = "linux")]
async fn routes(v6: bool, tunnel: &str, destinations: &mut Destinations) -> Result<Vec<IpNet>> {
    let family = if v6 { "-6" } else { "-4" };
    let result = tokio::process::Command::new("ip")
        .args(["-j", family, "route", "show", "table", "all"])
        .output()
        .await?;
    anyhow::ensure!(result.status.success(), "Cannot inspect forwarding routes");
    let table: Vec<Route> = serde_json::from_slice(&result.stdout)?;
    let mut paths = Vec::new();
    for route in table {
        let dst = match route.dst.as_str() {
            "default" if family == "-6" => "::/0",
            "default" => "0.0.0.0/0",
            prefix => prefix,
        };
        let prefix = dst
            .parse::<IpNet>()
            .or_else(|_| dst.parse::<IpAddr>().map(IpNet::from))?;
        if route
            .table
            .as_ref()
            .is_some_and(|t| t == "local" || t == 255)
        {
            destinations.local.push(prefix);
            continue;
        }
        if route.table.is_some_and(|t| t != "main" && t != 254)
            || route
                .dev
                .as_deref()
                .is_none_or(|d| d == tunnel || d == "lo")
            || route
                .flags
                .iter()
                .any(|flag| flag == "linkdown" || flag == "dead")
        {
            continue;
        }
        if route.gateway.is_none() && prefix.prefix_len() != 0 {
            destinations.connected.push(prefix);
        }
        paths.push(prefix);
    }
    Ok(paths)
}

#[cfg(any(windows, test))]
impl Destinations {
    fn windows_route(
        &mut self,
        prefix: IpNet,
        index: u32,
        tunnel: u32,
        loopback: bool,
        on_link: bool,
        metric: u64,
    ) {
        if index == tunnel
            || loopback
            || prefix.prefix_len() == 0
            || prefix.addr().is_loopback()
            || prefix.addr().is_multicast()
        {
            return;
        }
        if on_link {
            self.connected.push(prefix);
        }
        self.physical.push((prefix, index, metric));
    }

    pub(super) fn interface(&self, ip: IpAddr) -> Option<u32> {
        if !self.allows(Kind::Subnet, ip) {
            return None;
        }
        self.physical
            .iter()
            .filter(|(prefix, _, _)| prefix.contains(&ip))
            .min_by_key(|(prefix, _, metric)| (std::cmp::Reverse(prefix.prefix_len()), *metric))
            .map(|(_, index, _)| *index)
    }
}

#[cfg(windows)]
async fn routes(v6: bool, tunnel: &str, destinations: &mut Destinations) -> Result<Vec<IpNet>> {
    use super::windows::{check, interface_index};
    use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

    fn address(value: SOCKADDR_INET) -> IpAddr {
        unsafe {
            match value.si_family {
                AF_INET => value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes().into(),
                _ => value.Ipv6.sin6_addr.u.Byte.into(),
            }
        }
    }

    let family = if v6 { AF_INET6 } else { AF_INET };
    let tunnel = interface_index(tunnel)?;
    let mut local = std::ptr::null_mut();
    let mut table = std::ptr::null_mut();
    unsafe {
        check(GetUnicastIpAddressTable(family, &mut local))?;
        for row in std::slice::from_raw_parts((*local).Table.as_ptr(), (*local).NumEntries as usize)
        {
            destinations.local.push(address(row.Address).into());
        }
        FreeMibTable(local.cast());

        check(GetIpForwardTable2(family, &mut table))?;
        for row in std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        {
            let dst = row.DestinationPrefix;
            let Ok(prefix) = IpNet::new(address(dst.Prefix), dst.PrefixLength) else {
                continue;
            };
            let mut interface = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceLuid: row.InterfaceLuid,
                ..Default::default()
            };
            if row.ValidLifetime == 0
                || GetIpInterfaceEntry(&mut interface) != 0
                || !interface.Connected
            {
                continue;
            }
            destinations.windows_route(
                prefix,
                row.InterfaceIndex,
                tunnel,
                row.Loopback,
                address(row.NextHop).is_unspecified(),
                u64::from(row.Metric) + u64::from(interface.Metric),
            );
        }
        FreeMibTable(table.cast());
    }
    Ok(destinations.physical.iter().map(|r| r.0).collect())
}

pub async fn monitor(shared: Shared, tunnel: String) -> Result<()> {
    let mut timer = interval(Duration::from_millis(600));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    #[cfg(target_os = "linux")]
    let router = {
        let node = shared.node.lock();
        node.router
            .as_ref()
            .map(|r| (r.config.clone(), node.tun.adapter.clone()))
    };
    #[cfg(target_os = "linux")]
    let mut installed = HashSet::new();
    loop {
        timer.tick().await;
        let at = Time::sample();
        let gateways: HashMap<_, _> = live_views(&shared.state.read())
            .flat_map(|v| {
                v.view
                    .incoming
                    .iter()
                    .filter(move |i| i.grant.kind != Kind::Device && v.valid(&i.grant.limit, at))
            })
            .map(|i| {
                (
                    i.grant.generation.clone(),
                    (i.grant.kind, i.backend.unwrap_or(i.grant.destination)),
                )
            })
            .collect();
        let mut ready = HashSet::new();
        let mut destinations = Destinations::default();
        for v6 in [false, true] {
            if !gateways.values().any(|(_, net)| net.addr().is_ipv6() == v6) {
                continue;
            }
            let Ok(paths) = routes(v6, &tunnel, &mut destinations).await else {
                continue;
            };
            #[cfg(target_os = "linux")]
            let can_route = std::fs::read_to_string(match v6 {
                true => "/proc/sys/net/ipv6/conf/all/forwarding",
                false => "/proc/sys/net/ipv4/ip_forward",
            })
            .is_ok_and(|s| s.trim() == "1");
            for (generation, (kind, net)) in &gateways {
                #[cfg(windows)]
                if *kind == Kind::Exit {
                    continue;
                }
                #[cfg(target_os = "linux")]
                if *kind != Kind::Dns && !can_route {
                    continue;
                }
                if paths.iter().any(|range| {
                    range.contains(net) && (*kind == Kind::Exit || range.prefix_len() > 0)
                }) {
                    ready.insert(generation.clone());
                }
            }
        }
        #[cfg(target_os = "linux")]
        let applied = match &router {
            Some((config, adapter)) => {
                let addresses = config.lan_addresses(adapter, &destinations, &ready);
                let mut plan =
                    config.plan(&shared.state.read(), &addresses, &ready, Time::sample());
                if let Some(router) = &mut shared.node.lock().router {
                    router.stage(&plan);
                }
                let success = plan.apply(&tunnel, &mut installed).await;
                Some((plan, success))
            }
            None => None,
        };
        let mut node = shared.node.lock();
        #[cfg(target_os = "linux")]
        if let (Some(router), Some((plan, success))) = (&mut node.router, applied) {
            router.publish(plan, success);
        }
        node.destinations = destinations;
        node.forwarding = ready;
        node.checked = at.tick;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_routes_require_non_tunnel_paths_and_exclude_local_targets() {
        let mut destinations = Destinations::default();
        destinations.local.push("10.1.0.2/32".parse().unwrap());
        for (net, index, loopback, on_link, metric) in [
            ("0.0.0.0/0", 4, false, false, 1),
            ("10.1.0.0/16", 4, false, true, 5),
            ("10.1.1.0/24", 7, false, false, 20),
            ("10.1.1.0/24", 5, false, false, 10),
            ("10.2.0.0/16", 8, false, true, 1),
            ("127.0.0.0/8", 1, true, true, 1),
            ("fd01::/64", 9, false, true, 1),
        ] {
            destinations.windows_route(net.parse().unwrap(), index, 8, loopback, on_link, metric);
        }
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(destinations.interface(ip("10.1.1.9")), Some(5));
        assert_eq!(destinations.interface(ip("fd01::3")), Some(9));
        for dst in ["10.2.0.3", "127.0.0.1", "8.8.8.8"] {
            assert_eq!(destinations.interface(ip(dst)), None);
        }
        assert!(destinations.allows(Kind::Subnet, ip("10.1.0.3")));
        assert!(!destinations.allows(Kind::Exit, ip("10.1.0.3")));
        for dst in ["10.1.0.2", "::ffff:10.1.0.2", "127.0.0.1", "::1", "ff02::1"] {
            assert!(!destinations.allows(Kind::Subnet, ip(dst)));
            assert_eq!(destinations.interface(ip(dst)), None);
        }
    }
}
