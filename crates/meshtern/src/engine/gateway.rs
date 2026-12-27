use super::{Shared, node::live_views};
use crate::{lease::Time, policy::Kind};
use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::IpAddr,
    time::Duration,
};
use tokio::{
    process::Command,
    time::{MissedTickBehavior, interval},
};

#[derive(Deserialize)]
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
}

impl Destinations {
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

async fn routes(family: &str, tunnel: &str, destinations: &mut Destinations) -> Result<Vec<IpNet>> {
    let result = Command::new("ip")
        .args(["-j", family, "route", "show", "table", "all"])
        .output()
        .await?;
    ensure!(result.status.success(), "Cannot inspect forwarding routes");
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

pub async fn monitor(shared: Shared, tunnel: String) -> Result<()> {
    let mut timer = interval(Duration::from_millis(600));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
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
            let (family, forwarding) = match v6 {
                true => ("-6", "/proc/sys/net/ipv6/conf/all/forwarding"),
                false => ("-4", "/proc/sys/net/ipv4/ip_forward"),
            };
            let Ok(paths) = routes(family, &tunnel, &mut destinations).await else {
                continue;
            };
            let can_route = fs::read_to_string(forwarding).is_ok_and(|s| s.trim() == "1");
            for (generation, (kind, net)) in &gateways {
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
        let mut node = shared.node.lock();
        node.destinations = destinations;
        node.forwarding = ready;
        node.checked = at.tick;
    }
}
