use super::{Shared, node::live_views};
use crate::{lease::Time, policy::Kind};
use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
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
    #[serde(default)]
    flags: Vec<String>,
}

async fn routes(v6: bool, tunnel: &str) -> Result<Vec<IpNet>> {
    let (family, forwarding) = match v6 {
        true => ("-6", "/proc/sys/net/ipv6/conf/all/forwarding"),
        false => ("-4", "/proc/sys/net/ipv4/ip_forward"),
    };
    if fs::read_to_string(forwarding)?.trim() != "1" {
        return Ok(Vec::new());
    }
    let result = Command::new("ip")
        .args(["-j", family, "route", "show", "table", "main"])
        .output()
        .await?;
    ensure!(result.status.success(), "Cannot inspect forwarding routes");
    let table: Vec<Route> = serde_json::from_slice(&result.stdout)?;
    Ok(table
        .into_iter()
        .filter(|r| {
            r.dev.as_deref().is_some_and(|d| d != tunnel && d != "lo")
                && !r
                    .flags
                    .iter()
                    .any(|flag| flag == "linkdown" || flag == "dead")
        })
        .filter_map(|r| match r.dst.as_str() {
            "default" if v6 => "::/0".parse().ok(),
            "default" => "0.0.0.0/0".parse().ok(),
            _ => r
                .dst
                .parse()
                .ok()
                .or_else(|| r.dst.parse::<std::net::IpAddr>().ok().map(IpNet::from)),
        })
        .collect())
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
        for v6 in [false, true] {
            if !gateways.values().any(|(_, net)| net.addr().is_ipv6() == v6) {
                continue;
            }
            let Ok(paths) = routes(v6, &tunnel).await else {
                continue;
            };
            for (generation, (kind, net)) in &gateways {
                if paths.iter().any(|range| {
                    range.contains(net) && (*kind == Kind::Exit || range.prefix_len() > 0)
                }) {
                    ready.insert(generation.clone());
                }
            }
        }
        let mut node = shared.node.lock();
        node.forwarding = ready;
        node.checked = at.tick;
    }
}
