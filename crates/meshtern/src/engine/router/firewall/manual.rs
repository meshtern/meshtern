use super::{Command, Endpoint, Protocol, Result, ensure};
use serde_json::Value;
use std::{collections::BTreeMap, net::Ipv4Addr};

// Only inspect paths starting at an explicit tunnel selector, never the
// general conntrack accept rule. No user-owned rules are changed.
#[derive(Default)]
pub(super) struct Rules {
    chains: BTreeMap<String, Vec<Vec<Value>>>,
    sets: BTreeMap<String, Value>,
}

async fn list(kind: &str, name: &str) -> Result<Vec<Value>> {
    let output = Command::new("nft")
        .kill_on_drop(true)
        .args(["-j", "-s", "-nn", "list", kind, "inet", "fw4", name])
        .output()
        .await?;
    ensure!(output.status.success(), "Cannot inspect fw4 input");
    let mut doc: Value = serde_json::from_slice(&output.stdout)?;
    Ok(serde_json::from_value(doc["nftables"].take())?)
}

fn target(expr: &Value) -> Option<&str> {
    expr["jump"]["target"]
        .as_str()
        .or(expr["goto"]["target"].as_str())
}

fn interface(m: &Value) -> bool {
    m["left"]["meta"]["key"] == "iifname"
}

impl Rules {
    pub(super) async fn read(tunnel: &str) -> Result<Self> {
        let mut rules = Self::default();
        let mut pending = vec!["input".to_owned()];
        while let Some(chain) = pending.pop() {
            if rules.chains.contains_key(&chain) {
                continue;
            }
            let mut entries = Vec::new();
            for mut item in list("chain", &chain).await? {
                let expr = match item.get_mut("rule").and_then(|r| r["expr"].as_array_mut()) {
                    Some(expr) => expr,
                    None => continue,
                };
                if !expr
                    .iter()
                    .any(|e| e.get("accept").is_some() || target(e).is_some())
                    || chain == "input" && !expr.iter().any(|e| interface(&e["match"]))
                    || expr.iter().any(|e| {
                        e["match"]["right"]
                            .as_str()
                            .is_some_and(|v| v.starts_with("@meshtern_input_"))
                    })
                {
                    continue;
                }
                for m in expr.iter().filter_map(|e| e.get("match")) {
                    if let Some(name) = m["right"].as_str().and_then(|s| s.strip_prefix('@'))
                        && !rules.sets.contains_key(name)
                    {
                        let set = list("set", name)
                            .await?
                            .into_iter()
                            .find_map(|mut i| i.get_mut("set").map(|s| s["elem"].take()))
                            .unwrap_or_default();
                        rules.sets.insert(name.to_owned(), set);
                    }
                }
                if expr.iter().any(|e| {
                    let m = &e["match"];
                    interface(m) && !rules.matches(m, |v| v == tunnel)
                }) {
                    continue;
                }
                pending.extend(expr.iter().filter_map(target).map(str::to_owned));
                entries.push(std::mem::take(expr));
            }
            rules.chains.insert(chain, entries);
        }
        Ok(rules)
    }

    fn matches(&self, m: &Value, check: impl Fn(&Value) -> bool) -> bool {
        let right = &m["right"];
        let values = right
            .as_str()
            .and_then(|s| s.strip_prefix('@'))
            .and_then(|name| self.sets.get(name))
            .unwrap_or(&right["set"]);
        let matched = match values.as_array() {
            Some(items) => items
                .iter()
                .any(|v| check(v.pointer("/elem/val").unwrap_or(v))),
            None => check(right),
        };
        matched != (m["op"] == "!=")
    }

    fn applies(&self, m: &Value, ep: &Endpoint) -> bool {
        let (protocol, number) = match ep.service.protocol {
            Protocol::Tcp => ("tcp", 6),
            Protocol::Udp => ("udp", 17),
            Protocol::Icmp => ("icmp", 1),
            _ => return false,
        };
        let left = &m["left"];
        let payload = &left["payload"];
        let layer = payload["protocol"].as_str().unwrap_or_default();
        let field = payload["field"].as_str().unwrap_or_default();
        if layer == "ip6" || matches!(layer, "tcp" | "udp" | "icmp" | "icmpv6") && layer != protocol
        {
            return false;
        }
        if left["meta"]["key"] == "l4proto" || (layer, field) == ("ip", "protocol") {
            return self.matches(m, |v| v == protocol || v == number);
        }
        if left["meta"]["key"] == "nfproto" {
            return self.matches(m, |v| v == "ipv4" || v == 2);
        }
        match (layer, field) {
            ("ip", "saddr") => self.matches(m, |v| address(v, ep.source)),
            ("ip", "daddr") => self.matches(m, |v| address(v, ep.destination)),
            ("tcp" | "udp" | "th", "dport") | ("icmp", "type") => {
                let first = u64::from(ep.service.port);
                let last = u64::from(ep.service.last.unwrap_or(ep.service.port));
                self.matches(m, |v| {
                    v.as_u64()
                        .is_some_and(|port| (first..=last).contains(&port))
                        || v == "echo-request" && protocol == "icmp"
                        || v["range"][0]
                            .as_u64()
                            .zip(v["range"][1].as_u64())
                            .is_some_and(|(lo, hi)| lo <= last && hi >= first)
                })
            }
            _ => true,
        }
    }

    pub(super) fn overlaps(&self, ep: &Endpoint) -> bool {
        let mut pending = vec!["input"];
        let mut seen = std::collections::HashSet::new();
        while let Some(chain) = pending.pop() {
            if !seen.insert(chain) {
                continue;
            }
            for expr in self.chains.get(chain).into_iter().flatten() {
                if expr
                    .iter()
                    .filter_map(|e| e.get("match"))
                    .all(|m| self.applies(m, ep))
                {
                    if expr.iter().any(|e| e.get("accept").is_some()) {
                        return true;
                    }
                    pending.extend(expr.iter().filter_map(target));
                }
            }
        }
        false
    }
}

fn address(v: &Value, ip: Ipv4Addr) -> bool {
    let parse = |a: &Value| a.as_str()?.parse::<Ipv4Addr>().ok();
    parse(v) == Some(ip)
        || parse(&v["prefix"]["addr"])
            .zip(v["prefix"]["len"].as_u64())
            .and_then(|(base, len)| ipnet::Ipv4Net::new(base, u8::try_from(len).ok()?).ok())
            .is_some_and(|net| net.contains(&ip))
        || parse(&v["range"][0])
            .zip(parse(&v["range"][1]))
            .is_some_and(|(a, b)| (a..=b).contains(&ip))
}
