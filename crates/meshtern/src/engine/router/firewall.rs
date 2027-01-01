use super::{Endpoint, Plan};
use crate::{lease::Time, policy::Protocol};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write,
    fs::{File, TryLockError},
    io::ErrorKind,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::Command,
    time::{sleep, timeout},
};

mod manual;

const FLUSH: &str = "flush set inet fw4 meshtern_input_tcp\n\
                     flush set inet fw4 meshtern_input_udp\n\
                     flush set inet fw4 meshtern_input_ping\n";

fn hooks(tunnel: &str, listing: &str) -> Result<(String, bool)> {
    ensure!(
        !tunnel.is_empty()
            && tunnel.len() <= 15
            && tunnel
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
        "Invalid router tunnel"
    );
    let interface = format!("iifname \"{tunnel}\"");
    let expected = [
        format!("{interface} ip saddr . ip daddr . tcp dport @meshtern_input_tcp counter accept"),
        format!("{interface} ip saddr . ip daddr . udp dport @meshtern_input_udp counter accept"),
        format!("{interface} icmp type 8 ip saddr . ip daddr @meshtern_input_ping counter accept"),
    ];
    let mut found = [None; 3];
    let mut reject = None;
    let mut inspect = false;
    let name = format!("\"{tunnel}\"");
    let excluded = format!("iifname != {name}");
    for line in listing.lines() {
        if let Some((rule, handle)) = line.trim().rsplit_once(" # handle ") {
            let handle = handle.parse::<u64>()?;
            if let Some(index) = expected.iter().position(|owned| rule == owned) {
                ensure!(found[index].is_none(), "Duplicate MeshTern input rule");
                found[index] = Some((handle, reject));
                continue;
            }
            ensure!(reject.is_none(), "Unexpected rule after default reject");
            if rule == "jump handle_reject" {
                reject = Some(handle);
            }
            let rule = rule.split(" comment ").next().unwrap();
            inspect |= rule.contains("iifname ")
                && !rule.contains(&excluded)
                && (rule.contains(&name) || rule.contains("iifname @"))
                && rule
                    .split_whitespace()
                    .any(|word| matches!(word, "accept" | "jump" | "goto"));
        }
    }
    let mut batch = String::new();
    for (rule, seen) in expected.iter().zip(found) {
        // Older fw4 places chain-post/input after the final reject.
        let (handle, pivot) = seen.ok_or_else(|| anyhow::anyhow!("Missing MeshTern input rule"))?;
        if let Some(pivot) = pivot {
            writeln!(batch, "delete rule inet fw4 input handle {handle}")?;
            writeln!(batch, "insert rule inet fw4 input position {pivot} {rule}")?;
        }
    }
    Ok((batch, inspect))
}

// nft interval sets reject overlapping elements. Split only at policy boundaries
// and keep the longest live authorization for each distinct port interval.
fn write_elements(batch: &mut String, elements: BTreeMap<Endpoint, i64>) -> Result<()> {
    let mut groups = BTreeMap::new();
    for (endpoint, ttl) in elements {
        let Endpoint {
            source,
            destination,
            service,
        } = endpoint;
        let protocol = match service.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => {
                writeln!(
                    batch,
                    "add element inet fw4 meshtern_input_ping {{ {source} . {destination} timeout {ttl}ms }}"
                )?;
                continue;
            }
            _ => anyhow::bail!("Unsupported router service"),
        };
        let events = groups
            .entry((source, destination, protocol))
            .or_insert_with(BTreeMap::<u32, Vec<_>>::new);
        let end = u32::from(service.last.unwrap_or(service.port)) + 1;
        events
            .entry(u32::from(service.port))
            .or_default()
            .push((ttl, true));
        events.entry(end).or_default().push((ttl, false));
    }
    for ((source, destination, protocol), events) in groups {
        let mut active = BTreeMap::<i64, usize>::new();
        let mut start = 0;
        let mut ttl = 0;
        for (port, changes) in events {
            for (limit, add) in changes {
                if add {
                    *active.entry(limit).or_default() += 1;
                    continue;
                }
                let count = active.get_mut(&limit).unwrap();
                *count -= 1;
                if *count == 0 {
                    active.remove(&limit);
                }
            }
            let next = active.keys().next_back().copied().unwrap_or(0);
            if next == ttl {
                continue;
            }
            if ttl > 0 {
                let ports = match port - start {
                    1 => start.to_string(),
                    _ => format!("{start}-{}", port - 1),
                };
                writeln!(
                    batch,
                    "add element inet fw4 meshtern_input_{protocol} {{ {source} . {destination} . {ports} timeout {ttl}ms }}"
                )?;
            }
            start = port;
            ttl = next;
        }
    }
    Ok(())
}

impl Plan {
    async fn synchronize(&mut self, tunnel: &str) -> Result<()> {
        // fw4 replaces input handles on reload. Keep its lock across both nft calls.
        let lock = match File::open("/var/run/fw4.lock") {
            Ok(file) => Some(file),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(file) = &lock {
            while let Err(error) = file.try_lock() {
                if let TryLockError::Error(error) = error {
                    return Err(error.into());
                }
                sleep(Duration::from_millis(10)).await;
            }
        }
        let output = Command::new("nft")
            .kill_on_drop(true)
            .args(["-a", "-s", "-nn", "list", "chain", "inet", "fw4", "input"])
            .output()
            .await?;
        ensure!(output.status.success(), "Cannot read fw4 input");
        let (mut batch, inspect) = hooks(tunnel, std::str::from_utf8(&output.stdout)?)?;
        let manual = match inspect && !self.entries.is_empty() {
            true => manual::Rules::read(tunnel).await?,
            false => manual::Rules::default(),
        };
        batch.push_str(FLUSH);
        let now = Time::sample().tick;
        let mut elements = BTreeMap::<Endpoint, i64>::new();
        self.entries.retain(|(generation, endpoint), lease| {
            let ttl = (lease.until - now).min(2500);
            let report = self.reports.get_mut(&lease.network).unwrap();
            let grant = lease
                .service_index
                .map(|index| &mut report.status.grants[index]);
            if ttl <= 0 {
                report.status.state = "blocked".into();
                match grant {
                    Some(g) => {
                        g.state = "blocked".into();
                        g.lan_addresses.clear();
                    }
                    None => {
                        report
                            .gateway_failures
                            .insert(generation.clone(), "ROUTER_SERVICE_DENIED");
                    }
                }
                return false;
            }
            if manual.overlaps(endpoint) {
                if report.status.state == "applied" {
                    report.status.state = "manual".into();
                }
                match grant {
                    Some(g) if g.state == "applied" => g.state = "manual".into(),
                    None => {
                        report
                            .gateway_failures
                            .insert(generation.clone(), "ROUTER_MANUAL_RULE");
                    }
                    _ => {}
                }
            }
            elements
                .entry(*endpoint)
                .and_modify(|old| *old = (*old).max(ttl))
                .or_insert(ttl);
            true
        });
        write_elements(&mut batch, elements)?;
        let mut nft = Command::new("nft")
            .args(["-f", "-"])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        nft.stdin
            .take()
            .unwrap()
            .write_all(batch.as_bytes())
            .await?;
        ensure!(
            nft.wait().await?.success(),
            "Cannot install router authorization"
        );
        Ok(())
    }

    pub(in crate::engine) async fn apply(
        &mut self,
        tunnel: &str,
        installed: &mut HashSet<String>,
    ) -> bool {
        if self.entries.is_empty() && installed.is_empty() {
            return true;
        }
        if matches!(
            timeout(Duration::from_millis(500), self.synchronize(tunnel)).await,
            Ok(Ok(()))
        ) {
            *installed = self
                .entries
                .values()
                .map(|lease| lease.network.clone())
                .collect();
            return true;
        }
        installed.extend(self.entries.values().map(|lease| lease.network.clone()));
        self.entries.clear();
        for network in installed.iter() {
            let report = self.reports.entry(network.clone()).or_default();
            report.cleanup_pending = true;
            report.status.state = "failed".into();
            report.status.lan_addresses.clear();
            report.status.grants.clear();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Service;

    #[test]
    fn overlapping_ports_keep_only_the_longest_applicable_timeout() -> Result<()> {
        let endpoint = |port, last| Endpoint {
            source: [100, 70, 0, 10].into(),
            destination: [192, 168, 1, 1].into(),
            service: Service {
                protocol: Protocol::Tcp,
                port,
                last,
            },
        };
        let mut batch = String::new();
        write_elements(
            &mut batch,
            BTreeMap::from([
                (endpoint(1, Some(65535)), 100),
                (endpoint(80, Some(120)), 500),
                (endpoint(100, Some(150)), 500),
                (endpoint(110, None), 800),
                (endpoint(443, None), 40),
            ]),
        )?;
        let expected = [
            "1-79 timeout 100ms",
            "80-109 timeout 500ms",
            "110 timeout 800ms",
            "111-150 timeout 500ms",
            "151-65535 timeout 100ms",
        ];
        assert_eq!(batch.lines().count(), expected.len());
        for (line, ports) in batch.lines().zip(expected) {
            assert_eq!(
                line,
                format!(
                    "add element inet fw4 meshtern_input_tcp {{ 100.70.0.10 . 192.168.1.1 . {ports} }}"
                )
            );
        }
        Ok(())
    }
}
