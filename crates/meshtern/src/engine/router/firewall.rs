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
        self.entries.retain(|(_, endpoint), lease| {
            let ttl = (lease.until - now).min(2500);
            let report = self.reports.get_mut(&lease.network).unwrap();
            let grant = &mut report.status.grants[lease.service_index];
            if ttl <= 0 {
                report.status.state = "blocked".into();
                grant.state = "blocked".into();
                grant.lan_addresses.clear();
                return false;
            }
            if manual.overlaps(endpoint) {
                if report.status.state == "applied" {
                    report.status.state = "manual".into();
                }
                if grant.state == "applied" {
                    grant.state = "manual".into();
                }
            }
            elements
                .entry(*endpoint)
                .and_modify(|old| *old = (*old).max(ttl))
                .or_insert(ttl);
            true
        });
        for (endpoint, ttl) in elements {
            let source = endpoint.source;
            let dest = endpoint.destination;
            match endpoint.service.protocol {
                Protocol::Tcp | Protocol::Udp => writeln!(
                    batch,
                    "add element inet fw4 meshtern_input_{} {{ {source} . {dest} . {} timeout {ttl}ms }}",
                    match endpoint.service.protocol {
                        Protocol::Udp => "udp",
                        _ => "tcp",
                    },
                    endpoint.service.port
                )?,
                Protocol::Icmp => writeln!(
                    batch,
                    "add element inet fw4 meshtern_input_ping {{ {source} . {dest} timeout {ttl}ms }}"
                )?,
                _ => anyhow::bail!("Unsupported router service"),
            }
        }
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
            report.status.state = "failed".into();
            report.status.lan_addresses.clear();
            report.status.grants.clear();
        }
        false
    }
}
