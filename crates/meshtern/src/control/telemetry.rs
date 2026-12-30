use super::Center;
use crate::{
    error::Result,
    satellites::Capabilities,
    store::{json_column, now},
    wire::PeerSample,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    time::Duration,
};

const POINTS: usize = 288;

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(crate) enum Range {
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
}

impl Range {
    fn duration_ms(self) -> i64 {
        match self {
            Self::Day => 86_400_000,
            Self::Week => 7 * 86_400_000,
            Self::Month => 30 * 86_400_000,
        }
    }
}

// Inventory has already applied the caller's network, group and satellite scopes.
pub(crate) struct Target {
    pub id: String,
    pub satellite: bool,
    pub session: u64,
    pub networks: Vec<String>,
}

struct Reading {
    session: u64,
    satellite: bool,
    online: Vec<(String, Option<PeerSample>)>,
}

struct Sample {
    ts_ms: i64,
    devices: BTreeMap<String, Reading>,
}

#[derive(Default)]
pub(super) struct History {
    windows: [VecDeque<Arc<Sample>>; 3],
    online: std::collections::BTreeSet<String>,
}

impl History {
    fn record(&mut self, sample: Arc<Sample>) {
        for range in [Range::Day, Range::Week, Range::Month] {
            let points = &mut self.windows[range as usize];
            let width = range.duration_ms() / POINTS as i64;
            if points
                .back()
                .is_some_and(|p| p.ts_ms / width >= sample.ts_ms / width)
            {
                continue;
            }
            if points.len() == POINTS {
                points.pop_front();
            }
            points.push_back(sample.clone());
        }
    }
}

#[derive(Default, Serialize)]
struct Throughput {
    relay_rx_bps: f64,
    relay_tx_bps: f64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub relay_rx_bytes: u64,
    pub relay_tx_bytes: u64,
    pub qos_throttled: u64,
}

#[derive(Default, Serialize)]
struct Fleet {
    ts_ms: i64,
    #[serde(flatten)]
    throughput: Option<Throughput>,
    online_satellites: usize,
    online_devices: usize,
    p2p_peers: u64,
    relay_peers: u64,
    p2p_ratio: f64,
    avg_latency_ms: Option<f64>,
}

#[derive(Default, Serialize)]
struct Satellite {
    ts_ms: i64,
    #[serde(flatten)]
    throughput: Option<Throughput>,
    online: bool,
    latency_ms: Option<f64>,
    active_peers: u64,
    load_pct: Option<u32>,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    fleet: Fleet,
    satellites: BTreeMap<&'a str, Satellite>,
}

impl Sample {
    fn snapshot<'a>(&self, targets: &'a [Target], previous: Option<&Sample>) -> Snapshot<'a> {
        let mut fleet = Fleet {
            ts_ms: self.ts_ms,
            ..Default::default()
        };
        let has_satellites = targets.iter().any(|target| target.satellite);
        let mut satellites = BTreeMap::new();
        let mut sum = 0;
        let mut count = 0;
        for target in targets {
            let Some(reading) = self.devices.get(&target.id) else {
                continue;
            };
            if reading.satellite != target.satellite {
                continue;
            }
            let mut device = Satellite {
                ts_ms: self.ts_ms,
                ..Default::default()
            };
            let baseline = previous.and_then(|sample| {
                let prior = sample.devices.get(&target.id)?;
                (prior.session == reading.session && prior.satellite == reading.satellite)
                    .then_some((prior, (self.ts_ms - sample.ts_ms) as f64 / 1000.0))
            });
            let mut latency = 0;
            let mut reports = 0;
            for (network, report) in &reading.online {
                if !target.networks.contains(network) {
                    continue;
                }
                device.online = true;
                let Some(metrics) = report else { continue };
                // Difference each network separately so a reset cannot mask another link's traffic.
                if let Some((prior, seconds)) = baseline
                    && let Some((_, Some(last))) = prior.online.iter().find(|(id, _)| id == network)
                {
                    let rate = device.throughput.get_or_insert_default();
                    rate.relay_rx_bps +=
                        metrics.relay_rx_bytes.saturating_sub(last.relay_rx_bytes) as f64 / seconds;
                    rate.relay_tx_bps +=
                        metrics.relay_tx_bytes.saturating_sub(last.relay_tx_bytes) as f64 / seconds;
                }
                fleet.p2p_peers += u64::from(metrics.p2p_peers);
                fleet.relay_peers += u64::from(metrics.relay_peers);
                device.active_peers += u64::from(metrics.active_peers);
                device.load_pct = device.load_pct.max(Some(metrics.load_pct));
                if let Some(ms) = metrics.latency_ms {
                    latency += u64::from(ms);
                    reports += 1_u64;
                }
            }
            if (target.satellite || !has_satellites)
                && let Some(rate) = &device.throughput
            {
                let total = fleet.throughput.get_or_insert_default();
                total.relay_rx_bps += rate.relay_rx_bps;
                total.relay_tx_bps += rate.relay_tx_bps;
            }
            sum += latency;
            count += reports;
            if !target.satellite {
                fleet.online_devices += usize::from(device.online);
                continue;
            }
            fleet.online_satellites += usize::from(device.online);
            device.latency_ms = (reports > 0).then(|| latency as f64 / reports as f64);
            satellites.insert(target.id.as_str(), device);
        }
        let peers = fleet.p2p_peers + fleet.relay_peers;
        fleet.p2p_ratio = fleet.p2p_peers as f64 / peers.max(1) as f64;
        fleet.avg_latency_ms = (count > 0).then(|| sum as f64 / count as f64);
        Snapshot { fleet, satellites }
    }
}

impl Center {
    fn capture(&self, tenant: &str, targets: &[Target]) -> Sample {
        let ts_ms = now();
        let mut devices = BTreeMap::new();
        let probes = self.probes.lock();
        for target in targets {
            let mut online = Vec::new();
            for network in &target.networks {
                let key = (tenant.to_owned(), target.id.clone(), network.clone());
                if let Some(obs) = probes.get(&key)
                    && obs.session == target.session
                    && obs.probe.is_some_and(|at| at > ts_ms - 3000)
                {
                    online.push((network.clone(), obs.telemetry));
                }
            }
            if target.satellite || !online.is_empty() {
                devices.insert(
                    target.id.clone(),
                    Reading {
                        session: target.session,
                        satellite: target.satellite,
                        online,
                    },
                );
            }
        }
        Sample { ts_ms, devices }
    }

    fn targets(
        db: &rusqlite::Connection,
        tenant: Option<&str>,
    ) -> Result<BTreeMap<String, Vec<Target>>> {
        let mut query = db.prepare_cached(
            "SELECT d.tenant,d.id,d.session,d.tags,s.device IS NOT NULL,coalesce(m.networks,'[]')
                 FROM device d LEFT JOIN satellite_meta s ON s.tenant=d.tenant AND s.device=d.id
                 LEFT JOIN (SELECT tenant,device,json_group_array(network) AS networks
                    FROM member GROUP BY tenant,device) m ON m.tenant=d.tenant AND m.device=d.id
                 WHERE d.status!='deleted' AND (?1 IS NULL OR d.tenant=?1)",
        )?;
        let mut rows = query.query([tenant])?;
        let mut by_tenant = BTreeMap::<String, Vec<Target>>::new();
        while let Some(row) = rows.next()? {
            let satellite = row.get::<_, bool>(4)?
                || Capabilities::from_tags(&json_column::<Vec<String>>(row, 3)?)
                    != Capabilities::default();
            by_tenant.entry(row.get(0)?).or_default().push(Target {
                id: row.get(1)?,
                session: row.get(2)?,
                satellite,
                networks: json_column(row, 5)?,
            });
        }
        Ok(by_tenant)
    }

    pub(crate) fn prometheus(&self, db: &rusqlite::Connection, tenant: &str) -> Result<String> {
        use std::fmt::{Display, Write};
        let targets = Self::targets(db, Some(tenant))?
            .remove(tenant)
            .unwrap_or_default();
        let sample = self.capture(tenant, &targets);
        let fleet = sample.snapshot(&targets, None).fleet;
        let satellites = targets.iter().filter(|t| t.satellite).count();
        let mut rx = 0_u64;
        let mut tx = 0_u64;
        for reading in sample
            .devices
            .values()
            .filter(|r| r.satellite || satellites == 0)
        {
            for report in reading.online.iter().filter_map(|(_, r)| r.as_ref()) {
                rx = rx.saturating_add(report.relay_rx_bytes);
                tx = tx.saturating_add(report.relay_tx_bytes);
            }
        }
        let rev: u64 = db.query_row("SELECT rev FROM tenant WHERE id=?", [tenant], |r| r.get(0))?;
        let (pending, failed): (u64, u64) = db.query_row(
            "SELECT count(*) FILTER(WHERE reason IS NULL),
            count(reason) FROM delivery WHERE tenant=? AND applied IS NULL",
            [tenant],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let expiry: Option<i64> = db.query_row(
            "SELECT min(cert_not_after) FROM device WHERE tenant=? AND status='active'",
            [tenant],
            |r| r.get(0),
        )?;
        let ca = crate::identity::cert_metadata(&self.ca.ca_pem)
            .map_err(|_| crate::error::UNAVAILABLE)?;
        let minimum = self
            .server_metadata()?
            .not_after
            .min(ca.not_after)
            .min(expiry.unwrap_or(i64::MAX));
        let days = (minimum - sample.ts_ms).div_euclid(86_400_000);
        let denied = self
            .auth_denied
            .lock()
            .get(tenant)
            .map_or(0, |c| c.load(std::sync::atomic::Ordering::Relaxed));
        let mut output = format!(
            "# HELP meshtern_build_info MeshTern build version.\n\
             # TYPE meshtern_build_info gauge\n\
             meshtern_build_info{{version=\"{}\"}} 1\n\
             # HELP meshtern_devices_total Devices by current status.\n\
             # TYPE meshtern_devices_total gauge\n",
            env!("CARGO_PKG_VERSION")
        );
        let mut counts = db.prepare_cached("SELECT status,count(*) FROM device WHERE tenant=? AND status!='deleted' GROUP BY status")?;
        let mut rows = counts.query([tenant])?;
        let mut devices = BTreeMap::new();
        while let Some(row) = rows.next()? {
            devices.insert(row.get::<_, String>(0)?, row.get::<_, u64>(1)?);
        }
        for status in ["active", "disabled", "revoked"] {
            writeln!(
                output,
                "meshtern_devices_total{{status=\"{status}\"}} {}",
                devices.get(status).copied().unwrap_or(0)
            )
            .unwrap();
        }
        let online = fleet.online_devices + fleet.online_satellites;
        for (metric, kind, help, value) in [
            (
                "devices_online",
                "gauge",
                "Online devices including satellites.",
                &online as &dyn Display,
            ),
            (
                "satellites_total",
                "gauge",
                "Registered satellites.",
                &satellites,
            ),
            (
                "satellites_online",
                "gauge",
                "Online satellites.",
                &fleet.online_satellites,
            ),
            (
                "p2p_peers",
                "gauge",
                "Direct peer connections.",
                &fleet.p2p_peers,
            ),
            (
                "relay_peers",
                "gauge",
                "Relayed peer connections.",
                &fleet.relay_peers,
            ),
            (
                "p2p_ratio",
                "gauge",
                "Fraction of peer connections using direct paths.",
                &fleet.p2p_ratio,
            ),
            (
                "relay_rx_bytes_total",
                "counter",
                "Bytes received through relays.",
                &rx,
            ),
            (
                "relay_tx_bytes_total",
                "counter",
                "Bytes transmitted through relays.",
                &tx,
            ),
            ("policy_rev", "gauge", "Current policy revision.", &rev),
            (
                "policy_sync_pending_deliveries",
                "gauge",
                "Policy deliveries awaiting confirmation.",
                &pending,
            ),
            (
                "policy_sync_failed_deliveries",
                "gauge",
                "Failed policy deliveries.",
                &failed,
            ),
            (
                "auth_denied_total",
                "counter",
                "Denied authentication attempts.",
                &denied,
            ),
            (
                "cert_min_days_remaining",
                "gauge",
                "Days until the earliest certificate expires.",
                &days,
            ),
        ] {
            writeln!(output, "# HELP meshtern_{metric} {help}").unwrap();
            writeln!(output, "# TYPE meshtern_{metric} {kind}").unwrap();
            writeln!(output, "meshtern_{metric} {value}").unwrap();
        }
        Ok(output)
    }

    pub fn record_telemetry(&self) -> Result<()> {
        let by_tenant = self.store.read(|db| Self::targets(db, None))?;
        for (tenant, targets) in by_tenant {
            let sample = self.capture(&tenant, &targets);
            let mut history = self.history.lock();
            let history = history.entry(tenant.clone()).or_default();
            let mut online = std::collections::BTreeSet::new();
            for (id, reading) in &sample.devices {
                if !reading.satellite {
                    continue;
                }
                if !reading.online.is_empty() {
                    online.insert(id.clone());
                    continue;
                }
                if history.online.contains(id) {
                    self.webhooks.emit(&tenant, "satellite.offline", id);
                }
            }
            history.online = online;
            history.record(Arc::new(sample));
        }
        Ok(())
    }

    pub(super) async fn sample_telemetry(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = self.record_telemetry() {
                eprintln!("Telemetry sample unavailable: {error}");
            }
        }
    }

    pub(crate) fn telemetry_snapshot(
        &self,
        tenant: &str,
        targets: &[Target],
    ) -> (Value, BTreeMap<String, Counters>) {
        let live = self.capture(tenant, targets);
        let snapshot = json!(live.snapshot(targets, None));
        let mut counters = BTreeMap::new();
        for (id, reading) in live.devices {
            let mut latest = None::<Counters>;
            for report in reading.online.into_iter().filter_map(|(_, report)| report) {
                let item = latest.get_or_insert_default();
                item.relay_rx_bytes = item.relay_rx_bytes.saturating_add(report.relay_rx_bytes);
                item.relay_tx_bytes = item.relay_tx_bytes.saturating_add(report.relay_tx_bytes);
                item.qos_throttled = item.qos_throttled.saturating_add(report.qos_throttled);
            }
            if let Some(item) = latest {
                counters.insert(id, item);
            }
        }
        (snapshot, counters)
    }

    pub(crate) fn telemetry_series(&self, tenant: &str, targets: &[Target], range: Range) -> Value {
        let live = self.capture(tenant, targets);
        let samples = self
            .history
            .lock()
            .get(tenant)
            .map(|history| history.windows[range as usize].clone())
            .unwrap_or_default();
        let mut fleet = Vec::new();
        let mut satellites = BTreeMap::<_, Vec<Satellite>>::new();
        let mut previous = None;
        for sample in samples
            .iter()
            .map(Arc::as_ref)
            .filter(|s| s.ts_ms > live.ts_ms - range.duration_ms() && s.ts_ms < live.ts_ms)
            .chain([&live])
        {
            let point = sample.snapshot(targets, previous);
            previous = Some(sample);
            fleet.push(point.fleet);
            for (id, reading) in point.satellites {
                satellites.entry(id).or_default().push(reading);
            }
        }
        json!({ "range": range, "fleet": fleet, "satellites": satellites })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_window_keeps_288_distinct_intervals_and_discards_older_points() {
        let mut history = History::default();
        for index in 0..=30 * POINTS {
            history.record(Arc::new(Sample {
                ts_ms: index as i64 * 300_000,
                devices: BTreeMap::new(),
            }));
        }
        for range in [Range::Day, Range::Week, Range::Month] {
            let points = &history.windows[range as usize];
            assert_eq!(points.len(), POINTS);
            let interval = range.duration_ms() / POINTS as i64;
            let end = Range::Month.duration_ms();
            assert_eq!(points.back().unwrap().ts_ms, end - end % interval);
            assert!(
                points
                    .iter()
                    .zip(points.iter().skip(1))
                    .all(|(a, b)| b.ts_ms - a.ts_ms == interval)
            );
        }
    }
}
