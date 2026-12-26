use crate::{
    control::Snapshot,
    policy::{Grade, Limit, View},
    store::{digest, now},
    wire::{Confirmation, Probe, Scope, ViewUpdate, applied::Result as Outcome},
};
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicI64, Ordering},
};

#[derive(Clone, Copy, Debug)]
pub struct Time {
    pub wall: i64,
    pub tick: i64,
}

impl Time {
    pub fn sample() -> Self {
        #[cfg(target_os = "linux")]
        let tick = {
            use rustix::time::{ClockId, clock_gettime};
            let t = clock_gettime(ClockId::Boottime);
            t.tv_sec * 1000 + t.tv_nsec / 1_000_000
        };
        #[cfg(not(target_os = "linux"))]
        let tick = {
            use std::{sync::OnceLock, time::Instant};
            static BOOT: OnceLock<Instant> = OnceLock::new();
            BOOT.get_or_init(Instant::now).elapsed().as_millis() as i64
        };
        Self { tick, wall: now() }
    }
}

#[derive(Debug)]
pub struct Live {
    pub view: View,
    pub seq: u64,
    pub rev: u64,
    pub issued: i64,
    pub received: Time,
    pub last_confirmed: Option<i64>,
    pub disconnected: Option<i64>,
    pub suspended: bool,
    signature: String,
    latest_offset: AtomicI64,
}

impl Live {
    fn time_stable(&self, time: Time) -> bool {
        let offset = time.wall - time.tick;
        let prior = self.latest_offset.fetch_max(offset, Ordering::Relaxed);
        time.tick >= self.received.tick && offset >= prior - 500
    }

    pub fn online(&self, at: Time) -> bool {
        self.disconnected.is_none()
            && !self.suspended
            && self.time_stable(at)
            && self
                .last_confirmed
                .is_some_and(|tick| at.tick < tick + 3000)
    }

    pub fn valid(&self, limit: &Limit, at: Time) -> bool {
        self.deadline(limit, at).is_some()
    }

    pub fn deadline(&self, limit: &Limit, at: Time) -> Option<i64> {
        if self.suspended || !self.time_stable(at) {
            return None;
        }
        let hard = self.issued + i64::from(limit.seconds) * 1000;
        let mut cutoff = limit.end.map_or(hard, |end| end.min(hard))
            - self.latest_offset.load(Ordering::Relaxed);
        if limit.grade == Grade::Critical {
            let lost = self.last_confirmed? + 3000;
            let stop = self.disconnected.map_or(lost, |t| t.min(lost));
            cutoff = cutoff.min(stop + 1000 * i64::from(limit.grace));
        }
        (at.tick < cutoff).then_some(cutoff)
    }
}

#[derive(Default)]
pub struct Network {
    pub current: Option<Live>,
    pub scope: Scope,
    pub last_seq: u64,
    pub probe_times: BTreeMap<Vec<u8>, i64>,
    pub probes: u64,
    pub confirmations: u64,
    confirmed: Option<i64>,
}

impl Network {
    pub fn enter(&mut self, s: Scope) -> Result<()> {
        ensure!(
            self.scope.session_epoch == 0
                || (s.session_epoch > self.scope.session_epoch
                    && self.scope.tenant_id == s.tenant_id
                    && self.scope.network_id == s.network_id
                    && self.scope.device_id == s.device_id
                    && self.scope.recovery_epoch == s.recovery_epoch
                    && self.scope.binding_ver == s.binding_ver),
            "Old or unrelated control session"
        );
        self.scope = s;
        self.probe_times.clear();
        self.confirmed = None;
        if let Some(view) = &mut self.current {
            view.suspended = true;
        }
        Ok(())
    }

    pub fn disconnect(&mut self, at: Time) {
        self.probe_times.clear();
        if let Some(live) = &mut self.current {
            live.disconnected.get_or_insert(at.tick);
        }
    }

    pub fn probe(&mut self, at: Time) -> Probe {
        self.probes += 1;
        let nonce = rand::random::<[u8; 16]>().to_vec();
        self.probe_times.retain(|_, tick| *tick + 3000 > at.tick);
        self.probe_times.insert(nonce.clone(), at.tick);
        Probe {
            nonce,
            last_applied_seq: self.last_seq,
        }
    }

    pub fn confirm(&mut self, c: &Confirmation, at: Time) {
        let Some(tick) = self.probe_times.remove(&c.nonce) else {
            return;
        };
        if c.required_seq != self.last_seq
            || tick + 3000 <= at.tick
            || self.confirmed.is_some_and(|last| tick <= last)
            || c.server_time_ms > at.wall + 500
        {
            return;
        }
        self.confirmed = Some(tick);
        self.confirmations += 1;
        if let Some(live) = &mut self.current
            && live.disconnected.is_none()
        {
            live.last_confirmed = Some(tick);
        }
    }

    pub fn install(&mut self, u: &ViewUpdate, key: &str, at: Time) -> Outcome {
        if u.view_seq < self.last_seq {
            return Outcome::Failed;
        }
        let Ok(s) = Snapshot::verify(u, &self.scope, key) else {
            if let Some(live) = &mut self.current {
                live.suspended = true;
            }
            return Outcome::ResyncRequired;
        };
        let signature = digest(&u.signed_view);
        if let Some(live) = &mut self.current {
            if s.seq == self.last_seq && signature == live.signature && !live.suspended {
                return Outcome::Applied;
            }
            if s.seq <= self.last_seq || s.rev < live.rev || s.issued < live.issued {
                live.suspended = true;
                return Outcome::ResyncRequired;
            }
        }
        if at.wall < s.issued - 500 || at.wall >= s.issued + 300_000 {
            return Outcome::Failed;
        }
        self.last_seq = s.seq;
        self.current = Some(Live {
            view: s.view,
            seq: s.seq,
            rev: s.rev,
            issued: s.issued,
            received: Time {
                wall: at.wall.max(s.issued),
                tick: at.tick,
            },
            last_confirmed: self.confirmed,
            disconnected: None,
            suspended: false,
            signature,
            latest_offset: AtomicI64::new(at.wall.max(s.issued) - at.tick),
        });
        Outcome::Applied
    }
}

#[derive(Default)]
pub struct Networks {
    pub by_id: BTreeMap<String, Network>,
    pub session: u64,
}

impl Networks {
    pub fn welcome(&mut self, scope: &Scope, networks: &[String]) -> Result<Vec<Scope>> {
        ensure!(scope.session_epoch >= self.session, "Stale stream");
        self.by_id.retain(|key, _| networks.contains(key));
        let mut join = Vec::new();
        for n in networks {
            let net = self.by_id.entry(n.clone()).or_default();
            if scope.session_epoch == net.scope.session_epoch {
                continue;
            }
            let s = Scope {
                network_id: n.clone(),
                ..scope.clone()
            };
            net.enter(s.clone())?;
            join.push(s);
        }
        self.session = scope.session_epoch;
        Ok(join)
    }

    pub fn disconnect(&mut self, at: Time) {
        for net in self.by_id.values_mut() {
            net.disconnect(at);
        }
    }
}
