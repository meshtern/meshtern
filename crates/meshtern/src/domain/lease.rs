use crate::{
    policy::{Grade, Limit, ObservedEndpoint, View},
    store::{digest, now},
    wire::{Confirmation, Probe, Scope, ViewUpdate, applied::Result as Outcome},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::pki_types::{SubjectPublicKeyInfoDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicI64, Ordering},
};

pub(crate) const PURPOSE: &str = "meshtern.control.v1.snapshot";

pub(crate) type RouterServiceChanges = BTreeMap<String, BTreeSet<String>>;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotate_requested: bool,
    pub scope: Scope,
    pub seq: u64,
    pub rev: u64,
    pub operations: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) router_changes: BTreeMap<String, RouterServiceChanges>,
    pub issued: i64,
    pub view: View,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observed_endpoints: BTreeMap<String, ObservedEndpoint>,
    pub(crate) purpose: String,
    pub(crate) issuer: String,
}

impl Snapshot {
    pub fn verify(update: &ViewUpdate, scope: &Scope, key: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Header {
            alg: String,
            typ: String,
            kid: String,
        }

        let token = std::str::from_utf8(&update.signed_view)?;
        let (signed, signature) = token
            .rsplit_once('.')
            .context("Missing snapshot signature")?;
        let (header, payload) = signed.split_once('.').context("Missing snapshot payload")?;
        let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header)?)?;
        ensure!(
            header.alg == "EdDSA" && header.typ == "JWT",
            "Invalid snapshot header"
        );
        let public_key = SubjectPublicKeyInfoDer::from_pem_slice(key.as_bytes())?;
        webpki::RawPublicKeyEntity::try_from(&public_key)?.verify_signature(
            webpki::ring::ED25519,
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature)?,
        )?;
        let s: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
        ensure!(
            s.purpose == PURPOSE
                && s.issuer == digest(key)
                && header.kid == s.issuer
                && &s.scope == scope
                && s.seq == update.view_seq
                && s.rev == update.policy_rev
                && update.full_snapshot
                && update.base_seq == 0
                && s.operations == update.operation_ids
                && s.view.local.device == scope.device_id
                && s.view.local.network == scope.network_id
                && s.view.local.binding == scope.binding_ver,
            "Snapshot does not match its signed audience or version"
        );
        Ok(s)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Time {
    pub wall: i64,
    pub tick: i64,
}

impl Time {
    pub fn sample() -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let tick = {
            use rustix::time::{ClockId, clock_gettime};
            let t = clock_gettime(ClockId::Boottime);
            t.tv_sec * 1000 + t.tv_nsec / 1_000_000
        };
        #[cfg(windows)]
        let tick =
            unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() } as i64;
        #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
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
    pub rotate_requested: bool,
    pub(crate) router_changes: BTreeMap<String, RouterServiceChanges>,
    pub view: View,
    pub observed_endpoints: BTreeMap<String, ObservedEndpoint>,
    pub seq: u64,
    pub rev: u64,
    pub issued: i64,
    pub received: Time,
    pub last_confirmed: Option<i64>,
    pub disconnected: Option<i64>,
    pub suspended: bool,
    pub resuming: bool,
    signature: String,
    initial_offset: i64,
    server_offset: AtomicI64,
}

impl Live {
    pub fn online(&self, at: Time) -> bool {
        self.confirmed_within(at, 3000)
    }

    pub(crate) fn confirmed_within(&self, at: Time, window_ms: i64) -> bool {
        self.disconnected.is_none()
            && !self.resuming
            && !self.suspended
            && self
                .last_confirmed
                .is_some_and(|tick| at.tick >= tick && at.tick < tick + window_ms)
    }

    pub fn valid(&self, limit: &Limit, at: Time) -> bool {
        self.deadline(limit, at).is_some()
    }

    pub fn server_time(&self, at: Time) -> i64 {
        // A wall-clock correction may also appear in a center probe. Count it once
        // and keep the tightest deadline even if the wall clock moves back.
        let shift = (at.wall - self.received.wall) - (at.tick - self.received.tick);
        let projected = self.initial_offset + shift;
        let previous = self.server_offset.fetch_max(projected, Ordering::Relaxed);
        at.tick + previous.max(projected)
    }

    pub fn deadline(&self, limit: &Limit, at: Time) -> Option<i64> {
        if self.suspended || at.tick < self.received.tick || at.wall < self.received.wall {
            return None;
        }
        let hard = self.issued + i64::from(limit.seconds) * 1000;
        let mut cutoff =
            at.tick + limit.end.map_or(hard, |end| end.min(hard)) - self.server_time(at);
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
    server_offset: Option<i64>,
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
        self.server_offset = None;
        if let Some(view) = &mut self.current {
            view.resuming = true;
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
            ..Default::default()
        }
    }

    pub fn confirm(&mut self, c: &Confirmation, at: Time) {
        let Some(tick) = self.probe_times.remove(&c.nonce) else {
            return;
        };
        if at.tick < tick
            || tick + 3000 <= at.tick
            || self.confirmed.is_some_and(|last| tick <= last)
        {
            return;
        }
        // The request started at m0. Time spent in flight cannot extend a signed lease.
        let offset = c.server_time_ms - tick;
        self.server_offset = Some(offset);
        if c.required_seq != self.last_seq {
            if c.required_seq > self.last_seq
                && let Some(live) = &mut self.current
            {
                live.suspended = true;
            }
            return;
        }
        self.confirmed = Some(tick);
        self.confirmations += 1;
        if let Some(live) = &mut self.current
            && live.disconnected.is_none()
            && !live.resuming
        {
            live.last_confirmed = Some(tick);
            live.server_offset.fetch_max(offset, Ordering::Relaxed);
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
        let Some(offset) = self.server_offset else {
            return Outcome::Failed;
        };
        if at.tick + offset >= s.issued + 300_000 {
            return Outcome::Failed;
        }
        self.last_seq = s.seq;
        let initial_offset = offset.max(s.issued - at.tick);
        self.current = Some(Live {
            rotate_requested: s.rotate_requested,
            router_changes: s.router_changes,
            view: s.view,
            observed_endpoints: s.observed_endpoints,
            seq: s.seq,
            rev: s.rev,
            issued: s.issued,
            received: at,
            last_confirmed: self.confirmed,
            disconnected: None,
            suspended: false,
            resuming: false,
            signature,
            initial_offset,
            server_offset: AtomicI64::new(initial_offset),
        });
        Outcome::Applied
    }
}

#[derive(Default)]
pub struct Networks {
    #[cfg(feature = "wireguard")]
    pub(crate) wireguard_public_key: String,
    pub(crate) server_version: Option<String>,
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
