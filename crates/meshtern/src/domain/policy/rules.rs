use super::Member;
use crate::{
    auth::{Actor, Role, label},
    error::{DENIED, Result, invalid},
};
use chrono::{DateTime, Datelike, Timelike};
use chrono_tz::Tz;
use ipnet::IpNet;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Device,
    Subnet,
    Exit,
    Dns,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    Primary,
    Connection,
    #[default]
    ClientTarget,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub id: String,
    pub name: String,
    pub network: String,
    pub executors: Vec<String>,
    #[serde(default)]
    pub kind: Kind,
    pub mapped: Option<IpNet>,
    pub backend: Option<IpNet>,
    pub alias_host: Option<IpAddr>,
    #[serde(default)]
    pub dns_priority: u16,
    #[serde(default)]
    pub dns_subnets: BTreeSet<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default)]
    pub mandatory: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub protocol: Protocol,
    pub port: u16,
    pub last: Option<u16>,
}

impl Service {
    pub fn includes(&self, protocol: Protocol, port: u16) -> bool {
        self.protocol == protocol && (self.port..=self.last.unwrap_or(self.port)).contains(&port)
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    #[default]
    Ordinary,
    Sensitive,
    Critical,
}

impl Grade {
    pub fn lifetime(self) -> u32 {
        match self {
            Self::Ordinary => 300,
            Self::Sensitive => 30,
            Self::Critical => 10,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub zone: Tz,
    pub days: BTreeSet<u8>,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl Schedule {
    pub(super) fn active(&self, ms: i64) -> bool {
        let t = DateTime::from_timestamp_millis(ms)
            .unwrap()
            .with_timezone(&self.zone);
        let minute = (t.hour() * 60 + t.minute()) as u16;
        self.days
            .contains(&(t.weekday().number_from_monday() as u8))
            && (self.start_minute..self.end_minute).contains(&minute)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Selector {
    pub users: BTreeSet<String>,
    pub devices: BTreeSet<String>,
    pub all_groups: BTreeSet<String>,
    pub any_groups: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub systems: BTreeSet<String>,
    pub minimum_version: Option<Version>,
    pub compliant: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Via {
    pub hops: Vec<String>,
    pub max_hops: u8,
    pub bytes_per_second: u64,
    pub quota_bytes: u64,
    #[serde(default)]
    pub required: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub disabled: bool,
    pub network: String,
    pub resource: String,
    pub host: Option<IpAddr>,
    pub subjects: Selector,
    pub services: BTreeSet<Service>,
    pub starts: Option<i64>,
    pub expires: Option<i64>,
    pub schedule: Option<Schedule>,
    #[serde(default)]
    pub grade: Grade,
    pub lease_seconds: Option<u32>,
    #[serde(default)]
    pub grace_seconds: u8,
    pub via: Option<Via>,
}

impl Actor {
    pub(crate) fn visible_resource(&self, r: &Resource) -> bool {
        self.can_network(&r.network)
            && (self.resource_scopes.satellites.is_empty()
                || r.executors.iter().all(|d| self.can_satellite(d)))
    }

    pub(crate) fn visible_rule(&self, rule: &Rule, r: &Resource) -> bool {
        let s = &rule.subjects;
        self.can_network(&rule.network)
            && self.visible_resource(r)
            && (self.role == Role::GroupAdmin
                || s.all_groups.union(&s.any_groups).all(|g| self.can_group(g)))
            && (self.resource_scopes.groups.is_empty()
                || (!s.all_groups.is_empty() || !s.any_groups.is_empty())
                    && s.users.is_empty()
                    && s.devices.is_empty())
            && (self.resource_scopes.satellites.is_empty()
                || s.devices
                    .iter()
                    .chain(rule.via.iter().flat_map(|v| &v.hops))
                    .all(|d| self.can_satellite(d)))
    }
}

impl Rule {
    pub fn scheduled(&self, at: i64) -> bool {
        !self.disabled
            && self.starts.is_none_or(|start| start <= at)
            && self.expires.is_none_or(|end| at < end)
            && self
                .schedule
                .as_ref()
                .is_none_or(|window| window.active(at))
    }

    pub(crate) fn check_scope(&self, actor: &Actor, r: &Resource) -> Result<()> {
        if !actor.visible_rule(self, r) {
            return Err(DENIED);
        }
        if !actor.group_scoped() {
            return Ok(());
        }
        let s = &self.subjects;
        if s.all_groups.is_empty() && s.any_groups.is_empty()
            || !s.users.is_empty()
            || !s.devices.is_empty()
            || self.via.is_some()
        {
            return Err(DENIED);
        }
        for group in s.all_groups.union(&s.any_groups) {
            if !actor.can_group(group) || actor.groups.contains(group) {
                return Err(DENIED);
            }
        }
        Ok(())
    }

    pub fn check_target(&self, r: &Resource) -> Result<()> {
        if let Some(host) = self.host
            && (r.kind != Kind::Subnet || !r.backend.is_some_and(|net| net.contains(&host)))
        {
            return Err(invalid("HOST_OUTSIDE_SUBNET"));
        }
        if r.kind == Kind::Dns
            && self.services.iter().any(|s| {
                !matches!(s.protocol, Protocol::Tcp | Protocol::Udp)
                    || s.port != 53
                    || s.last.is_some_and(|last| last != 53)
            })
        {
            return Err(invalid("INVALID_DNS_SERVICE"));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        label(&self.id)?;
        if self.services.is_empty()
            || self.grace_seconds > 2
            || self
                .lease_seconds
                .is_some_and(|s| s == 0 || s > self.grade.lifetime())
            || self.starts.zip(self.expires).is_some_and(|(a, b)| a >= b)
        {
            return Err(invalid("INVALID_RULE"));
        }
        if let Some(h) = &self.schedule
            && (h.days.is_empty()
                || h.days.iter().any(|d| !(1..=7).contains(d))
                || h.start_minute >= h.end_minute
                || h.end_minute > 1440)
        {
            return Err(invalid("INVALID_SCHEDULE"));
        }
        for s in &self.services {
            let end = s.last.unwrap_or(s.port);
            if end < s.port
                || match s.protocol {
                    Protocol::Tcp | Protocol::Udp => s.port == 0,
                    Protocol::Icmp | Protocol::Icmpv6 => end > 255,
                }
            {
                return Err(invalid("INVALID_SERVICE"));
            }
        }
        if let Some(v) = &self.via
            && (v.hops.is_empty()
                || v.hops.len() > usize::from(v.max_hops)
                || v.hops.iter().collect::<BTreeSet<_>>().len() != v.hops.len()
                || v.bytes_per_second == 0
                || v.quota_bytes == 0)
        {
            return Err(invalid("INVALID_PATH"));
        }
        Ok(())
    }

    pub(super) fn matches(&self, d: &Member) -> bool {
        let s = &self.subjects;
        self.network == d.peer.network
            && (s.users.is_empty() || s.users.contains(&d.owner))
            && (s.devices.is_empty() || s.devices.contains(&d.peer.device))
            && s.all_groups.is_subset(&d.groups)
            && (s.any_groups.is_empty() || !s.any_groups.is_disjoint(&d.groups))
            && s.tags.is_subset(&d.tags)
            && (!s.compliant || d.compliant)
            && (s.systems.is_empty() || s.systems.contains(&d.os))
            && s.minimum_version
                .as_ref()
                .is_none_or(|min| d.version.as_ref().is_some_and(|v| v >= min))
    }
}
