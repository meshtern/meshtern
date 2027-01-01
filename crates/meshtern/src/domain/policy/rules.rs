use super::{Balance, Grade, Kind, Member, Policy, Protocol, RouterAccess, Service};
use crate::{
    auth::{Actor, label},
    error::{DENIED, Result, invalid},
};
use chrono::{DateTime, Datelike, Timelike};
use chrono_tz::Tz;
use ipnet::IpNet;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};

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

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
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

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Via {
    pub hops: Vec<String>,
    pub max_hops: u8,
    pub bytes_per_second: u64,
    pub quota_bytes: u64,
    #[serde(default)]
    pub required: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleTarget {
    #[serde(rename = "self")]
    Personal {},
    Mesh {},
    Tag {
        tag: String,
    },
    Device {
        device_id: String,
        network: String,
        name: Option<String>,
        #[serde(default)]
        names: Vec<String>,
        mapped: Option<IpNet>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "router_access"
        )]
        router_access: Option<RouterAccess>,
    },
    Subnet {
        id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        include_gateway: bool,
    },
    Exit {
        id: String,
    },
    Dns {
        id: String,
    },
}

fn router_access<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<RouterAccess>, D::Error> {
    RouterAccess::deserialize(input).map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub disabled: bool,
    pub network: String,
    pub target: RuleTarget,
    #[serde(default)]
    pub bidirectional: bool,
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

impl RuleTarget {
    pub(crate) fn includes_gateway(&self) -> bool {
        matches!(
            self,
            Self::Subnet {
                include_gateway: true,
                ..
            }
        )
    }

    pub(super) fn router_access(&self) -> Option<RouterAccess> {
        match self {
            Self::Device { router_access, .. } => *router_access,
            _ => None,
        }
    }

    pub(crate) fn service(&self) -> Option<(&str, Kind)> {
        match self {
            Self::Subnet { id, .. } => Some((id, Kind::Subnet)),
            Self::Dns { id } => Some((id, Kind::Dns)),
            Self::Exit { id } => Some((id, Kind::Exit)),
            _ => None,
        }
    }

    pub(crate) fn references(&self, resource: &str) -> bool {
        self.service().is_some_and(|(id, _)| id == resource)
    }

    pub(crate) fn mapped(&self) -> Option<IpNet> {
        match self {
            Self::Device { mapped, .. } => *mapped,
            _ => None,
        }
    }
}

impl Actor {
    pub(crate) fn visible_resource(&self, r: &Resource, hidden: &BTreeSet<String>) -> bool {
        self.can_network(&r.network)
            && r.executors.iter().all(|id| !hidden.contains(id))
            && (self.resource_scopes.satellites.is_empty()
                || r.executors.iter().all(|d| self.can_satellite(d)))
    }

    pub(crate) fn visible_rule(&self, rule: &Rule, p: &Policy, hidden: &BTreeSet<String>) -> bool {
        let s = &rule.subjects;
        let visible = match &rule.target {
            RuleTarget::Device {
                network, device_id, ..
            } => {
                self.can_network(network)
                    && !hidden.contains(device_id)
                    && (self.resource_scopes.satellites.is_empty() || self.can_satellite(device_id))
            }
            RuleTarget::Personal {} | RuleTarget::Mesh {} | RuleTarget::Tag { .. } => {
                !self.group_scoped() && self.resource_scopes.satellites.is_empty()
            }
            target => target.service().is_some_and(|(id, _)| {
                p.resources
                    .get(id)
                    .is_some_and(|r| self.visible_resource(r, hidden))
            }),
        };
        self.can_network(&rule.network)
            && visible
            && s.all_groups.union(&s.any_groups).all(|g| self.can_group(g))
            && (!self.group_scoped()
                || (!s.all_groups.is_empty() || !s.any_groups.is_empty())
                    && s.users.is_empty()
                    && s.devices.is_empty())
            && s.devices
                .iter()
                .chain(rule.via.iter().flat_map(|v| &v.hops))
                .all(|id| {
                    !hidden.contains(id)
                        && (self.resource_scopes.satellites.is_empty() || self.can_satellite(id))
                })
    }
}

impl Rule {
    pub(crate) fn check_router(&self, policy: &Policy) -> Result<()> {
        if let RuleTarget::Device {
            device_id,
            network,
            router_access: Some(_),
            ..
        } = &self.target
        {
            let target = &(device_id.clone(), network.clone());
            if policy.members.get(target).is_none_or(|m| m.os != "linux")
                || policy.wireguard.contains_key(target)
            {
                return Err(invalid("UNSUPPORTED_EXECUTOR_PLATFORM"));
            }
            if self.subjects.devices.iter().any(|id| {
                policy
                    .wireguard
                    .contains_key(&(id.clone(), network.clone()))
            }) {
                return Err(invalid("INVALID_ROUTER_ACCESS"));
            }
        }
        Ok(())
    }

    pub fn scheduled(&self, at: i64) -> bool {
        !self.disabled
            && self.starts.is_none_or(|start| start <= at)
            && self.expires.is_none_or(|end| at < end)
            && self
                .schedule
                .as_ref()
                .is_none_or(|window| window.active(at))
    }

    pub(crate) fn check_scope(
        &self,
        actor: &Actor,
        p: &Policy,
        hidden: &BTreeSet<String>,
    ) -> Result<()> {
        if !actor.visible_rule(self, p, hidden)
            || (self.bidirectional
                || matches!(
                    self.target,
                    RuleTarget::Personal {} | RuleTarget::Mesh {} | RuleTarget::Tag { .. }
                ))
                && (actor.delegated() || !actor.resource_scopes.unrestricted())
            || !actor.resource_scopes.satellites.is_empty() && self.subjects.devices.is_empty()
        {
            return Err(DENIED);
        }
        if !actor.group_scoped() {
            return Ok(());
        }
        if self.target.includes_gateway()
            || self.via.is_some()
            || self
                .subjects
                .all_groups
                .union(&self.subjects.any_groups)
                .any(|group| actor.groups.contains(group))
        {
            return Err(DENIED);
        }
        Ok(())
    }

    pub fn check_target(&self, r: &Resource, policy: &Policy) -> Result<()> {
        if self.target.service() != Some((&r.id, r.kind)) || self.bidirectional {
            return Err(invalid("INVALID_RULE"));
        }
        if self.target.includes_gateway() {
            if r.executors.len() != 1
                || r.network != self.network
                || r.backend != r.mapped
                || !matches!(r.backend, Some(IpNet::V4(_)))
                || self.subjects.devices.contains(&r.executors[0])
            {
                return Err(invalid("INVALID_ROUTER_ACCESS"));
            }
            let key = (r.executors[0].clone(), r.network.clone());
            if policy.members.get(&key).is_none_or(|m| m.os != "linux")
                || policy.wireguard.contains_key(&key)
            {
                return Err(invalid("UNSUPPORTED_EXECUTOR_PLATFORM"));
            }
        }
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
        if let RuleTarget::Device {
            device_id,
            network,
            router_access: Some(access),
            mapped,
            ..
        } = &self.target
        {
            let s = &self.subjects;
            if network != &self.network
                || self.bidirectional
                || self.host.is_some()
                || mapped.is_some()
                || s.devices.is_empty()
                || s.devices.contains(device_id)
                || !s.users.is_empty()
                || !s.tags.is_empty()
                || !s.all_groups.is_empty()
                || !s.any_groups.is_empty()
                || !s.systems.is_empty()
                || s.compliant
                || s.minimum_version.is_some()
                || self.grade != Grade::Critical
                || self.grace_seconds != 0
                || self.services.is_empty()
                || self.services.len() > Service::MAX_ROUTER_SERVICES
                || self.services.iter().any(|s| s.router_service().is_none())
                || *access == RouterAccess::VirtualAndLan && self.via.is_some()
            {
                return Err(invalid("INVALID_ROUTER_ACCESS"));
            }
        }
        if self.target.service().is_none() && self.host.is_some() {
            return Err(invalid("HOST_OUTSIDE_SUBNET"));
        }
        if let RuleTarget::Tag { tag } = &self.target
            && !super::identity_tag(tag)
        {
            return Err(invalid("INVALID_TAG"));
        }
        if let RuleTarget::Device {
            name,
            names,
            mapped,
            ..
        } = &self.target
        {
            if let Some(name) = name {
                label(name)?;
            }
            if names.iter().any(|name| !super::valid_domain(name)) {
                return Err(invalid("INVALID_RESOURCE"));
            }
            if mapped.is_some_and(|net| net.prefix_len() != net.max_prefix_len()) {
                return Err(invalid("INVALID_PREFIX"));
            }
        }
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
            && (s.users.is_empty()
                || d.owner
                    .as_ref()
                    .is_some_and(|owner| s.users.contains(owner)))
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
