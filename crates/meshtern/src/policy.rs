use crate::{
    auth::{Actor, ExitControl, Group, Role, label},
    error::{DENIED, Result, conflict, invalid},
    store::{digest, json_column},
};
use chrono::{DateTime, Datelike, Timelike};
use chrono_tz::Tz;
use ipnet::IpNet;
use rusqlite::Connection;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
};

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
    #[default]
    Primary,
    Connection,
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
    fn active(&self, ms: i64) -> bool {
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

    pub fn check_access(&self, actor: &Actor, r: &Resource) -> Result<()> {
        actor.manage(&self.network)?;
        actor.manage(&r.network)?;
        if actor.role == Role::Admin {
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
            actor.manage(group)?;
            if actor.groups.contains(group) {
                return Err(DENIED);
            }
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

    fn matches(&self, d: &Member) -> bool {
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub device: String,
    pub network: String,
    pub membership: String,
    pub address: Ipv4Addr,
    pub binding: u64,
    pub data_key: String,
    pub endpoint: Option<SocketAddr>,
}

struct Member {
    peer: Peer,
    owner: String,
    groups: BTreeSet<String>,
    tags: BTreeSet<String>,
    compliant: bool,
    os: String,
    version: Option<Version>,
    expires: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Restrictions {
    pub exit: ExitControl,
    pub force_exit: Option<String>,
    pub conflict: bool,
    pub allow_fallback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    pub grade: Grade,
    pub seconds: u32,
    pub grace: u8,
    pub end: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub generation: String,
    pub resource: String,
    pub kind: Kind,
    pub destination: IpNet,
    pub services: BTreeSet<Service>,
    pub limit: Limit,
    pub peer: Peer,
    pub path: Option<RelayPath>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPath {
    pub route: String,
    pub adjacent: Peer,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outbound {
    pub grant: Grant,
    pub name: String,
    pub names: Vec<String>,
    pub balance: Balance,
    pub mandatory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbound {
    pub grant: Grant,
    pub backend: Option<IpNet>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transit {
    pub route: String,
    pub previous: Peer,
    pub next: Peer,
    pub limit: Limit,
    pub bytes_per_second: u64,
    pub quota_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    pub local: Peer,
    pub restrictions: Restrictions,
    pub outgoing: Vec<Outbound>,
    pub incoming: Vec<Inbound>,
    pub transit: Vec<Transit>,
}

impl View {
    pub fn renew_in_ms(&self) -> i64 {
        self.incoming
            .iter()
            .map(|a| &a.grant.limit)
            .chain(self.outgoing.iter().map(|a| &a.grant.limit))
            .chain(self.transit.iter().map(|a| &a.limit))
            .map(|l| i64::from(l.seconds) * 400)
            .min()
            .unwrap_or(120_000)
    }
}

pub type Target = (String, String);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Access {
    pub source: String,
    pub network: String,
    pub resource: String,
    pub service: Service,
}

#[derive(Default)]
pub struct Compiled {
    pub views: BTreeMap<Target, View>,
    pub reasons: BTreeMap<Access, BTreeMap<String, Option<i64>>>,
    pub transition: Option<i64>,
}

impl Compiled {
    fn wake(&mut self, at: i64) {
        self.transition = Some(self.transition.map_or(at, |t| t.min(at)));
    }
}

pub struct Policy {
    pub rev: u64,
    pub rules: BTreeMap<String, Rule>,
    pub generations: BTreeMap<String, String>,
    pub resources: BTreeMap<String, Resource>,
    members: BTreeMap<Target, Member>,
    groups: BTreeMap<String, Group>,
}

impl Policy {
    pub fn load(db: &Connection, t: &str) -> Result<Self> {
        let rev = db.query_row(
            "SELECT rev FROM tenant WHERE id=? AND status='active'",
            [t],
            |r| r.get(0),
        )?;
        let mut q = db.prepare_cached(
            "SELECT m.device,m.network,m.id,m.address,d.binding,d.data_key,d.endpoint,
            d.owner,a.groups_json,d.tags,d.compliant,d.os,d.version,a.expires FROM member m
            JOIN device d ON m.tenant=d.tenant AND m.device=d.id
            JOIN account a ON d.tenant=a.tenant AND d.owner=a.id
            WHERE d.tenant=? AND d.status='active' AND a.active=1 AND a.role!='auditor'",
        )?;
        let members = q
            .query_map([t], |r| {
                let peer = Peer {
                    device: r.get(0)?,
                    network: r.get(1)?,
                    membership: r.get(2)?,
                    address: Ipv4Addr::from(r.get::<_, u32>(3)?),
                    binding: r.get(4)?,
                    data_key: r.get(5)?,
                    endpoint: r.get::<_, Option<String>>(6)?.map(|e| e.parse().unwrap()),
                };
                Ok((
                    (peer.device.clone(), peer.network.clone()),
                    Member {
                        peer,
                        owner: r.get(7)?,
                        groups: json_column(r, 8)?,
                        tags: json_column(r, 9)?,
                        compliant: r.get(10)?,
                        os: r.get(11)?,
                        version: r.get::<_, String>(12)?.parse().ok(),
                        expires: r.get(13)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let groups = db
            .prepare_cached("SELECT name,policy FROM group_policy WHERE tenant=?")?
            .query_map([t], |r| Ok((r.get(0)?, json_column(r, 1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let rules = db
            .prepare_cached("SELECT id,spec FROM rule WHERE tenant=?")?
            .query_map([t], |r| Ok((r.get(0)?, json_column(r, 1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let generations = db
            .prepare_cached("SELECT id,generation FROM rule WHERE tenant=?")?
            .query_map([t], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let resources = db
            .prepare_cached("SELECT id,spec FROM resource WHERE tenant=?")?
            .query_map([t], |r| Ok((r.get(0)?, json_column(r, 1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self {
            rev,
            rules,
            generations,
            resources,
            members,
            groups,
        })
    }

    pub fn check_resource(&self, r: &Resource) -> Result<()> {
        label(&r.name)?;
        label(&r.id)?;
        if r.executors.is_empty()
            || r.executors.iter().collect::<BTreeSet<_>>().len() != r.executors.len()
            || (r.kind == Kind::Device && (r.executors.len() != 1 || r.backend.is_some()))
            || (r.kind != Kind::Device && r.mapped.is_none())
            || (matches!(r.kind, Kind::Subnet | Kind::Dns) && r.backend.is_none())
            || r.names.iter().any(|name| !valid_domain(name))
        {
            return Err(invalid("INVALID_RESOURCE"));
        }
        for id in &r.executors {
            let m = self
                .members
                .get(&(id.clone(), r.network.clone()))
                .ok_or(invalid("INVALID_EXECUTOR"))?;
            if !capable(m, r.kind) {
                return Err(invalid("MISSING_EXECUTOR_CAPABILITY"));
            }
        }
        if r.mapped.is_some_and(|ip| {
            ip.addr() != ip.network() || (r.kind == Kind::Device && ip.prefix_len() != 32)
        }) {
            return Err(invalid("INVALID_PREFIX"));
        }
        if let Some(backend) = r.backend
            && (backend.addr() != backend.network()
                || !r.mapped.is_some_and(|m| {
                    m.prefix_len() == backend.prefix_len()
                        && m.addr().is_ipv4() == backend.addr().is_ipv4()
                }))
        {
            return Err(invalid("INVALID_MAPPING"));
        }
        if r.kind == Kind::Exit && r.backend.is_some() {
            return Err(invalid("INVALID_EXIT"));
        }
        Ok(())
    }

    pub fn compile(&self, at: i64) -> Result<Compiled> {
        let mut out = Compiled::default();
        for (key, m) in &self.members {
            if let Some(expiry) = m.expires {
                if expiry <= at {
                    continue;
                }
                out.wake(expiry);
            }
            let policies = m
                .groups
                .iter()
                .filter_map(|g| self.groups.get(g))
                .collect::<Vec<_>>();
            let force: BTreeSet<_> = policies
                .iter()
                .filter_map(|g| g.force_exit.clone())
                .collect();
            let mut restrictions = Restrictions {
                exit: policies
                    .iter()
                    .map(|g| g.exit.clone())
                    .max()
                    .unwrap_or_default(),
                force_exit: force.first().cloned(),
                conflict: force.len() > 1,
                allow_fallback: !policies.is_empty() && policies.iter().all(|g| g.allow_fallback),
            };
            if !force.is_empty() {
                restrictions.exit = restrictions.exit.max(ExitControl::Locked);
                restrictions.allow_fallback = false;
            }
            out.views.insert(
                key.clone(),
                View {
                    local: m.peer.clone(),
                    restrictions,
                    outgoing: Vec::new(),
                    incoming: Vec::new(),
                    transit: Vec::new(),
                },
            );
        }
        for rule in self.rules.values() {
            if rule.disabled || rule.expires.is_some_and(|end| end <= at) {
                continue;
            }
            if let Some(start) = rule.starts
                && start > at
            {
                out.wake(start);
                continue;
            }
            let mut end = rule.expires;
            if let Some(h) = &rule.schedule {
                let next = (at / 60_000 + 1) * 60_000;
                out.wake(next);
                if !h.active(at) {
                    continue;
                }
                for n in 0..=5 {
                    let boundary = next + 60_000 * n;
                    if !h.active(boundary) {
                        end = Some(end.map_or(boundary, |e| e.min(boundary)));
                        break;
                    }
                }
            }
            if let Some(end) = end {
                out.wake(end)
            }
            let r = self
                .resources
                .get(&rule.resource)
                .ok_or(invalid("RESOURCE_IN_USE"))?;
            for (src, d) in &self.members {
                if !out.views.contains_key(src) || !rule.matches(d) {
                    continue;
                }
                for executor in &r.executors {
                    if &src.0 == executor {
                        continue;
                    }
                    let dst = (executor.clone(), r.network.clone());
                    if !out.views.contains_key(&dst) {
                        continue;
                    }
                    let Some(m) = self.members.get(&dst).filter(|m| capable(m, r.kind)) else {
                        continue;
                    };
                    self.grant(&mut out, rule, r, src, &dst, m, end)?;
                }
            }
        }
        let mut visible: BTreeMap<&str, Vec<(&str, IpNet, &[String])>> = BTreeMap::new();
        for v in out.views.values() {
            let ranges = visible.entry(&v.local.device).or_default();
            for a in v.outgoing.iter().filter(|a| a.grant.kind != Kind::Exit) {
                let g = &a.grant;
                if ranges.iter().any(|(key, net, names)| {
                    *key != g.resource
                        && (net.contains(&g.destination)
                            || g.destination.contains(net)
                            || a.names.iter().any(|s| names.contains(s)))
                }) {
                    return Err(conflict("AMBIGUOUS_DESTINATION"));
                }
                if g.destination
                    .contains(&std::net::IpAddr::V4(v.local.address))
                {
                    return Err(conflict("LOCAL_ADDRESS_CONFLICT"));
                }
                ranges.push((&g.resource, g.destination, &a.names));
            }
        }
        Ok(out)
    }

    fn grant(
        &self,
        out: &mut Compiled,
        rule: &Rule,
        r: &Resource,
        src: &Target,
        dst: &Target,
        m: &Member,
        end: Option<i64>,
    ) -> Result<()> {
        let source = &self.members[src].peer;
        let target = &m.peer;
        let end = [end, self.members[src].expires, m.expires]
            .into_iter()
            .flatten()
            .min();
        let limit = Limit {
            grade: rule.grade,
            seconds: rule.lease_seconds.unwrap_or(rule.grade.lifetime()),
            grace: rule.grace_seconds,
            end,
        };
        let mut via = None;
        if let Some(v) = &rule.via {
            let hops: Vec<_> = v
                .hops
                .iter()
                .filter_map(|hop| self.members.get(&(hop.clone(), rule.network.clone())))
                .filter(|m| {
                    m.tags.contains("relay")
                        && m.peer.device != src.0
                        && m.peer.device != dst.0
                        && out
                            .views
                            .contains_key(&(m.peer.device.clone(), m.peer.network.clone()))
                })
                .map(|m| &m.peer)
                .collect();
            if hops.len() == v.hops.len() {
                let route = digest(serde_json::to_vec(&(
                    &self.generations[&rule.id],
                    &source.membership,
                    source.binding,
                    &target.membership,
                    target.binding,
                    &v.hops,
                ))?);
                for (idx, h) in hops.iter().enumerate() {
                    let key = (h.device.clone(), h.network.clone());
                    out.views.get_mut(&key).unwrap().transit.push(Transit {
                        route: route.clone(),
                        previous: idx.checked_sub(1).map_or(source, |i| hops[i]).clone(),
                        next: hops.get(idx + 1).copied().unwrap_or(target).clone(),
                        limit: limit.clone(),
                        bytes_per_second: v.bytes_per_second,
                        quota_bytes: v.quota_bytes,
                    });
                }
                via = Some((route, hops, v.required));
            }
            if v.required && via.is_none() {
                return Ok(());
            }
        }
        let grant = |peer: &Peer, from_source: bool| {
            let path = via.as_ref().map(|(route, hops, required)| RelayPath {
                route: route.clone(),
                adjacent: match from_source {
                    true => hops[0].clone(),
                    false => (*hops.last().unwrap()).clone(),
                },
                required: *required,
            });
            Grant {
                generation: self.generations[&rule.id].clone(),
                resource: r.id.clone(),
                kind: r.kind,
                destination: r
                    .mapped
                    .unwrap_or_else(|| IpNet::from(std::net::IpAddr::V4(target.address))),
                services: rule.services.clone(),
                peer: peer.clone(),
                path,
                limit: limit.clone(),
            }
        };
        let mut names = r.names.clone();
        if r.kind == Kind::Device {
            names.push(format!("{}.{}.mesh", target.device, target.network));
        }
        out.views.get_mut(src).unwrap().outgoing.push(Outbound {
            grant: grant(target, true),
            name: r.name.clone(),
            names,
            balance: r.balance,
            mandatory: r.mandatory,
        });
        out.views.get_mut(dst).unwrap().incoming.push(Inbound {
            grant: grant(source, false),
            backend: r.backend,
        });
        for &service in &rule.services {
            let access = Access {
                source: src.0.clone(),
                network: src.1.clone(),
                resource: r.id.clone(),
                service,
            };
            out.reasons
                .entry(access)
                .or_default()
                .insert(rule.id.clone(), end);
        }
        Ok(())
    }
}

fn capable(m: &Member, kind: Kind) -> bool {
    match kind {
        Kind::Device => true,
        Kind::Exit => m.tags.contains("exit"),
        Kind::Subnet | Kind::Dns => m.tags.contains("gateway"),
    }
}

fn valid_domain(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
