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
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Wss,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedEndpoint {
    pub source: IpAddr,
    pub udp_port: Option<u16>,
}

impl ObservedEndpoint {
    pub fn udp(self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.source, self.udp_port?))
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
    #[serde(skip)]
    pub observed: Option<ObservedEndpoint>,
    pub transports: BTreeSet<Transport>,
}

impl Peer {
    pub fn ip(&self, v6: bool) -> IpAddr {
        if !v6 {
            return self.address.into();
        }
        let [a, b, c, d] = self.address.octets();
        Ipv6Addr::new(
            0xfd77,
            0x4d54,
            0,
            0,
            0,
            0,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        )
        .into()
    }

    pub fn udp_endpoint(&self) -> Option<SocketAddr> {
        self.observed
            .and_then(ObservedEndpoint::udp)
            .or(self.endpoint)
    }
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
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub excluded: BTreeSet<IpNet>,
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
    pub alias: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_priority: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dns_subnets: BTreeSet<String>,
    pub balance: Balance,
    pub mandatory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbound {
    pub grant: Grant,
    pub backend: Option<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_mappings: Vec<DnsMapping>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMapping {
    pub backend: IpNet,
    pub destination: IpNet,
    pub limit: Limit,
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
    pub enforced: BTreeSet<IpNet>,
    pub internal: BTreeSet<IpNet>,
    pub outgoing: Vec<Outbound>,
    pub incoming: Vec<Inbound>,
    pub transit: Vec<Transit>,
}

impl View {
    pub fn neighbors(&self) -> impl Iterator<Item = (&Peer, &Limit)> {
        let grants = self
            .incoming
            .iter()
            .map(|i| &i.grant)
            .chain(self.outgoing.iter().map(|o| &o.grant));
        grants
            .flat_map(|g| {
                let direct = g
                    .path
                    .as_ref()
                    .is_none_or(|path| !path.required)
                    .then_some(&g.peer);
                let relay = g.path.as_ref().map(|path| &path.adjacent);
                [direct, relay]
                    .into_iter()
                    .flatten()
                    .map(|peer| (peer, &g.limit))
            })
            .chain(
                self.transit
                    .iter()
                    .flat_map(|r| [(&r.previous, &r.limit), (&r.next, &r.limit)]),
            )
    }

    pub fn renew_in_ms(&self) -> i64 {
        self.incoming
            .iter()
            .map(|a| &a.grant.limit)
            .chain(
                self.incoming
                    .iter()
                    .flat_map(|i| i.dns_mappings.iter().map(|m| &m.limit)),
            )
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
    pub destination: IpNet,
}

#[derive(Default)]
pub struct Compiled {
    pub views: BTreeMap<Target, View>,
    pub reasons: BTreeMap<Access, BTreeMap<String, Option<i64>>>,
    pub transition: Option<i64>,
    conflicts: BTreeMap<(String, String), &'static str>,
}

impl Compiled {
    pub fn check_changes(&self, before: &Self) -> Result<()> {
        for (key, code) in &self.conflicts {
            if before.conflicts.get(key) != Some(code) {
                return Err(conflict(code));
            }
        }
        Ok(())
    }

    // A scheduled rule or a new membership can introduce a conflict after
    // preview. Withdraw both sides of that grant, keeping unrelated views live.
    fn isolate_conflicts(&mut self) {
        let mut visible = BTreeMap::<&str, Vec<&Outbound>>::new();
        let mut addresses = BTreeMap::<&str, Vec<IpAddr>>::new();
        let mut sources = BTreeMap::<_, Vec<&Grant>>::new();
        for v in self.views.values() {
            addresses
                .entry(&v.local.device)
                .or_default()
                .extend([v.local.ip(false), v.local.ip(true)]);
            for i in &v.incoming {
                let g = &i.grant;
                if g.kind == Kind::Dns {
                    continue;
                }
                let peers = sources
                    .entry((&v.local.device, g.peer.address))
                    .or_default();
                for prior in peers
                    .iter()
                    .filter(|p| p.peer.membership != g.peer.membership)
                {
                    for ambiguous in [*prior, g] {
                        self.conflicts.insert(
                            (ambiguous.peer.device.clone(), ambiguous.resource.clone()),
                            "AMBIGUOUS_SOURCE",
                        );
                    }
                }
                peers.push(g);
            }
        }
        for v in self.views.values() {
            let device = &v.local.device;
            let ranges = visible.entry(device).or_default();
            for a in v.outgoing.iter().filter(|a| a.grant.kind != Kind::Exit) {
                let g = &a.grant;
                for prior in ranges.iter() {
                    let other = &prior.grant;
                    if other.resource != g.resource
                        && (crate::mapping::overlaps(other.destination, g.destination)
                            || !(other.kind == Kind::Dns && g.kind == Kind::Dns)
                                && a.names.iter().any(|s| prior.names.contains(s)))
                    {
                        for resource in [&other.resource, &g.resource] {
                            self.conflicts.insert(
                                (device.clone(), resource.clone()),
                                "AMBIGUOUS_DESTINATION",
                            );
                        }
                    }
                }
                if addresses[device.as_str()]
                    .iter()
                    .any(|ip| g.destination.contains(ip))
                {
                    self.conflicts.insert(
                        (device.clone(), g.resource.clone()),
                        "LOCAL_ADDRESS_CONFLICT",
                    );
                }
                ranges.push(a);
            }
        }
        if self.conflicts.is_empty() {
            return;
        }
        let blocked = |device: &String, resource: &String| {
            self.conflicts
                .contains_key(&(device.clone(), resource.clone()))
        };
        let mut routes = BTreeSet::new();
        for v in self.views.values_mut() {
            v.outgoing.retain(|a| {
                if !blocked(&v.local.device, &a.grant.resource) {
                    return true;
                }
                if let Some(path) = &a.grant.path {
                    routes.insert(path.route.clone());
                }
                false
            });
            v.incoming
                .retain(|i| !blocked(&i.grant.peer.device, &i.grant.resource));
        }
        for v in self.views.values_mut() {
            v.transit.retain(|r| !routes.contains(&r.route));
        }
        self.reasons.retain(|a, _| !blocked(&a.source, &a.resource));
    }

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
    reserved: BTreeSet<IpNet>,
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
            d.owner,a.groups_json,d.tags,d.compliant,d.os,d.version,a.expires,d.transports FROM member m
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
                    endpoint: r.get::<_, Option<String>>(6)?.map(|e| {
                        let mut addr = e.parse::<SocketAddr>().unwrap();
                        addr.set_ip(addr.ip().to_canonical());
                        addr
                    }),
                    observed: None,
                    transports: json_column(r, 14)?,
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
        let reserved = db
            .prepare_cached("SELECT cidr FROM pool WHERE tenant=?")?
            .query_map([t], |row| {
                row.get::<_, String>(0)?
                    .parse::<IpNet>()
                    .map_err(|_| rusqlite::Error::InvalidQuery)
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self {
            rev,
            reserved,
            rules,
            generations,
            resources,
            members,
            groups,
        })
    }

    pub fn requires_exit(&self, resource: &str) -> bool {
        self.groups
            .values()
            .any(|g| g.force_exit.as_deref() == Some(resource))
    }

    pub fn check_resource(&self, r: &Resource) -> Result<()> {
        label(&r.name)?;
        label(&r.id)?;
        if self.requires_exit(&r.id)
            && (r.kind != Kind::Exit
                || self
                    .resources
                    .get(&r.id)
                    .is_some_and(|old| old.network != r.network))
        {
            return Err(conflict("RESOURCE_IN_USE"));
        }
        if r.executors.is_empty()
            || r.kind != Kind::Dns && !r.dns_subnets.is_empty()
            || r.executors.iter().collect::<BTreeSet<_>>().len() != r.executors.len()
            || (r.kind == Kind::Device && (r.executors.len() != 1 || r.backend.is_some()))
            || (r.kind != Kind::Device && r.mapped.is_none())
            || (matches!(r.kind, Kind::Subnet | Kind::Dns) && r.backend.is_none())
            || r.names.iter().any(|name| !valid_domain(name))
            || r.alias_host.is_some_and(|host| {
                r.kind != Kind::Subnet || !r.backend.is_some_and(|net| net.contains(&host))
            })
            || r.kind == Kind::Dns
                && (r.names.is_empty()
                    || !r
                        .backend
                        .is_some_and(|net| net.prefix_len() == net.max_prefix_len()))
            || r.kind == Kind::Subnet
                && !r.names.is_empty()
                && r.alias_host.is_none()
                && r.backend
                    .is_some_and(|net| net.prefix_len() != net.max_prefix_len())
            || r.kind != Kind::Exit && r.mandatory
        {
            return Err(invalid("INVALID_RESOURCE"));
        }
        for id in &r.executors {
            let m = self
                .members
                .get(&(id.clone(), r.network.clone()))
                .ok_or(invalid("INVALID_EXECUTOR"))?;
            check_capability(m, r.kind)?;
        }
        if r.mapped.is_some_and(|ip| {
            ip.addr() != ip.network()
                || r.kind != Kind::Exit && ip.prefix_len() == 0
                || r.kind == Kind::Device && ip.prefix_len() != ip.max_prefix_len()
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
                .filter(|id| {
                    !self
                        .resources
                        .get(id)
                        .is_some_and(|r| r.executors.contains(&key.0))
                })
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
                    internal: BTreeSet::new(),
                    enforced: BTreeSet::new(),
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
                if r.kind == Kind::Exit && r.executors.contains(&src.0) {
                    continue;
                }
                let source = out.views.get_mut(src).unwrap();
                if let Some(net) = r.mapped {
                    if r.kind != Kind::Exit {
                        source.internal.insert(net);
                    }
                    if r.mandatory {
                        source.enforced.insert(net);
                    }
                }
                for executor in &r.executors {
                    if &src.0 == executor {
                        continue;
                    }
                    let dst = (executor.clone(), r.network.clone());
                    if !out.views.contains_key(&dst) {
                        continue;
                    }
                    self.grant(&mut out, rule, r, src, &dst, end)?;
                }
            }
        }
        let mut reserved = self.reserved.clone();
        reserved.extend(
            self.resources
                .values()
                .filter(|r| r.kind != Kind::Exit)
                .flat_map(|r| r.mapped.into_iter().chain(r.backend)),
        );
        out.isolate_conflicts();
        self.map_dns(&mut out);
        let mut internal = BTreeMap::<String, BTreeSet<IpNet>>::new();
        let mut enforced = BTreeMap::<String, BTreeSet<IpNet>>::new();
        for v in out.views.values() {
            if !v.internal.is_empty() {
                internal
                    .entry(v.local.device.clone())
                    .or_default()
                    .extend(&v.internal);
            }
            if !v.enforced.is_empty() {
                enforced
                    .entry(v.local.device.clone())
                    .or_default()
                    .extend(&v.enforced);
            }
        }
        let mut excluded = BTreeMap::new();
        for v in out.views.values_mut() {
            for a in v.outgoing.iter_mut().filter(|a| a.grant.kind == Kind::Exit) {
                let g = &mut a.grant;
                g.excluded.extend(
                    internal
                        .get(&v.local.device)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|n| crate::mapping::overlaps(*n, g.destination)),
                );
                if let Some(required) = enforced.get(&v.local.device) {
                    g.excluded.extend(required.iter().copied().filter(|n| {
                        crate::mapping::overlaps(*n, g.destination)
                            && (!a.mandatory || n.prefix_len() > g.destination.prefix_len())
                    }));
                }
                if v.restrictions.conflict
                    || !a.mandatory
                        && match &v.restrictions.force_exit {
                            Some(id) => id != &g.resource,
                            None => v.restrictions.exit != ExitControl::Choose,
                        }
                {
                    g.excluded.insert(g.destination);
                }
                excluded.insert(
                    (v.local.device.clone(), g.generation.clone()),
                    g.excluded.clone(),
                );
            }
        }
        for v in out.views.values_mut() {
            for entry in v.incoming.iter_mut().filter(|i| i.grant.kind == Kind::Exit) {
                let g = &mut entry.grant;
                g.excluded = excluded[&(g.peer.device.clone(), g.generation.clone())].clone();
                // Only the exit needs the tenant-wide deny ranges.
                g.excluded.extend(
                    reserved
                        .iter()
                        .copied()
                        .filter(|n| crate::mapping::overlaps(*n, g.destination)),
                );
            }
        }
        Ok(out)
    }

    fn map_dns(&self, out: &mut Compiled) {
        // Derive both views from the same surviving source grants. A DNS
        // gateway gets the address translation, never a subnet forwarding grant.
        let mut mappings = BTreeMap::new();
        for view in out.views.values_mut() {
            if !view.outgoing.iter().any(|o| o.grant.kind == Kind::Dns) {
                continue;
            }
            let (resolvers, services): (Vec<_>, Vec<_>) = view
                .outgoing
                .iter_mut()
                .partition(|o| o.grant.kind == Kind::Dns);
            for resolver in resolvers {
                let dns = &resolver.grant;
                let sites = &self.resources[&dns.resource].dns_subnets;
                let mut answers = Vec::new();
                for service in &services {
                    let g = &service.grant;
                    if g.kind != Kind::Subnet || g.peer.network != dns.peer.network {
                        continue;
                    }
                    let selected = match sites.is_empty() {
                        true => g.peer.device == dns.peer.device,
                        false => sites.contains(&g.resource),
                    };
                    if !selected {
                        continue;
                    }
                    let backend = self.resources[&g.resource].backend.unwrap();
                    let mapping = DnsMapping {
                        backend: match g.destination.prefix_len() == backend.prefix_len() {
                            true => backend,
                            false => crate::mapping::translate(g.destination.addr(), backend)
                                .unwrap()
                                .into(),
                        },
                        destination: g.destination,
                        limit: g.limit.clone(),
                    };
                    resolver.dns_subnets.insert(g.resource.clone());
                    if !answers.contains(&mapping) {
                        answers.push(mapping);
                    }
                }
                mappings.insert(
                    (
                        view.local.membership.clone(),
                        dns.peer.membership.clone(),
                        dns.generation.clone(),
                    ),
                    answers,
                );
            }
        }
        for v in out.views.values_mut() {
            for i in v.incoming.iter_mut().filter(|i| i.grant.kind == Kind::Dns) {
                i.dns_mappings = mappings
                    .remove(&(
                        i.grant.peer.membership.clone(),
                        v.local.membership.clone(),
                        i.grant.generation.clone(),
                    ))
                    .unwrap();
            }
        }
    }

    fn grant(
        &self,
        out: &mut Compiled,
        rule: &Rule,
        r: &Resource,
        src: &Target,
        dst: &Target,
        end: Option<i64>,
    ) -> Result<()> {
        let m = &self.members[dst];
        if check_capability(m, r.kind).is_err() {
            return Ok(());
        }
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
                    hops.iter()
                        .map(|p| (&p.membership, p.binding))
                        .collect::<Vec<_>>(),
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
        let range = r
            .mapped
            .unwrap_or_else(|| IpNet::from(IpAddr::V4(target.address)));
        let destination = match rule.host {
            Some(addr) => IpNet::from(crate::mapping::translate(addr, range).unwrap()),
            None => range,
        };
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
                destination,
                excluded: BTreeSet::new(),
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
        let alias = match r.kind {
            Kind::Device => Some(destination.addr()),
            Kind::Subnet => {
                crate::mapping::translate(r.alias_host.unwrap_or(r.backend.unwrap().addr()), range)
                    .filter(|addr| destination.contains(addr))
            }
            _ => None,
        };
        if r.kind == Kind::Subnet && alias.is_none() {
            names.clear();
        }
        let outgoing = out.views.get_mut(src).unwrap();
        if r.kind == Kind::Device {
            outgoing.internal.insert(range);
        }
        outgoing.outgoing.push(Outbound {
            grant: grant(target, true),
            name: r.name.clone(),
            names,
            alias,
            dns_priority: (r.kind == Kind::Dns).then_some(r.dns_priority),
            dns_subnets: BTreeSet::new(),
            balance: match r.kind {
                Kind::Subnet => r.balance,
                _ => Balance::Primary,
            },
            mandatory: r.mandatory,
        });
        out.views.get_mut(dst).unwrap().incoming.push(Inbound {
            grant: grant(source, false),
            backend: r.backend,
            dns_mappings: Vec::new(),
            zones: match r.kind {
                Kind::Dns => r.names.clone(),
                _ => Vec::new(),
            },
        });
        for &service in &rule.services {
            let access = Access {
                source: src.0.clone(),
                network: src.1.clone(),
                resource: r.id.clone(),
                service,
                destination,
            };
            out.reasons
                .entry(access)
                .or_default()
                .insert(rule.id.clone(), end);
        }
        Ok(())
    }
}

fn check_capability(m: &Member, kind: Kind) -> Result<()> {
    match kind {
        Kind::Device => Ok(()),
        _ if m.os != "linux" => Err(invalid("UNSUPPORTED_EXECUTOR_PLATFORM")),
        Kind::Exit if m.tags.contains("exit") => Ok(()),
        Kind::Subnet | Kind::Dns if m.tags.contains("gateway") => Ok(()),
        _ => Err(invalid("MISSING_EXECUTOR_CAPABILITY")),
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
