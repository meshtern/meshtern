mod compiler;
mod rules;
mod view;

pub use rules::{Resource, Rule, RuleTarget, Schedule, Selector, Via};
pub use view::{
    Balance, BandwidthLimit, CandidateKind, DnsMapping, ExitControl, Grade, Grant, Inbound, Kind,
    Limit, MAX_LOCAL_ENDPOINTS, MAX_REFLECTED_ENDPOINTS, ObservedEndpoint, Outbound, Peer,
    Protocol, RelayPath, Restrictions, RouterAccess, Service, Transit, Transport, View,
    WireGuardGrant, WireGuardPeerView, candidate_ip,
};

use crate::{
    auth::{Group, label},
    error::{Result, conflict, invalid},
    store::json_column,
};
use ipnet::IpNet;
use rusqlite::{Connection, params};
use semver::Version;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

struct Member {
    peer: Peer,
    name: String,
    hostname: String,
    bandwidth: BandwidthLimit,
    owner: Option<String>,
    groups: BTreeSet<String>,
    tags: BTreeSet<String>,
    compliant: bool,
    subnet_router: bool,
    os: String,
    version: Option<Version>,
    expires: Option<i64>,
}

impl BandwidthLimit {
    pub(crate) fn validate(self) -> Result<Self> {
        for rate in [self.rx_bps, self.tx_bps].into_iter().flatten() {
            if !(1024..=10_000_000_000).contains(&rate) {
                return Err(invalid("INVALID_BANDWIDTH"));
            }
        }
        Ok(self)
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
    pub(crate) router_rules: BTreeMap<String, String>,
    pub(crate) satellites: BTreeMap<String, bool>,
    assistants: BTreeMap<String, Vec<Assistant>>,
    pub(crate) pools: BTreeSet<IpNet>,
    pub reasons: BTreeMap<Access, BTreeMap<String, Option<i64>>>,
    pub transition: Option<i64>,
    conflicts: BTreeMap<(String, String), &'static str>,
}

struct Assistant {
    device: String,
    binding: u64,
    endpoint: Option<SocketAddr>,
}

impl Compiled {
    pub(crate) fn assistant_addresses(
        &self,
        local: &Peer,
        observed: impl Fn(&str, u64, Option<SocketAddr>) -> Option<SocketAddr>,
    ) -> Vec<SocketAddr> {
        let mut addresses = Vec::new();
        for assistant in self.assistants.get(&local.network).into_iter().flatten() {
            if assistant.device == local.device {
                continue;
            }
            if let Some(addr) = observed(&assistant.device, assistant.binding, assistant.endpoint)
                .or(assistant.endpoint)
                && !addresses.contains(&addr)
            {
                addresses.push(addr);
            }
        }
        addresses
    }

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
                routes.extend(a.grant.relay_paths().map(|p| p.route.clone()));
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
    pub(crate) max_lease_secs: u32,
    pub rules: BTreeMap<String, Rule>,
    pub generations: BTreeMap<String, String>,
    pub resources: BTreeMap<String, Resource>,
    members: BTreeMap<Target, Member>,
    wireguard: BTreeMap<Target, (String, String)>,
    groups: BTreeMap<String, Group>,
    reserved: BTreeSet<IpNet>,
}

impl Policy {
    pub fn load(db: &Connection, t: &str) -> Result<Self> {
        let (rev, max_lease_secs) = db.query_row(
            "SELECT rev,max_lease_secs FROM tenant t JOIN settings s ON s.tenant=t.id
             WHERE t.id=? AND t.status='active'",
            [t],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let infrastructure = crate::satellites::INFRASTRUCTURE;
        let mut q = db.prepare_cached(&format!(
            "SELECT m.device,m.network,m.id,m.address,d.binding,d.data_key,d.endpoint,
            d.owner,a.groups_json,d.tags,d.compliant,d.os,d.version,a.expires,d.transports,d.subnet_router,
            d.rx_bps,d.tx_bps,coalesce(d.display_name,d.name),{infrastructure},w.gateway,w.public_key,d.name FROM member m
            JOIN device d ON m.tenant=d.tenant AND m.device=d.id
            JOIN account a ON d.tenant=a.tenant AND d.owner=a.id
            LEFT JOIN wireguard_peer w ON w.tenant=d.tenant AND w.device=d.id
            WHERE (w.device IS NULL OR (w.network=m.network AND w.revoked_at IS NULL AND EXISTS(
                SELECT 1 FROM device g JOIN member gm ON gm.tenant=g.tenant AND gm.device=g.id
                WHERE g.tenant=w.tenant AND g.id=w.gateway AND gm.network=w.network AND g.status='active'
                AND EXISTS(SELECT 1 FROM json_each(g.tags) WHERE value='gateway'))))
            AND d.tenant=? AND d.status='active' AND ({infrastructure} OR (a.active=1 AND a.role!='auditor'))"
        ))?;
        let mut wireguard = BTreeMap::new();
        let members = q
            .query_map([t], |r| {
                let personal = !r.get::<_, bool>(19)?;
                let peer = Peer {
                    wireguard: false,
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
                    local_endpoints: Vec::new(),
                    reflected_endpoints: Vec::new(),
                    nat_symmetric: false,
                    transports: json_column(r, 14)?,
                };
                let target = (peer.device.clone(), peer.network.clone());
                if let Some(gateway) = r.get(20)? {
                    wireguard.insert(target.clone(), (gateway, r.get(21)?));
                }
                Ok((
                    target,
                    Member {
                        peer,
                        name: r.get(18)?,
                        hostname: r.get(22)?,
                        owner: personal.then(|| r.get(7)).transpose()?,
                        groups: match personal {
                            true => json_column(r, 8)?,
                            false => BTreeSet::new(),
                        },
                        tags: json_column(r, 9)?,
                        compliant: r.get(10)?,
                        os: r.get(11)?,
                        version: r.get::<_, String>(12)?.parse().ok(),
                        expires: personal.then(|| r.get(13)).transpose()?.flatten(),
                        subnet_router: r.get(15)?,
                        bandwidth: BandwidthLimit {
                            rx_bps: r.get(16)?,
                            tx_bps: r.get(17)?,
                        },
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let groups: BTreeMap<String, Group> = db
            .prepare_cached("SELECT name,policy FROM group_policy WHERE tenant=?")?
            .query_map([t], |r| Ok((r.get(0)?, json_column(r, 1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for group in groups.values() {
            BandwidthLimit {
                rx_bps: group.rx_bps,
                tx_bps: group.tx_bps,
            }
            .validate()?;
        }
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
            max_lease_secs,
            reserved,
            rules,
            generations,
            resources,
            members,
            wireguard,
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
        if r.kind == Kind::Device
            || r.id.starts_with("device:")
            || r.executors.is_empty()
            || r.kind != Kind::Dns && !r.dns_subnets.is_empty()
            || r.executors.iter().collect::<BTreeSet<_>>().len() != r.executors.len()
            || r.mapped.is_none()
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
            ip.addr() != ip.network() || r.kind != Kind::Exit && ip.prefix_len() == 0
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
}

fn check_capability(m: &Member, kind: Kind) -> Result<()> {
    match kind {
        Kind::Device => Ok(()),
        Kind::Subnet | Kind::Dns if m.os == "windows" && m.subnet_router => Ok(()),
        _ if m.os != "linux" => Err(invalid("UNSUPPORTED_EXECUTOR_PLATFORM")),
        Kind::Exit if m.tags.contains("exit") => Ok(()),
        Kind::Subnet | Kind::Dns if m.subnet_router || m.tags.contains("gateway") => Ok(()),
        _ => Err(invalid("MISSING_EXECUTOR_CAPABILITY")),
    }
}

pub(crate) fn ensure_router_unused(
    db: &Connection,
    t: &str,
    device: &str,
    network: Option<&str>,
) -> Result<()> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM resource r, json_each(r.spec,'$.executors') e
         WHERE r.tenant=?1 AND e.value=?2 AND (?3 IS NULL OR r.network=?3)
         AND r.spec->>'kind' IN ('subnet','dns'))",
        params![t, device, network],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(conflict("SUBNET_ROUTER_IN_USE"));
    }
    Ok(())
}

pub(crate) fn identity_tag(tag: &str) -> bool {
    tag.strip_prefix("tag:")
        .is_some_and(|slug| !slug.contains('.') && valid_domain(slug))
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
