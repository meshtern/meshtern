pub use crate::client::Membership;
use crate::{
    auth::{Actor, Role, account, group_policies, label},
    changes, enroll,
    error::{DENIED, Fault, MISSING, Result, conflict, invalid},
    policy::{Compiled, Policy, Protocol, Rule, RuleTarget, Service, ensure_router_unused},
    satellites,
    store::{advance, audit, audit_event, audit_source_ip, id, now},
};
use ipnet::Ipv4Net;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv4Addr};

#[derive(Serialize)]
pub(crate) struct Entry {
    pub id: String,
    pub name: String,
}

pub(crate) fn directory(db: &Connection, actor: &Actor) -> Result<Vec<Entry>> {
    let allowed = group_policies(db, actor)?
        .into_iter()
        .flat_map(|group| group.networks)
        .collect::<BTreeSet<_>>();
    let mut query =
        db.prepare_cached("SELECT id,name FROM network WHERE tenant=? ORDER BY name")?;
    let mut networks = query
        .query_map([&actor.tenant], |row| {
            Ok(Entry {
                id: row.get(0)?,
                name: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    networks.retain(|entry| {
        actor.can_network(&entry.id) && (actor.role == Role::Admin || allowed.contains(&entry.id))
    });
    Ok(networks)
}

pub(crate) struct EmployeeDevice {
    pub actor: Actor,
    id: String,
    os: String,
    pub member: Option<Membership>,
}

pub(crate) fn employee_device(db: &Connection, cert: &str) -> Result<EmployeeDevice> {
    // Deployment and invitation credentials may be scoped more narrowly than their owner.
    let (tenant, owner, device): (String, String, String) = db
        .query_row(
            "SELECT d.tenant,d.owner,d.id FROM device d JOIN tenant t ON t.id=d.tenant
         JOIN enrollment e ON e.tenant=d.tenant AND e.device=d.id
         JOIN enrollment_key k ON k.tenant=e.tenant AND k.digest=e.credential
         WHERE d.fingerprint=? AND d.status='active' AND t.status='active'
         AND e.status='active' AND k.kind='employee' AND k.owner=d.owner",
            [cert],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(DENIED)?;
    let actor = account(db, &tenant, &owner)?;
    if actor.role == Role::Auditor {
        return Err(DENIED);
    }
    let (info, _) = satellites::device(db, &tenant, &device)?;
    let mut members = memberships(db, &tenant, &device)?;
    if info.satellite || info.tags.iter().any(|t| t.starts_with("tag:")) || members.len() > 1 {
        return Err(DENIED);
    }
    Ok(EmployeeDevice {
        actor,
        id: device,
        os: info.os,
        member: members.pop(),
    })
}

pub(crate) fn switch(
    db: &Connection,
    device: EmployeeDevice,
    target: &str,
    online: &BTreeSet<String>,
) -> Result<(String, Ipv4Addr)> {
    let actor = &device.actor;
    let tenant = &actor.tenant;
    let authorize = |current: &Compiled| {
        if current
            .views
            .values()
            .any(|view| view.local.device == device.id && view.sign_out_locked())
        {
            return Err(Fault(DENIED.0, "MANAGED_EXIT"));
        }
        let entry = directory(db, actor)?
            .into_iter()
            .find(|entry| entry.id == target)
            .ok_or(DENIED)?;
        let manual = enroll::requires_approval(db, actor, &device.os, Some(&device.id))?;
        Ok((entry.name, manual))
    };
    if let Some(member) = &device.member
        && member.network == target
    {
        let current = Policy::load(db, tenant)?.compile_with_relays(now(), Some(online))?;
        let (name, _) = authorize(&current)?;
        return Ok((name, member.address));
    }
    let (_, result) = changes::track_in_transaction(db, actor, Some(online), |db, current, _| {
        let (name, manual) = authorize(current)?;
        if manual {
            return Err(Fault(DENIED.0, "APPROVAL_REQUIRED"));
        }
        if let Some(previous) = &device.member {
            ensure_router_unused(db, tenant, &device.id, Some(&previous.network))?;
            leave(db, tenant, &previous.network, &device.id)?;
        }
        let member = join(db, tenant, target, &device.id, None)?;
        advance(db, tenant)?;
        audit(db, tenant, &device.id, "device.network_switched", target)?;
        Ok((name, member.address))
    })?;
    Ok(result)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolInput {
    pub cidr: Ipv4Net,
    #[serde(default)]
    pub group: String,
    pub expand: Option<Ipv4Net>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialPolicy {
    #[default]
    Deny,
    #[serde(rename = "self")]
    Personal,
    Mesh,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkInput {
    pub name: String,
    pub pool: PoolInput,
    #[serde(default)]
    pub initial_policy: InitialPolicy,
}

pub(crate) fn rename(db: &Connection, actor: &Actor, network: &str, name: &str) -> Result<()> {
    let tenant = &actor.tenant;
    let previous: String = db.query_row(
        "SELECT name FROM network WHERE tenant=? AND id=?",
        params![tenant, network],
        |row| row.get(0),
    )?;
    if previous == name {
        return Ok(());
    }
    db.execute(
        "UPDATE network SET name=? WHERE tenant=? AND id=?",
        params![name, tenant, network],
    )
    .map_err(|err| match err.sqlite_error() {
        Some(e) if e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE => {
            conflict("NAME_TAKEN")
        }
        _ => err.into(),
    })?;
    audit_event(
        db,
        tenant,
        &actor.id,
        "network.renamed",
        network,
        "ok",
        &audit_source_ip(),
        &serde_json::json!({"from":previous,"to":name}),
    )
}

pub fn create(db: &Connection, actor: &Actor, input: NetworkInput) -> Result<String> {
    actor.require_global("networks:write")?;
    let target = match input.initial_policy {
        InitialPolicy::Deny => None,
        InitialPolicy::Personal => Some(RuleTarget::Personal {}),
        InitialPolicy::Mesh => Some(RuleTarget::Mesh {}),
    };
    if target.is_some() {
        actor.require_global("policies:write")?;
        actor.require("policies:deploy")?;
    }
    label(&input.name)?;
    let network = id();
    db.execute(
        "INSERT INTO network VALUES(?,?,?)",
        params![actor.tenant, network, input.name],
    )?;
    store_pool(db, actor, &network, &input.pool)?;
    let source = audit_source_ip();
    audit_event(
        db,
        &actor.tenant,
        &actor.id,
        "network.created",
        &network,
        "ok",
        &source,
        &serde_json::json!({"before":null,"after":{"id":network,"name":input.name,"pool":input.pool}}),
    )?;
    if let Some(target) = target {
        let rule = Rule {
            id: id(),
            network: network.clone(),
            target,
            subjects: Default::default(),
            services: [
                Protocol::Tcp,
                Protocol::Udp,
                Protocol::Icmp,
                Protocol::Icmpv6,
            ]
            .into_iter()
            .map(|protocol| {
                let (port, last) = match protocol {
                    Protocol::Tcp | Protocol::Udp => (1, u16::MAX),
                    Protocol::Icmp | Protocol::Icmpv6 => (0, 255),
                };
                Service {
                    protocol,
                    port,
                    last: Some(last),
                }
            })
            .collect(),
            disabled: false,
            bidirectional: false,
            host: None,
            starts: None,
            expires: None,
            schedule: None,
            grade: Default::default(),
            lease_seconds: None,
            grace_seconds: 0,
            via: None,
        };
        db.execute(
            "INSERT INTO rule VALUES(?,?,?,?)",
            params![actor.tenant, rule.id, serde_json::to_string(&rule)?, id()],
        )?;
        audit_event(
            db,
            &actor.tenant,
            &actor.id,
            "policy.changed",
            &rule.id,
            "ok",
            &source,
            &serde_json::json!({"before":{"rules":{&rule.id:null},"resources":{}},
                "after":{"rules":{&rule.id:&rule},"resources":{}}}),
        )?;
    }
    Ok(network)
}

pub fn pool(db: &Connection, actor: &Actor, network: &str, p: PoolInput) -> Result<()> {
    actor.require("networks:write")?;
    if !actor.can_network(network) || !p.group.is_empty() && !actor.can_group(&p.group) {
        return Err(DENIED);
    }
    store_pool(db, actor, network, &p)
}

fn store_pool(db: &Connection, actor: &Actor, network: &str, p: &PoolInput) -> Result<()> {
    let t = &actor.tenant;
    if !p.group.is_empty() {
        db.query_row(
            "SELECT 1 FROM group_policy WHERE tenant=? AND name=?",
            params![t, p.group],
            |_| Ok(()),
        )?;
    }
    if p.cidr.network() != p.cidr.addr()
        || p.cidr.addr().is_multicast()
        || p.cidr.addr().is_unspecified()
    {
        return Err(invalid("INVALID_PREFIX"));
    }
    let mappings = db
        .prepare_cached(
            "SELECT json_extract(spec,'$.mapped') FROM resource WHERE tenant=?1
        AND json_extract(spec,'$.kind')!='exit' AND json_extract(spec,'$.mapped') IS NOT NULL
        UNION ALL SELECT spec->>'$.target.mapped' FROM rule WHERE tenant=?1 AND spec->>'$.target.mapped' IS NOT NULL",
        )?
        .query_map([t], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if mappings
        .iter()
        .any(|net| crate::mapping::overlaps(net.parse().unwrap(), p.cidr.into()))
    {
        return Err(conflict("MAPPING_CONFLICT"));
    }
    if let Some(old) = p.expand {
        if !p.cidr.contains(&old) || p.cidr == old {
            return Err(conflict("POOL_CAN_ONLY_EXPAND"));
        }
        if db.execute(
            "DELETE FROM pool WHERE tenant=? AND network=? AND cidr=? AND team=?",
            params![t, network, old.to_string(), p.group],
        )? != 1
        {
            return Err(MISSING);
        }
    }
    for prior in pools(db, t, network)? {
        if p.cidr.contains(&prior.cidr) || prior.cidr.contains(&p.cidr) {
            return Err(conflict("OVERLAPPING_POOL"));
        }
    }
    db.execute(
        "INSERT INTO pool VALUES(?,?,?,?)",
        params![t, network, p.cidr.to_string(), p.group],
    )?;
    advance(db, t)?;
    audit(db, t, &actor.id, "pool.changed", network)
}

pub fn pools(db: &Connection, t: &str, network: &str) -> Result<Vec<PoolInput>> {
    let mut q = db.prepare_cached(
        "SELECT cidr,team FROM pool WHERE tenant=? AND network=? ORDER BY team='' ASC, cidr",
    )?;
    Ok(q.query_map(params![t, network], |r| {
        let cidr = r
            .get::<_, String>(0)?
            .parse()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(PoolInput {
            cidr,
            group: r.get(1)?,
            expand: None,
        })
    })?
    .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn memberships(db: &Connection, t: &str, d: &str) -> Result<Vec<Membership>> {
    let mut q = db.prepare_cached(
        "SELECT id,network,address FROM member WHERE tenant=? AND device=? ORDER BY network",
    )?;
    Ok(q.query_map(params![t, d], |r| {
        Ok(Membership {
            id: r.get(0)?,
            network: r.get(1)?,
            address: Ipv4Addr::from(r.get::<_, u32>(2)?),
        })
    })?
    .collect::<rusqlite::Result<_>>()?)
}

pub fn join(
    db: &Connection,
    t: &str,
    n: &str,
    d: &str,
    requested: Option<Ipv4Addr>,
) -> Result<Membership> {
    let owner: Option<String> = db.query_row(
        &format!("SELECT CASE WHEN NOT {} THEN owner END FROM device d WHERE tenant=? AND id=? AND status='active'", satellites::INFRASTRUCTURE),
        params![t, d],
        |r| r.get(0),
    )?;
    let groups = match owner {
        Some(id) => account(db, t, &id)?.groups,
        None => Vec::new(),
    };
    let existing = memberships(db, t, d)?;
    if let Some(current) = existing.iter().find(|m| m.network == n) {
        if requested.is_some_and(|ip| ip != current.address) {
            return Err(conflict("MEMBERSHIP_EXISTS"));
        }
        return Ok(current.clone());
    }
    let mut q = db.prepare_cached(
        "SELECT address FROM member WHERE tenant=?1 AND network=?2
        UNION ALL SELECT address FROM reservation WHERE tenant=?1 AND network=?2 AND until_ms>?3",
    )?;
    let busy = q
        .query_map(params![t, n, now()], |r| r.get::<_, u32>(0))?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    let mut selected = None;
    for pool in pools(db, t, n)? {
        if !pool.group.is_empty() && !groups.contains(&pool.group) {
            continue;
        }
        let mut hosts = pool.cidr.hosts();
        let pick = match requested {
            Some(ip) => Some(ip).filter(|ip| {
                pool.cidr.contains(ip)
                    && (pool.cidr.prefix_len() >= 31
                        || (*ip != pool.cidr.network() && *ip != pool.cidr.broadcast()))
                    && !busy.contains(&u32::from(*ip))
            }),
            None => hosts.find(|ip| {
                !busy.contains(&u32::from(*ip)) && existing.iter().all(|m| m.address != *ip)
            }),
        };
        if pick.is_some() {
            selected = pick;
            break;
        }
    }
    let address = selected.ok_or(conflict("POOL_EXHAUSTED_OR_RESERVED"))?;
    if existing.iter().any(|m| m.address == address) {
        return Err(conflict("AMBIGUOUS_ADDRESS"));
    }
    let member = Membership {
        id: id(),
        network: n.into(),
        address,
    };
    db.execute(
        "INSERT INTO member VALUES(?,?,?,?,?)",
        params![t, n, d, member.id, u32::from(address)],
    )?;
    db.execute(
        "DELETE FROM reservation WHERE tenant=? AND network=? AND address=?",
        params![t, n, u32::from(address)],
    )?;
    Ok(member)
}

pub fn leave(db: &Connection, t: &str, n: &str, d: &str) -> Result<()> {
    let ip: u32 = db.query_row(
        "DELETE FROM member WHERE tenant=? AND network=? AND device=? RETURNING address",
        params![t, n, d],
        |r| r.get(0),
    )?;
    db.execute(
        "INSERT INTO reservation VALUES(?,?,?,?,?)",
        params![t, n, ip, d, now() + 300_000],
    )?;
    Ok(())
}

pub fn migrate(
    db: &Connection,
    admin: &Actor,
    n: &str,
    address: Ipv4Addr,
    previous: &str,
    next: &str,
) -> Result<Membership> {
    admin.require("networks:admin")?;
    if !admin.can_network(n) {
        return Err(DENIED);
    }
    crate::satellites::target(db, admin, next)?.require_native()?;
    let t = &admin.tenant;
    let (wireguard, release): (bool,Option<i64>) = db.query_row(
        "SELECT d.os='wireguard',r.until_ms FROM device d
         LEFT JOIN reservation r ON r.tenant=d.tenant AND r.device=d.id AND r.network=?1 AND r.address=?2
             AND d.status IN ('deleted','revoked')
         WHERE d.tenant=?3 AND d.id=?4 AND (r.until_ms IS NOT NULL OR EXISTS(
            SELECT 1 FROM member WHERE tenant=d.tenant AND device=d.id AND network=?1 AND address=?2))",
        params![n,u32::from(address),t,previous], |r|Ok((r.get(0)?,r.get(1)?)),
    ).optional()?.ok_or(DENIED)?;
    if wireguard {
        return Err(conflict("WIREGUARD_NOT_SUPPORTED"));
    }
    let release = release.ok_or(DENIED)?;
    if release > now() {
        return Err(conflict("ADDRESS_COOLING"));
    }
    if memberships(db, t, next)?.iter().any(|m| m.network == n) {
        leave(db, t, n, next)?
    }
    let member = join(db, t, n, next, Some(address))?;
    audit(
        db,
        t,
        &admin.id,
        "address.migrated",
        &format!("{n}/{address}/{previous}/{next}"),
    )?;
    advance(db, t)?;
    Ok(member)
}
