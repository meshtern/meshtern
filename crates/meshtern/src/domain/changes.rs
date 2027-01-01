use crate::{
    auth::{Actor, label},
    enroll,
    error::{DENIED, MISSING, Result, conflict, invalid},
    lease::RouterServiceChanges,
    policy::{
        Access, Compiled, Kind, Policy, Resource, RouterAccess, Rule, RuleTarget, Service, Target,
        View,
    },
    store::{Store, advance, audit_event, digest, id, now},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    PutRule { rule: Box<Rule> },
    RemoveRule { rule_id: String },
    PutResource { resource: Resource },
    RemoveResource { resource_id: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub changes: Vec<Change>,
}

#[derive(Serialize)]
pub struct Preview {
    pub base_policy_rev: u64,
    pub gained: Vec<Access>,
    pub lost: Vec<Access>,
    pub retained: Vec<Access>,
    pub required_executors: usize,
    pub conflicts: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Progress {
    pub operation_id: String,
    pub policy_rev: u64,
    pub accepted_at: i64,
    pub required_executors: usize,
    pub applied_executors: usize,
    pub state: String,
    pub targets: Vec<Delivery>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Delivery {
    pub device_id: String,
    pub network_id: String,
    #[serde(skip)]
    pub session: u64,
    pub view_seq: Option<u64>,
    pub last_applied_seq: u64,
    pub lease_not_after: Option<i64>,
    pub state: DeliveryState,
    pub applied_at: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Applied,
    Pending,
    Offline,
    Failed,
}

fn affected(before: &Compiled, after: &Compiled) -> BTreeSet<Target> {
    before
        .views
        .keys()
        .chain(after.views.keys())
        .filter(
            |key| match (before.views.get(*key), after.views.get(*key)) {
                (Some(old), Some(current)) => {
                    old.incoming != current.incoming
                        || old.wireguard_peers != current.wireguard_peers
                        || old.bandwidth != current.bandwidth
                        || old.transit != current.transit
                        || old.local.transports != current.local.transports
                }
                (Some(v), None) | (None, Some(v)) => {
                    !v.incoming.is_empty() || !v.transit.is_empty() || !v.wireguard_peers.is_empty()
                }
                _ => false,
            },
        )
        .cloned()
        .collect()
}

impl Batch {
    fn audit_snapshot(&self, policy: &Policy) -> Value {
        let mut snapshot = json!({"rules":{}, "resources":{}});
        for change in &self.changes {
            match change {
                Change::PutRule { rule } => {
                    snapshot["rules"][&rule.id] = json!(policy.rules.get(&rule.id))
                }
                Change::RemoveRule { rule_id } => {
                    snapshot["rules"][rule_id] = json!(policy.rules.get(rule_id))
                }
                Change::PutResource { resource } => {
                    snapshot["resources"][&resource.id] = json!(policy.resources.get(&resource.id))
                }
                Change::RemoveResource { resource_id } => {
                    snapshot["resources"][resource_id] = json!(policy.resources.get(resource_id))
                }
            }
        }
        snapshot
    }

    fn apply(
        &self,
        db: &Connection,
        actor: &Actor,
        p: &mut Policy,
        hidden: &BTreeSet<String>,
    ) -> Result<()> {
        if self.changes.is_empty() {
            return Err(invalid("EMPTY_BATCH"));
        }
        for change in &self.changes {
            match change {
                Change::PutResource { resource: r } => {
                    actor.require("resources:write")?;
                    if !actor.visible_resource(r, hidden)
                        || p.resources
                            .get(&r.id)
                            .is_some_and(|old| !actor.visible_resource(old, hidden))
                        || p.rules.values().any(|rule| {
                            rule.target.references(&r.id)
                                && (!actor.visible_rule(rule, p, hidden)
                                    || actor.group_scoped() && rule.target.includes_gateway())
                        })
                    {
                        return Err(DENIED);
                    }
                    if actor.group_scoped() {
                        for device in r.executors.iter().chain(
                            p.resources
                                .get(&r.id)
                                .into_iter()
                                .flat_map(|old| &old.executors),
                        ) {
                            crate::satellites::target(db, actor, device)?;
                        }
                    }
                    let mut resource = r.clone();
                    if matches!(r.kind, Kind::Subnet | Kind::Dns) {
                        crate::mapping::assign(
                            db,
                            &actor.tenant,
                            &mut resource,
                            p.resources.values(),
                            p.rules.values().filter_map(|r| r.target.mapped()),
                        )?;
                    }
                    p.check_resource(&resource)?;
                    for rule in p
                        .rules
                        .values()
                        .filter(|rule| rule.target.references(&r.id))
                    {
                        rule.check_target(&resource, p)?;
                        p.generations.insert(rule.id.clone(), id());
                    }
                    p.resources.insert(r.id.clone(), resource);
                }
                Change::RemoveResource { resource_id } => {
                    actor.require("resources:admin")?;
                    let resource = p.resources.get(resource_id).ok_or(MISSING)?;
                    if !actor.visible_resource(resource, hidden) {
                        return Err(DENIED);
                    }
                    if actor.group_scoped() {
                        for device in &resource.executors {
                            crate::satellites::target(db, actor, device)?;
                        }
                    }
                    if p.rules.values().any(|r| r.target.references(resource_id))
                        || p.requires_exit(resource_id)
                        || p.resources
                            .values()
                            .any(|r| r.dns_subnets.contains(resource_id))
                    {
                        return Err(conflict("RESOURCE_IN_USE"));
                    }
                    p.resources.remove(resource_id);
                }
                Change::PutRule { rule } => {
                    if !actor.delegated() {
                        actor.require("policies:write")?;
                    }
                    if let Some(old) = p.rules.get(&rule.id) {
                        old.check_scope(actor, p, hidden)?;
                        if actor.group_scoped()
                            && let RuleTarget::Device { device_id, .. } = &old.target
                        {
                            crate::satellites::target(db, actor, device_id)?;
                        }
                    }
                    let service = rule
                        .target
                        .service()
                        .map(|(id, _)| p.resources.get(id).ok_or(MISSING))
                        .transpose()?;
                    rule.check_scope(actor, p, hidden)?;
                    if let Some(resource) = service {
                        rule.check_target(resource, p)?;
                    }
                    rule.validate()?;
                    rule.check_router(p)?;
                    if rule.lease_seconds.is_some_and(|s| s > p.max_lease_secs) {
                        return Err(invalid("LEASE_TOO_LONG"));
                    }
                    if let RuleTarget::Device {
                        device_id, network, ..
                    } = &rule.target
                    {
                        if actor.group_scoped() {
                            crate::satellites::target(db, actor, device_id)?;
                        }
                        db.query_row(
                            "SELECT 1 FROM member WHERE tenant=? AND network=? AND device=?",
                            params![actor.tenant, network, device_id],
                            |_| Ok(()),
                        )?;
                    }
                    db.query_row(
                        "SELECT 1 FROM network WHERE tenant=? AND id=?",
                        params![actor.tenant, rule.network],
                        |_| Ok(()),
                    )?;
                    let s = &rule.subjects;
                    for g in s.all_groups.union(&s.any_groups) {
                        db.query_row(
                            "SELECT 1 FROM group_policy WHERE tenant=? AND name=?",
                            params![actor.tenant, g],
                            |_| Ok(()),
                        )?;
                    }
                    for uid in &s.users {
                        db.query_row(
                            "SELECT 1 FROM account WHERE tenant=? AND id=?",
                            params![actor.tenant, uid],
                            |_| Ok(()),
                        )?;
                    }
                    for d in &s.devices {
                        db.query_row(
                            "SELECT 1 FROM member WHERE tenant=? AND network=? AND device=?",
                            params![actor.tenant, rule.network, d],
                            |_| Ok(()),
                        )?;
                    }
                    if let Some(v) = &rule.via {
                        for hop in &v.hops {
                            db.query_row("SELECT 1 FROM member m JOIN device d ON m.tenant=d.tenant AND m.device=d.id
                                WHERE d.tenant=? AND m.network=? AND m.device=? AND d.status='active'
                                AND EXISTS(SELECT 1 FROM json_each(d.tags) WHERE value='relay')",
                                params![actor.tenant,rule.network,hop],|_|Ok(()))?;
                        }
                    }
                    let previous = p.rules.insert(rule.id.clone(), rule.as_ref().clone());
                    // Both service selection and the optional LAN entry are rechecked on live flows.
                    if let Some(mut old) = previous {
                        old.services.clone_from(&rule.services);
                        match (&mut old.target, &rule.target) {
                            (
                                RuleTarget::Device {
                                    router_access: Some(before),
                                    ..
                                },
                                RuleTarget::Device {
                                    router_access: Some(after),
                                    ..
                                },
                            ) => *before = *after,
                            (
                                RuleTarget::Subnet {
                                    include_gateway: before,
                                    ..
                                },
                                RuleTarget::Subnet {
                                    include_gateway: after,
                                    ..
                                },
                            ) => *before = *after,
                            _ => {}
                        }
                        if old == **rule {
                            continue;
                        }
                    }
                    p.generations.insert(rule.id.clone(), id());
                }
                Change::RemoveRule { rule_id } => {
                    if !actor.delegated() {
                        actor.require("policies:admin")?;
                    }
                    let old = p.rules.remove(rule_id).ok_or(MISSING)?;
                    old.check_scope(actor, p, hidden)?;
                    if actor.group_scoped()
                        && let RuleTarget::Device { device_id, .. } = &old.target
                    {
                        crate::satellites::target(db, actor, device_id)?;
                    }
                    p.generations.remove(rule_id);
                }
            }
        }
        for resolver in p.resources.values().filter(|r| !r.dns_subnets.is_empty()) {
            let mut ranges = Vec::new();
            for id in &resolver.dns_subnets {
                let subnet = p
                    .resources
                    .get(id)
                    .filter(|r| r.kind == Kind::Subnet && r.network == resolver.network)
                    .ok_or(invalid("INVALID_DNS_SUBNET"))?;
                let backend = subnet.backend.unwrap();
                if ranges
                    .iter()
                    .any(|&net| crate::mapping::overlaps(net, backend))
                {
                    return Err(invalid("AMBIGUOUS_DNS_SUBNET"));
                }
                ranges.push(backend);
            }
        }
        Ok(())
    }

    fn save(&self, db: &Connection, t: &str, p: &Policy) -> Result<()> {
        for c in &self.changes {
            match c {
                Change::PutRule { rule } => {
                    if let Some(generation) = p.generations.get(&rule.id) {
                        db.execute(
                            "INSERT INTO rule VALUES(?,?,?,?) ON CONFLICT(tenant,id) DO UPDATE SET
                            spec=excluded.spec,generation=excluded.generation",
                            params![t, rule.id, serde_json::to_string(rule)?, generation],
                        )?;
                    }
                }
                Change::RemoveRule { rule_id } => {
                    db.execute(
                        "DELETE FROM rule WHERE tenant=? AND id=?",
                        params![t, rule_id],
                    )?;
                }
                Change::PutResource { resource: r } => {
                    let Some(r) = p.resources.get(&r.id) else {
                        continue;
                    };
                    db.execute("INSERT INTO resource VALUES(?,?,?,?,?) ON CONFLICT(tenant,id) DO UPDATE SET
                        network=excluded.network,name=excluded.name,spec=excluded.spec",params![t,r.id,r.network,r.name,serde_json::to_string(r)?])?;
                    for rule in p
                        .rules
                        .values()
                        .filter(|rule| rule.target.references(&r.id))
                    {
                        db.execute(
                            "UPDATE rule SET generation=? WHERE tenant=? AND id=?",
                            params![p.generations[&rule.id], t, rule.id],
                        )?;
                    }
                }
                Change::RemoveResource { resource_id } => {
                    db.execute(
                        "DELETE FROM resource WHERE tenant=? AND id=?",
                        params![t, resource_id],
                    )?;
                }
            }
        }
        Ok(())
    }
}

fn visible_access<'a>(
    compiled: &'a Compiled,
    policy: &Policy,
    actor: &Actor,
    hidden: &BTreeSet<String>,
) -> BTreeSet<&'a Access> {
    let rules = policy
        .rules
        .values()
        .filter(|rule| actor.visible_rule(rule, policy, hidden))
        .map(|rule| &rule.id)
        .collect::<BTreeSet<_>>();
    compiled
        .reasons
        .iter()
        .filter(|(key, sources)| {
            actor.can_network(&key.network)
                && !hidden.contains(&key.source)
                && key
                    .resource
                    .strip_prefix("device:")
                    .and_then(|v| v.split_once(':'))
                    .is_none_or(|(network, device)| {
                        actor.can_network(network) && !hidden.contains(device)
                    })
                && sources.keys().any(|id| rules.contains(id))
        })
        .map(|(key, _)| key)
        .collect()
}

pub fn preview(db: &Connection, actor: &Actor, batch: &Batch) -> Result<Preview> {
    preview_with_relays(db, actor, batch, None)
}

pub(crate) fn preview_with_relays(
    db: &Connection,
    actor: &Actor,
    batch: &Batch,
    online: Option<&BTreeSet<String>>,
) -> Result<Preview> {
    let at = now();
    let mut policy = Policy::load(db, &actor.tenant)?;
    let old = policy.compile_with_relays(at, online)?;
    let hidden = crate::satellites::hidden_devices(db, actor)?;
    let previous = visible_access(&old, &policy, actor, &hidden);
    batch.apply(db, actor, &mut policy, &hidden)?;
    let new = policy.compile_with_relays(at, online)?;
    new.check_changes(&old)?;
    let current = visible_access(&new, &policy, actor, &hidden);
    let mut preview = Preview {
        base_policy_rev: policy.rev,
        gained: current.difference(&previous).copied().cloned().collect(),
        lost: previous.difference(&current).copied().cloned().collect(),
        retained: previous
            .intersection(&current)
            .filter(|_| actor.can("policies:read"))
            .copied()
            .cloned()
            .collect(),
        required_executors: affected(&old, &new)
            .iter()
            .filter(|(device, network)| actor.can_network(network) && !hidden.contains(device))
            .count(),
        conflicts: vec![],
    };
    preview.conflicts.extend(
        new.views
            .values()
            .filter(|v| {
                v.restrictions.conflict
                    && actor.can_network(&v.local.network)
                    && !hidden.contains(&v.local.device)
            })
            .map(|v| v.local.device.clone()),
    );
    Ok(preview)
}

pub fn status(db: &Connection, a: &Actor, operation: &str) -> Result<Progress> {
    let t = &a.tenant;
    let (creator, policy_rev, accepted_at): (String, _, _) = db.query_row(
        "SELECT actor,rev,accepted FROM operation WHERE tenant=? AND id=?",
        params![t, operation],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if a.permissions.is_empty() && !a.delegated()
        || creator != a.id && a.require_global("audit:read").is_err()
    {
        return Err(MISSING);
    }
    let targets=db.prepare_cached(
        "SELECT x.device,x.network,x.seq,x.applied,x.reason,d.session,coalesce(c.applied,0),x.lease_not_after
         FROM delivery x JOIN device d ON (d.tenant,d.id)=(x.tenant,x.device)
         LEFT JOIN cursor c ON (c.tenant,c.device,c.network)=(x.tenant,x.device,x.network)
         WHERE x.tenant=? AND x.operation=? ORDER BY x.device,x.network")?
        .query_map(params![t,operation],|r| {
            let applied_at = r.get(3)?;
            let reason = r.get(4)?;
            Ok(Delivery {
                device_id:r.get(0)?, network_id:r.get(1)?, view_seq:r.get(2)?,
                session:r.get(5)?, last_applied_seq:r.get(6)?,
                lease_not_after:r.get(7)?,
                state:match (&applied_at, &reason) {
                    (Some(_), _) => DeliveryState::Applied,
                    (_, Some(_)) => DeliveryState::Failed,
                    _ => DeliveryState::Pending,
                },
                applied_at, reason,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let hidden = crate::satellites::hidden_devices(db, a)?;
    if targets
        .iter()
        .any(|v| !a.can_network(&v.network_id) || hidden.contains(&v.device_id))
    {
        return Err(MISSING);
    }
    let applied_executors = targets.iter().filter(|v| v.applied_at.is_some()).count();
    let state = match applied_executors {
        n if n == targets.len() => "applied",
        0 => "pending",
        _ => "partial",
    };
    Ok(Progress {
        operation_id: operation.into(),
        policy_rev,
        accepted_at,
        required_executors: targets.len(),
        applied_executors,
        state: state.into(),
        targets,
    })
}

pub enum Mutation {
    Policy(Batch, u64),
    Revoke(String),
}

pub(crate) fn track(
    store: &Store,
    a: &Actor,
    online_relays: Option<&BTreeSet<String>>,
    change: impl FnOnce(&Connection) -> Result<()>,
) -> Result<Progress> {
    store.change(|db| {
        let (op, ()) = track_in_transaction(db, a, online_relays, |db, _, _| change(db))?;
        status(db, a, &op)
    })
}

pub(crate) fn track_in_transaction<T>(
    db: &Connection,
    a: &Actor,
    online_relays: Option<&BTreeSet<String>>,
    change: impl FnOnce(&Connection, &Compiled, &str) -> Result<T>,
) -> Result<(String, T)> {
    let at = now();
    let old = Policy::load(db, &a.tenant)?.compile_with_relays(at, online_relays)?;
    let op = id();
    let before: i64 = db.query_row(
        "SELECT coalesce(max(id),0) FROM audit WHERE tenant=?",
        [&a.tenant],
        |r| r.get(0),
    )?;
    let result = change(db, &old, &op)?;
    // Batches finish with their summary. A network template may append a separate policy event.
    let audit_id: i64 = db.query_row(
        "SELECT id FROM audit WHERE tenant=? AND id>? AND action!='policy.changed' ORDER BY id DESC LIMIT 1",
        params![a.tenant, before], |r| r.get(0),
    )?;
    let policy = Policy::load(db, &a.tenant)?;
    let current = policy.compile_with_relays(at, online_relays)?;
    db.execute(
        "INSERT INTO operation VALUES(?,?,?,?,?,?,?)",
        params![
            a.tenant,
            op,
            a.id,
            op,
            format!("audit:{audit_id}"),
            policy.rev,
            at
        ],
    )?;
    deliveries(db, &a.tenant, &op, &old, &current, at)?;
    Ok((op, result))
}

#[derive(PartialEq)]
enum RouterGrant<'a> {
    Device(RouterAccess),
    Subnet(&'a BTreeSet<Service>),
}

fn router_grants(view: Option<&View>) -> BTreeMap<(&str, String), RouterGrant<'_>> {
    let mut grants = BTreeMap::new();
    for entry in view.into_iter().flat_map(|view| &view.incoming) {
        let generation = entry.grant.generation.as_str();
        if entry.include_gateway {
            // Subnets share one generation across sources. Track each membership
            // so additions and removals also wait for firewall reconciliation.
            grants.insert(
                (generation, entry.grant.peer.membership.clone()),
                RouterGrant::Subnet(&entry.grant.services),
            );
        }
        if let Some(access) = entry.router_access {
            for service in entry
                .grant
                .services
                .iter()
                .filter_map(Service::router_service)
            {
                grants.insert((generation, service), RouterGrant::Device(access));
            }
        }
    }
    grants
}

fn deliveries(
    db: &Connection,
    tenant: &str,
    op: &str,
    old: &Compiled,
    current: &Compiled,
    at: i64,
) -> Result<()> {
    for key in affected(old, current) {
        let new = current.views.get(&key);
        let cutoff = old.views.get(&key).and_then(|v| {
            let previous = new.filter(|current| current.local.transports == v.local.transports);
            let incoming = v
                .incoming
                .iter()
                .filter(|i| previous.is_none_or(|view| !view.incoming.contains(i)))
                .map(|i| &i.grant.limit);
            let transit = v
                .transit
                .iter()
                .filter(|r| previous.is_none_or(|view| !view.transit.contains(r)))
                .map(|r| &r.limit);
            let wireguard = v.wireguard_peers.iter().flat_map(|peer| {
                let retained = previous.and_then(|view| {
                    view.wireguard_peers.iter().find(|p| {
                        p.device == peer.device
                            && p.address == peer.address
                            && p.public_key == peer.public_key
                    })
                });
                peer.outgoing
                    .iter()
                    .filter(move |g| retained.is_none_or(|p| !p.outgoing.contains(g)))
                    .map(|g| &g.limit)
            });
            incoming
                .chain(transit)
                .chain(wireguard)
                .map(|limit| {
                    let bound = at + i64::from(limit.seconds) * 1000;
                    limit.end.map_or(bound, |end| end.min(bound))
                })
                .max()
        });
        let before = router_grants(old.views.get(&key));
        let after = router_grants(new);
        let router_changes = (before != after)
            .then(|| {
                let mut changed = RouterServiceChanges::new();
                for (key, access) in after {
                    if before.get(&key) != Some(&access) {
                        let (generation, service) = key;
                        changed
                            .entry(generation.into())
                            .or_default()
                            .insert(service);
                    }
                }
                serde_json::to_string(&changed)
            })
            .transpose()?;
        db.execute(
            "INSERT INTO delivery(tenant,operation,device,network,lease_not_after,router_changes) VALUES(?,?,?,?,?,?)",
            params![tenant, op, key.0, key.1, cutoff, router_changes],
        )?;
    }
    Ok(())
}

pub fn submit(store: &Store, a: &Actor, idem: &str, action: Mutation, at: i64) -> Result<Progress> {
    submit_with_relays(store, a, idem, action, at, None, "")
}

pub(crate) fn submit_with_relays(
    store: &Store,
    a: &Actor,
    idem: &str,
    action: Mutation,
    at: i64,
    online: Option<&BTreeSet<String>>,
    source_ip: &str,
) -> Result<Progress> {
    match &action {
        Mutation::Revoke(_) => a.require("devices:admin")?,
        Mutation::Policy(batch, _) if !a.delegated() => {
            for change in &batch.changes {
                match change {
                    Change::PutRule { .. } | Change::RemoveRule { .. } => {
                        a.require("policies:deploy")?
                    }
                    Change::PutResource { .. } | Change::RemoveResource { .. } => {
                        a.require("resources:deploy")?
                    }
                }
            }
        }
        _ => {}
    }
    label(idem)?;
    let signature = match &action {
        Mutation::Policy(b, rev) => digest(serde_json::to_vec(&(b, rev))?),
        Mutation::Revoke(device) => digest(format!("revoke/{device}")),
    };
    let t = &a.tenant;
    store.change(|db| {
        let prior: Option<(String, String)> = db
            .query_row(
                "SELECT id,digest FROM operation WHERE tenant=? AND actor=? AND idem=?",
                params![t, a.id, idem],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((op, original)) = prior {
            if signature != original {
                return Err(conflict("IDEMPOTENCY_CONFLICT"));
            }
            return status(db, a, &op);
        }
        let mut p = Policy::load(db, t)?;
        let old = p.compile_with_relays(at, online)?;
        let policy_edit = matches!(action, Mutation::Policy(..));
        let (rev, detail) = match action {
            Mutation::Policy(b, base) => {
                if p.rev != base {
                    return Err(conflict("STALE_PREVIEW"));
                }
                let before = b.audit_snapshot(&p);
                b.apply(db, a, &mut p, &crate::satellites::hidden_devices(db, a)?)?;
                b.save(db, t, &p)?;
                (
                    advance(db, t)?,
                    json!({"before":before,"after":b.audit_snapshot(&p)}),
                )
            }
            Mutation::Revoke(device) => {
                enroll::set_status(db, a, &device, "revoked")?;
                p = Policy::load(db, t)?;
                (p.rev, json!({"revoked_device":device}))
            }
        };
        let current = p.compile_with_relays(at, online)?;
        if policy_edit {
            current.check_changes(&old)?;
        }
        let operation = id();
        db.execute(
            "INSERT INTO operation VALUES(?,?,?,?,?,?,?)",
            params![t, operation, a.id, idem, signature, rev, at],
        )?;
        audit_event(
            db,
            t,
            &a.id,
            "policy.changed",
            &operation,
            "ok",
            source_ip,
            &detail,
        )?;
        deliveries(db, t, &operation, &old, &current, at)?;
        status(db, a, &operation)
    })
}
