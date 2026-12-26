use crate::{
    auth::{Actor, Role, label},
    enroll,
    error::{DENIED, MISSING, Result, conflict, invalid},
    policy::{Access, Compiled, Kind, Policy, Resource, Rule, Target},
    store::{Store, advance, audit, digest, id, now},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    pub view_seq: Option<u64>,
    pub applied_at: Option<i64>,
    pub reason: Option<String>,
}

fn affected(before: &Compiled, after: &Compiled) -> BTreeSet<Target> {
    before
        .views
        .keys()
        .chain(after.views.keys())
        .filter(|key| {
            let old = before.views.get(*key).map(|v| (&v.incoming, &v.transit));
            let new = after.views.get(*key).map(|v| (&v.incoming, &v.transit));
            match (old, new) {
                (Some(old), Some(current)) => old != current,
                (Some((a, b)), None) | (None, Some((a, b))) => !a.is_empty() || !b.is_empty(),
                _ => false,
            }
        })
        .cloned()
        .collect()
}

impl Batch {
    fn apply(&self, db: &Connection, actor: &Actor, p: &mut Policy) -> Result<()> {
        if self.changes.is_empty() {
            return Err(invalid("EMPTY_BATCH"));
        }
        for change in &self.changes {
            match change {
                Change::PutResource { resource: r } => {
                    actor.ensure_admin()?;
                    let mut resource = r.clone();
                    if matches!(r.kind, Kind::Subnet | Kind::Dns) {
                        crate::mapping::assign(
                            db,
                            &actor.tenant,
                            &mut resource,
                            p.resources.values(),
                        )?;
                    }
                    p.check_resource(&resource)?;
                    for rule in p.rules.values().filter(|rule| rule.resource == r.id) {
                        rule.check_target(&resource)?;
                        p.generations.insert(rule.id.clone(), id());
                    }
                    p.resources.insert(r.id.clone(), resource);
                }
                Change::RemoveResource { resource_id } => {
                    actor.ensure_admin()?;
                    if p.rules.values().any(|r| r.resource == *resource_id) {
                        return Err(conflict("RESOURCE_IN_USE"));
                    }
                    p.resources.remove(resource_id).ok_or(MISSING)?;
                }
                Change::PutRule { rule } => {
                    if let Some(old) = p.rules.get(&rule.id) {
                        old.check_access(actor, &p.resources[&old.resource])?;
                    }
                    let resource = p.resources.get(&rule.resource).ok_or(MISSING)?;
                    rule.check_access(actor, resource)?;
                    rule.validate()?;
                    rule.check_target(resource)?;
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
                    p.rules.insert(rule.id.clone(), rule.as_ref().clone());
                    p.generations.insert(rule.id.clone(), id());
                }
                Change::RemoveRule { rule_id } => {
                    let old = p.rules.remove(rule_id).ok_or(MISSING)?;
                    old.check_access(actor, &p.resources[&old.resource])?;
                    p.generations.remove(rule_id);
                }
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
                    for rule in p.rules.values().filter(|rule| rule.resource == r.id) {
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

pub fn preview(db: &Connection, actor: &Actor, batch: &Batch) -> Result<Preview> {
    let at = now();
    let mut policy = Policy::load(db, &actor.tenant)?;
    let old = policy.compile(at)?;
    batch.apply(db, actor, &mut policy)?;
    let new = policy.compile(at)?;
    let mut preview = Preview {
        base_policy_rev: policy.rev,
        gained: vec![],
        lost: vec![],
        retained: vec![],
        required_executors: affected(&old, &new).len(),
        conflicts: vec![],
    };
    let visible = |key: &Access| {
        actor.can_read(&key.network)
            && policy
                .resources
                .get(&key.resource)
                .is_none_or(|r| actor.can_read(&r.network))
    };
    for key in old.reasons.keys().filter(|k| visible(k)) {
        if new.reasons.contains_key(key) {
            preview.retained.push(key.clone());
            continue;
        }
        preview.lost.push(key.clone());
    }
    preview.gained.extend(
        new.reasons
            .keys()
            .filter(|k| visible(k) && !old.reasons.contains_key(k))
            .cloned(),
    );
    preview.conflicts.extend(
        new.views
            .values()
            .filter(|v| v.restrictions.conflict && actor.can_read(&v.local.network))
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
    if creator != a.id && !matches!(a.role, Role::Admin | Role::Auditor) {
        return Err(MISSING);
    }
    let targets=db.prepare_cached("SELECT device,network,seq,applied,reason FROM delivery WHERE tenant=? AND operation=? ORDER BY device,network")?
        .query_map(params![t,operation],|r|Ok(Delivery{device_id:r.get(0)?,network_id:r.get(1)?,view_seq:r.get(2)?,applied_at:r.get(3)?,reason:r.get(4)?}))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if targets.iter().any(|v| !a.can_read(&v.network_id)) {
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

pub fn submit(store: &Store, a: &Actor, idem: &str, action: Mutation, at: i64) -> Result<Progress> {
    if matches!(a.role, Role::Member | Role::Auditor) {
        return Err(DENIED);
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
        let old = p.compile(at)?;
        let rev = match action {
            Mutation::Policy(b, base) => {
                if p.rev != base {
                    return Err(conflict("STALE_PREVIEW"));
                }
                b.apply(db, a, &mut p)?;
                b.save(db, t, &p)?;
                advance(db, t)?
            }
            Mutation::Revoke(device) => {
                enroll::set_status(db, a, &device, "revoked")?;
                p = Policy::load(db, t)?;
                p.rev
            }
        };
        let current = p.compile(at)?;
        let operation = id();
        db.execute(
            "INSERT INTO operation VALUES(?,?,?,?,?,?,?)",
            params![t, operation, a.id, idem, signature, rev, at],
        )?;
        for (d, n) in affected(&old, &current) {
            db.execute(
                "INSERT INTO delivery(tenant,operation,device,network) VALUES(?,?,?,?)",
                params![t, operation, d, n],
            )?;
        }
        audit(db, t, &a.id, "policy.changed", &operation)?;
        status(db, a, &operation)
    })
}
