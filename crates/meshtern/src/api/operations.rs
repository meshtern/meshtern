use super::{Created, Reply, Tenant, idem};
use crate::{
    auth::Actor,
    changes::{self, Batch, Mutation},
    control::Center,
    error::{DENIED, MISSING, Result, invalid},
    policy::{Policy, Protocol},
    satellites,
    store::{audit_source_ip, now},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) async fn preview(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<Batch>,
) -> Reply {
    let result = c.store.read(|db| {
        changes::preview_with_relays(db, &a, &input, Some(&c.online(&a.tenant, now())))
    })?;
    Ok(Json(json!(result)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Submit {
    base_policy_rev: Option<Value>,
    changes: Vec<changes::Change>,
}

pub(super) async fn submit(
    State(c): State<Center>,
    Tenant(a): Tenant,
    h: HeaderMap,
    Json(input): Json<Submit>,
) -> Created {
    let base = h
        .get("if-match")
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
        .ok_or(invalid("PREVIEW_REQUIRED"))?;
    if input.base_policy_rev.is_some_and(|value| match value {
        Value::String(rev) => rev != base.to_string(),
        rev => rev != base,
    }) {
        return Err(invalid("PREVIEW_MISMATCH"));
    }
    let action = Mutation::Policy(
        Batch {
            changes: input.changes,
        },
        base,
    );
    submit_change(&c, &a, &h, action)
}

pub(super) fn submit_change(c: &Center, a: &Actor, h: &HeaderMap, action: Mutation) -> Created {
    let at = now();
    let result = changes::submit_with_relays(
        &c.store,
        a,
        idem(h)?,
        action,
        at,
        Some(&c.online(&a.tenant, at)),
        &audit_source_ip(),
    )?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!(c.progress(&a.tenant, result))),
    ))
}

pub(super) async fn progress(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, op)): Path<(String, String)>,
) -> Reply {
    let result = c.store.read(|db| changes::status(db, &a, &op))?;
    Ok(Json(json!(c.progress(&a.tenant, result))))
}

fn summary(action: &str, detail: &Value, label: Option<String>) -> Value {
    let mut result = json!({"kind":"other","added_rules":0,"updated_rules":0,"removed_rules":0,
        "added_resources":0,"updated_resources":0,"removed_resources":0,"labels":[]});
    if detail["revoked_device"].is_string()
        || !matches!(action, "policy.changed" | "resources.batch")
    {
        result["labels"] = json!(label.into_iter().collect::<Vec<_>>());
        result["kind"] = json!(match action.split('.').next() {
            Some("policy") => "revoke",
            Some("device" | "devices" | "satellite" | "wireguard") => "device",
            Some("network" | "networks" | "member" | "address") => "network",
            Some("group" | "oidc") => "group",
            _ => "other",
        });
        return result;
    }
    let mut labels = Vec::new();
    for field in ["rules", "resources"] {
        let (before, after) = match (
            detail["before"][field].as_object(),
            detail["after"][field].as_object(),
        ) {
            (Some(before), Some(after)) => (before, after),
            _ => continue,
        };
        result["kind"] = json!("policy");
        let mut added = 0u32;
        let mut updated = 0u32;
        let mut removed = 0u32;
        for key in before
            .keys()
            .chain(after.keys().filter(|k| !before.contains_key(*k)))
        {
            let old = before.get(key).filter(|v| v.is_object());
            let new = after.get(key).filter(|v| v.is_object());
            let item = match (old, new) {
                (None, Some(v)) => {
                    added += 1;
                    v
                }
                (Some(v), None) => {
                    removed += 1;
                    v
                }
                (Some(old), Some(v)) if old != v => {
                    updated += 1;
                    v
                }
                _ => continue,
            };
            if labels.len() < 3 {
                let label = match field {
                    "rules" => key.as_str(),
                    _ => item["name"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(key),
                };
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
        }
        result[format!("added_{field}")] = json!(added);
        result[format!("updated_{field}")] = json!(updated);
        result[format!("removed_{field}")] = json!(removed);
    }
    result["labels"] = json!(labels);
    result
}

pub(super) async fn recent(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if a.permissions.is_empty() && !a.delegated() {
        return Err(DENIED);
    }
    c.store.read(|db| {
        let online = c.online(&a.tenant,now());
        let hidden = satellites::hidden_devices(db, &a)?;
        let device_name = |device: &str| -> Result<Option<String>> {
            if !a.can("devices:read") || hidden.contains(device)
                || a.network_scoped() && !crate::network::memberships(db, &a.tenant, device)?
                    .iter().any(|m| a.can_network(&m.network)) {
                return Ok(None);
            }
            Ok(db.prepare_cached("SELECT coalesce(display_name,name) FROM device WHERE tenant=? AND id=?")?
                .query_row(params![a.tenant, device], |r| r.get(0)).optional()?)
        };
        let network_name = |network: &str| -> Result<Option<String>> {
            if !a.can("networks:read") || !a.can_network(network) {
                return Ok(None);
            }
            Ok(db.prepare_cached("SELECT name FROM network WHERE tenant=? AND id=?")?
                .query_row(params![a.tenant, network], |r| r.get(0)).optional()?)
        };
        let mut query = db.prepare_cached(
            "WITH recent AS (SELECT tenant,id,rev,accepted,actor,digest FROM operation
             WHERE tenant=? AND (actor=? OR ?) ORDER BY accepted DESC,rev DESC LIMIT 30)
             SELECT o.id,o.rev,o.accepted,o.actor,coalesce(a.login,o.actor),log.action,log.detail_json,log.object,log.actor
             FROM recent o LEFT JOIN account a ON a.tenant=o.tenant AND a.id=o.actor
             LEFT JOIN audit log ON log.tenant=o.tenant AND log.id=CASE
                WHEN o.digest LIKE 'audit:%' THEN CAST(substr(o.digest,7) AS INTEGER)
                ELSE (SELECT max(id) FROM audit WHERE tenant=o.tenant AND object=o.id AND action='policy.changed')
             END
             ORDER BY o.accepted DESC,o.rev DESC",
        )?;
        let mut deliveries = db.prepare_cached(
            "SELECT device,applied IS NOT NULL,reason IS NOT NULL,network FROM delivery WHERE tenant=? AND operation=?",
        )?;
        let mut rows = query.query(params![a.tenant, a.id, a.require_global("audit:read").is_ok()])?;
        let mut entries = Vec::new();
        while let Some(r) = rows.next()? {
            let id:String = r.get(0)?;
            let mut targets = deliveries.query(params![a.tenant,id])?;
            let (mut required,mut applied,mut failed,mut offline) = (0usize,0usize,0usize,0usize);
            while let Some(target) = targets.next()? {
                let device: String = target.get(0)?;
                if hidden.contains(&device) || !a.can_network(&target.get::<_,String>(3)?) {
                    continue;
                }
                required+=1;
                match (target.get::<_,bool>(1)?,target.get::<_,bool>(2)?) {
                    (true,_) => applied+=1,
                    (_,true) => failed+=1,
                    _ if !online.contains(&device) => offline+=1,
                    _ => (),
                }
            }
            let state = match required {
                0 => "no_targets",
                _ if failed>0 => "failed",
                _ if required==applied => "applied",
                _ => "pending",
            };
            let action = r.get::<_,Option<String>>(5)?.unwrap_or_default();
            let detail:Value = r.get::<_,Option<String>>(6)?.and_then(|raw|serde_json::from_str(&raw).ok()).unwrap_or_default();
            let object = r.get::<_,Option<String>>(7)?.unwrap_or_default();
            let label = match action.as_str() {
                "policy.changed" => detail["revoked_device"].as_str().map(device_name).transpose()?.flatten(),
                "device.network_switched" if a.can_network(&object) => device_name(&r.get::<_,String>(8)?)?,
                "device.status" => device_name(object.split('/').next().unwrap())?,
                "device.posture" | "device.rotate_requested" | "wireguard.created"
                | "wireguard.rotated" | "wireguard.revoked" => device_name(&object)?,
                event if event.starts_with("satellite.") => device_name(&object)?,
                "devices.batch" => detail["ids"][0].as_str().map(device_name).transpose()?.flatten(),
                "group.updated" if a.can("members:read") && a.can_group(&object) => Some(object),
                "network.created" => network_name(&object)?,
                "member.joined" => detail["network"].as_str().map(network_name).transpose()?.flatten(),
                "member.left" | "address.migrated" => network_name(object.split('/').next().unwrap())?,
                _ => None,
            };
            entries.push(json!({"id":id,"rev":r.get::<_,u64>(1)?,"accepted":r.get::<_,i64>(2)?,
                "actor_id":r.get::<_,String>(3)?,"actor_login":r.get::<_,String>(4)?,
                "required_executors":required,"applied_executors":applied,"failed_executors":failed,
                "offline_executors":offline,"state":state,"summary":summary(&action,&detail,label)}));
        }
        Ok(Json(json!(entries)))
    })
}

#[derive(Deserialize)]
pub(super) struct Explain {
    device: String,
    network: String,
    resource: String,
    protocol: Protocol,
    port: u16,
}

pub(super) async fn explain(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Query(q): Query<Explain>,
) -> Reply {
    a.require("policies:read")?;
    c.store.read(|db| {
        let hidden = satellites::hidden_devices(db, &a)?;
        let visible_member = |device: &str, network: &str| {
            if !a.can_network(network) || hidden.contains(device) {
                return Err(MISSING);
            }
            db.query_row(
                "SELECT 1 FROM member WHERE tenant=? AND network=? AND device=?",
                params![a.tenant, network, device],
                |_| Ok(()),
            )?;
            Ok(())
        };
        visible_member(&q.device, &q.network)?;
        let p = Policy::load(db, &a.tenant)?;
        match q.resource.strip_prefix("device:") {
            Some(target) => {
                let (network, device) = target.split_once(':').ok_or(MISSING)?;
                visible_member(device, network)?;
            }
            None => {
                p.resources
                    .get(&q.resource)
                    .filter(|r| a.visible_resource(r, &hidden))
                    .ok_or(MISSING)?;
            }
        }
        let at = now();
        let compiled = p.compile_with_relays(at, Some(&c.online(&a.tenant, at)))?;
        let reasons = compiled
            .reasons
            .iter()
            .filter(|(k, _)| {
                k.source == q.device
                    && k.network == q.network
                    && k.resource == q.resource
                    && k.service.includes(q.protocol, q.port)
            })
            .flat_map(|(_, sources)| sources)
            .filter(|(rule, _)| a.visible_rule(&p.rules[*rule], &p, &hidden))
            .collect::<BTreeMap<_, _>>();
        Ok(Json(
            json!({"allowed":!reasons.is_empty(),"sources":reasons,"rev":p.rev}),
        ))
    })
}
