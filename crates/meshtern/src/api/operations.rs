use super::{Created, Reply, Tenant, idem};
use crate::{
    auth::Actor,
    changes::{self, Batch, Mutation},
    control::Center,
    error::{DENIED, MISSING, invalid},
    policy::{Policy, Protocol},
    satellites,
    store::{audit_source_ip, now},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use rusqlite::params;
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

pub(super) async fn recent(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if a.permissions.is_empty() && !a.delegated() {
        return Err(DENIED);
    }
    c.store.read(|db| {
        let mut query = db.prepare_cached(
            "SELECT id,rev,accepted FROM operation WHERE tenant=? AND (actor=? OR ?)
             ORDER BY accepted DESC LIMIT 30",
        )?;
        let entries = query
            .query_map(
                params![a.tenant, a.id, a.require_global("audit:read").is_ok()],
                |r| {
                    Ok(json!({"id":r.get::<_, String>(0)?,"rev":r.get::<_,u64>(1)?,
                          "accepted":r.get::<_,i64>(2)?}))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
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
