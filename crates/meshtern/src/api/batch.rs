use super::{Reply, Tenant};
use crate::{
    auth::Actor,
    changes::{self, Change},
    control::Center,
    enroll,
    error::{DENIED, MISSING, Result, conflict, invalid},
    network,
    policy::ensure_router_unused,
    rbac, satellites,
    store::{advance, audit_event, audit_source_ip, now},
};
use axum::{Json, extract::State};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Batch {
    action: String,
    ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
}

impl Batch {
    fn execute(
        &self,
        c: &Center,
        actor: &Actor,
        entity: &str,
        apply: impl FnOnce(&Connection, &BTreeSet<String>) -> Result<()>,
    ) -> Reply {
        if !(1..=100).contains(&self.ids.len())
            || self.ids.iter().collect::<BTreeSet<_>>().len() != self.ids.len()
            || self.network.is_some()
                != matches!(self.action.as_str(), "join_network" | "leave_network")
            || self.groups.is_some() != (self.action == "set_groups")
        {
            return Err(invalid("INVALID_INPUT"));
        }
        let online = c.online(&actor.tenant, now());
        let progress = changes::track(&c.store, actor, Some(&online), |db| {
            apply(db, &online)?;
            audit_event(
                db,
                &actor.tenant,
                &actor.id,
                &format!("{entity}.batch"),
                &self.action,
                "ok",
                &audit_source_ip(),
                &json!(self),
            )
        })?;
        Ok(Json(json!(c.progress(&actor.tenant, progress))))
    }
}

pub(super) async fn devices(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(batch): Json<Batch>,
) -> Reply {
    a.require("devices:write")?;
    let t = &a.tenant;
    batch.execute(&c, &a, "devices", |db, _| {
        if let Some(network) = &batch.network {
            a.require("networks:write")?;
            if !a.can_network(network) {
                return Err(DENIED);
            }
            for id in &batch.ids {
                satellites::target(db, &a, id)?;
                if batch.action == "join_network" {
                    network::join(db, t, network, id, None)?;
                    continue;
                }
                ensure_router_unused(db, t, id, Some(network))?;
                network::leave(db, t, network, id)?;
            }
            advance(db, t)?;
            return Ok(());
        }
        let status = match batch.action.as_str() {
            "enable" => "active",
            "disable" => "disabled",
            "revoke" => "revoked",
            _ => return Err(invalid("INVALID_INPUT")),
        };
        for id in &batch.ids {
            enroll::set_status(db, &a, id, status)?;
        }
        Ok(())
    })
}

pub(super) async fn networks(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(batch): Json<Batch>,
) -> Reply {
    a.require_global("networks:admin")?;
    if batch.action != "delete" {
        return Err(invalid("INVALID_INPUT"));
    }
    let t = &a.tenant;
    batch.execute(&c, &a, "networks", |db, _| {
        for id in &batch.ids {
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM member WHERE tenant=?1 AND network=?2)
                    OR EXISTS(SELECT 1 FROM resource WHERE tenant=?1 AND network=?2)
                    OR EXISTS(SELECT 1 FROM rule WHERE tenant=?1 AND json_extract(spec,'$.network')=?2)
                    OR EXISTS(SELECT 1 FROM rbac_role r, json_each(r.resource_scopes,'$.networks') n
                        WHERE r.tenant=?1 AND n.value=?2)
                    OR EXISTS(SELECT 1 FROM account_rbac a, json_each(a.resource_scopes,'$.networks') n
                        WHERE a.tenant=?1 AND n.value=?2)
                    OR EXISTS(SELECT 1 FROM account a, json_each(a.scope_json) n
                        WHERE a.tenant=?1 AND n.value=?2)
                    OR EXISTS(SELECT 1 FROM api_token_profile a, json_each(a.resource_scopes,'$.networks') n
                        WHERE a.tenant=?1 AND n.value=?2)
                    OR EXISTS(SELECT 1 FROM delegation d, json_each(d.scopes) n
                        WHERE d.tenant=?1 AND n.value=?2 AND d.revoked=0 AND d.expires>?3)
                    OR EXISTS(SELECT 1 FROM group_policy g, json_each(g.policy,'$.networks') n
                        WHERE g.tenant=?1 AND n.value=?2)
                    OR EXISTS(SELECT 1 FROM enrollment_key k, json_each(k.networks) n
                        WHERE k.tenant=?1 AND n.value=?2 AND k.disabled=0 AND k.remaining>0 AND k.expires>?3)",
                params![t, id, now()], |row| row.get::<_, bool>(0),
            )? {
                return Err(conflict("NETWORK_IN_USE"));
            }
            db.execute("DELETE FROM reservation WHERE tenant=? AND network=?", params![t,id])?;
            db.execute("DELETE FROM pool WHERE tenant=? AND network=?", params![t,id])?;
            if db.execute("DELETE FROM network WHERE tenant=? AND id=?", params![t,id])? == 0 {
                return Err(MISSING);
            }
        }
        advance(db, t)?;
        Ok(())
    })
}

pub(super) async fn resources(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(batch): Json<Batch>,
) -> Reply {
    a.require("resources:write")?;
    a.require("resources:deploy")?;
    if batch.action != "delete" {
        return Err(invalid("INVALID_INPUT"));
    }
    batch.execute(&c, &a, "resources", |db, online| {
        if a.group_scoped() {
            let mut executors = db.prepare_cached(
                "SELECT DISTINCT e.value FROM resource r, json_each(r.spec,'$.executors') e
                 WHERE r.tenant=? AND r.id IN (SELECT value FROM json_each(?))",
            )?;
            for device in executors.query_map(
                params![a.tenant, serde_json::to_string(&batch.ids)?],
                |row| row.get::<_, String>(0),
            )? {
                satellites::target(db, &a, &device?)?;
            }
        }
        let removal = changes::Batch {
            changes: batch
                .ids
                .iter()
                .map(|id| Change::RemoveResource {
                    resource_id: id.clone(),
                })
                .collect(),
        };
        changes::preview_with_relays(db, &a, &removal, Some(online))?;
        for id in &batch.ids {
            db.execute(
                "DELETE FROM resource WHERE tenant=? AND id=?",
                params![a.tenant, id],
            )?;
        }
        advance(db, &a.tenant)?;
        Ok(())
    })
}

pub(super) async fn accounts(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(batch): Json<Batch>,
) -> Reply {
    a.require("members:write")?;
    a.require_global("members:admin")?;
    let update = match batch.action.as_str() {
        "disable" => json!({"active":false}),
        "enable" => json!({"active":true}),
        "set_groups" => json!({"groups":batch.groups}),
        _ => return Err(invalid("INVALID_INPUT")),
    };
    batch.execute(&c, &a, "accounts", |db, _| {
        if batch.action == "disable" && batch.ids.contains(&a.id) {
            return Err(DENIED);
        }
        let source_ip = audit_source_ip();
        for id in &batch.ids {
            rbac::edit_account(
                db,
                &a,
                id,
                serde_json::from_value(update.clone())?,
                &source_ip,
            )?;
        }
        Ok(())
    })
}
