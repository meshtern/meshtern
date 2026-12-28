use super::{Created, Reply, Status, Tenant, idem, platform};
use crate::{
    auth::{self, Group},
    changes,
    control::Center,
    error::{MISSING, Result, UNAVAILABLE, invalid},
    oidc::Provider,
    rbac,
    store::{advance, audit, changed, id, now},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::json;

pub(super) async fn tenants(State(c): State<Center>, h: HeaderMap) -> Reply {
    let operator = platform(&c, &h)?;
    c.store.read(|db|{
        let tenants=db.prepare_cached("SELECT id,name,status FROM tenant WHERE status!='deleted' ORDER BY name")?
            .query_map([],|r|Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"status":r.get::<_,String>(2)?})))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(json!({"operator":operator,"edition":"community","limit":auth::COMMUNITY_TENANT_LIMIT,"tenants":tenants})))
    })
}

pub(super) async fn create(
    State(c): State<Center>,
    h: HeaderMap,
    Json(input): Json<auth::TenantInput>,
) -> Created {
    platform(&c, &h)?;
    let key = idem(&h)?.to_string();
    let store = c.store.clone();
    let actor = tokio::task::spawn_blocking(move || auth::create_tenant(&store, input, &key))
        .await
        .map_err(|_| UNAVAILABLE)??;
    c.settings.write().take();
    Ok((StatusCode::CREATED, Json(json!(actor))))
}

pub(super) async fn tenant_status(
    State(c): State<Center>,
    h: HeaderMap,
    Path(t): Path<String>,
    Json(input): Json<Status>,
) -> Result<StatusCode> {
    platform(&c, &h)?;
    if !matches!(input.status.as_str(), "active" | "suspended") {
        return Err(invalid("INVALID_TENANT_STATUS"));
    }
    c.store.change(|db| {
        changed(db.execute(
            "UPDATE tenant SET status=?,rev=rev+1 WHERE id=? AND status!='deleted'",
            params![input.status, t],
        )?)?;
        db.execute("DELETE FROM session WHERE tenant=?", [&t])?;
        db.execute("DELETE FROM mfa_challenge WHERE tenant=?", [&t])?;
        db.execute("UPDATE device SET session=session+1 WHERE tenant=?", [&t])?;
        audit(db, &t, "platform", "tenant.status", &input.status)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteTenant {
    name: String,
}

pub(super) async fn delete_tenant(
    State(c): State<Center>,
    h: HeaderMap,
    Path(t): Path<String>,
    Json(input): Json<DeleteTenant>,
) -> Result<StatusCode> {
    platform(&c, &h)?;
    c.store.change(|db| {
        // Keep the creation key as a tombstone. A leading control character
        // puts its unique name outside the namespace accepted by auth::label.
        let removed = db.execute(
            "UPDATE tenant SET status='deleted',name=char(31)||id,rev=rev+1
             WHERE id=? AND name=? AND status!='deleted'",
            params![t, input.name],
        )?;
        if removed == 0 {
            return Err(MISSING);
        }
        for table in [
            "account_rbac",
            "rbac_role",
            "api_token_profile",
            "satellite_meta",
            "session",
            "mfa_challenge",
            "settings",
            "delegation",
            "oidc_flow",
            "provider",
            "enrollment",
            "enrollment_key",
            "delivery",
            "operation",
            "cursor",
            "member",
            "reservation",
            "resource",
            "rule",
            "pool",
            "network",
            "device",
            "account",
            "group_policy",
        ] {
            db.execute(&format!("DELETE FROM {table} WHERE tenant=?"), [&t])?;
        }
        audit(db, &t, "platform", "tenant.deleted", &input.name)
    })?;
    c.forget_tenant(&t);
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn provider(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(p): Json<Provider>,
) -> Result<StatusCode> {
    c.store.change(|db| p.save(db, &a))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn user(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<auth::AccountInput>,
) -> Created {
    let actor = tokio::task::spawn_blocking(move || auth::add_user(&c.store, &a, input))
        .await
        .map_err(|_| UNAVAILABLE)??;
    Ok((StatusCode::CREATED, Json(json!(actor))))
}

pub(super) async fn update_user(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, u)): Path<(String, String)>,
    Json(input): Json<rbac::AccountUpdate>,
) -> Reply {
    let online = c.online(&t, now());
    let progress = changes::track(&c.store, &a, Some(&online), |db| {
        rbac::edit_account(db, &a, &u, input)
    })?;
    Ok(Json(json!(c.progress(&t, progress))))
}

pub(super) async fn group(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, g)): Path<(String, String)>,
    Json(input): Json<Group>,
) -> Reply {
    a.require_global("members:write")?;
    auth::label(&g)?;
    let online = c.online(&t, now());
    let progress = changes::track(&c.store, &a, Some(&online), |db| {
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM network WHERE tenant=? AND id=?)",
            params![t, g],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(invalid("INVALID_NAME"));
        }
        for n in &input.networks {
            db.query_row(
                "SELECT 1 FROM network WHERE tenant=? AND id=?",
                params![t, n],
                |_| Ok(()),
            )?;
        }
        if let Some(exit) = &input.force_exit
            && !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM resource
                 WHERE tenant=? AND id=? AND json_extract(spec,'$.kind')='exit')",
                params![t, exit],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(invalid("INVALID_FORCED_EXIT"));
        }
        db.execute("INSERT INTO group_policy VALUES(?,?,?) ON CONFLICT(tenant,name) DO UPDATE SET policy=excluded.policy",
            params![t,g,serde_json::to_string(&input)?])?;
        audit(db, &t, &a.id, "group.updated", &g)?;
        advance(db, &t)?;
        Ok(())
    })?;
    Ok(Json(json!(c.progress(&t, progress))))
}

#[derive(Deserialize)]
pub(super) struct Delegation {
    operator: String,
    scopes: Vec<String>,
    expires: i64,
}

pub(super) async fn delegate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<Delegation>,
) -> Created {
    a.require_global("settings:admin")?;
    if input.expires <= now() || input.operator != c.ca.operator_hash || input.scopes.is_empty() {
        return Err(invalid("INVALID_DELEGATION"));
    }
    let k = id();
    c.store.change(|db| {
        auth::check_scope(db, &a.tenant, &input.scopes)?;
        db.execute(
            "INSERT INTO delegation(tenant,id,operator,scopes,expires) VALUES(?,?,?,?,?)",
            params![
                a.tenant,
                k,
                input.operator,
                serde_json::to_string(&input.scopes)?,
                input.expires
            ],
        )?;
        audit(db, &a.tenant, &a.id, "delegation.created", &k)
    })?;
    Ok((StatusCode::CREATED, Json(json!({"id":k}))))
}

pub(super) async fn undelegate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, k)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("settings:admin")?;
    c.store.change(|db| {
        changed(db.execute(
            "UPDATE delegation SET revoked=1 WHERE tenant=? AND id=?",
            params![t, k],
        )?)?;
        audit(db, &t, &a.id, "delegation.revoked", &k)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct AuditPage {
    before: Option<i64>,
}

pub(super) async fn audit_log(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Query(page): Query<AuditPage>,
) -> Reply {
    a.require_global("audit:read")?;
    c.store.read(|db|{
        let entries=db.prepare_cached("SELECT actor,action,object,at_ms,id FROM audit WHERE tenant=? AND id<? ORDER BY id DESC LIMIT 200")?
            .query_map(params![a.tenant,page.before.unwrap_or(i64::MAX)],|r|Ok(json!({"id":r.get::<_,i64>(4)?,"actor":r.get::<_,String>(0)?,"action":r.get::<_,String>(1)?,
                "object":r.get::<_,String>(2)?,"at_ms":r.get::<_,i64>(3)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(json!(entries)))
    })
}
