use super::{Created, Reply, Status, Tenant, idem, platform};
use crate::{
    auth::{self, Group},
    changes,
    control::Center,
    error::{MISSING, Result, UNAVAILABLE, invalid},
    oidc::Provider,
    rbac,
    store::{advance, audit, audit_event, changed, id, json_column, now},
};
use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, HeaderName, StatusCode, header},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;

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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(p): Json<Provider>,
) -> Result<StatusCode> {
    c.store.change(|db| {
        let snapshot = |provider: &Provider| {
            json!({
                "issuer": provider.issuer, "client_id": provider.client_id,
                "group_mapping": provider.group_mapping,
                "custom_ca": provider.ca.is_some(),
            })
        };
        let before = db
            .query_row(
                "SELECT config FROM provider WHERE tenant=?",
                [&a.tenant],
                |r| json_column::<Provider>(r, 0),
            )
            .optional()?;
        p.save(db, &a)?;
        // Provider::save writes oidc.updated last, on this transaction's connection.
        changed(db.execute(
            "UPDATE audit SET source_ip=?,detail_json=?
            WHERE id=last_insert_rowid() AND tenant=? AND action='oidc.updated'",
            params![
                peer.ip().to_canonical().to_string(),
                json!({"before":before.as_ref().map(snapshot),"after":snapshot(&p)}).to_string(),
                a.tenant
            ],
        )?)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn user(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<auth::AccountInput>,
) -> Created {
    let actor = tokio::task::spawn_blocking(move || {
        auth::add_user_from(&c.store, &a, input, &peer.ip().to_canonical().to_string())
    })
    .await
    .map_err(|_| UNAVAILABLE)??;
    Ok((StatusCode::CREATED, Json(json!(actor))))
}

pub(super) async fn update_user(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((t, u)): Path<(String, String)>,
    Json(input): Json<rbac::AccountUpdate>,
) -> Reply {
    let online = c.online(&t, now());
    let progress = changes::track(&c.store, &a, Some(&online), |db| {
        rbac::edit_account(db, &a, &u, input, &peer.ip().to_canonical().to_string())
    })?;
    Ok(Json(json!(c.progress(&t, progress))))
}

pub(super) async fn group(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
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
        let before = db
            .query_row(
                "SELECT policy FROM group_policy WHERE tenant=? AND name=?",
                params![t, g],
                |row| json_column::<Group>(row, 0),
            )
            .optional()?;
        db.execute("INSERT INTO group_policy VALUES(?,?,?) ON CONFLICT(tenant,name) DO UPDATE SET policy=excluded.policy",
            params![t,g,serde_json::to_string(&input)?])?;
        audit_event(
            db,
            &t,
            &a.id,
            "group.updated",
            &g,
            "ok",
            &peer.ip().to_canonical().to_string(),
            &json!({"before":before,"after":input}),
        )?;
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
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
        audit_event(db, &a.tenant, &a.id, "delegation.created", &k, "ok", &peer.ip().to_canonical().to_string(),
            &json!({"before":null,"after":{"scopes":input.scopes,"expires":input.expires,"revoked":false}}))
    })?;
    Ok((StatusCode::CREATED, Json(json!({"id":k}))))
}

pub(super) async fn undelegate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((t, k)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("settings:admin")?;
    c.store.change(|db| {
        let (scopes, expires, revoked) = db
            .query_row(
                "SELECT scopes,expires,revoked FROM delegation WHERE tenant=? AND id=?",
                params![t, k],
                |r| {
                    Ok((
                        json_column::<Vec<String>>(r, 0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or(crate::error::conflict("STALE_STATE"))?;
        db.execute(
            "UPDATE delegation SET revoked=1 WHERE tenant=? AND id=?",
            params![t, k],
        )?;
        audit_event(
            db,
            &t,
            &a.id,
            "delegation.revoked",
            &k,
            "ok",
            &peer.ip().to_canonical().to_string(),
            &json!({"before":{"scopes":scopes,"expires":expires,"revoked":revoked},
                    "after":{"scopes":scopes,"expires":expires,"revoked":true}}),
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize)]
pub(super) struct AuditPage {
    #[serde(alias = "before")]
    before_id: Option<i64>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    actor: Option<String>,
    action: Option<String>,
    result: Option<String>,
    source_ip: Option<String>,
    q: Option<String>,
    limit: Option<u32>,
    #[serde(skip_serializing)]
    format: Option<String>,
}

const AUDIT_COLUMNS: [&str; 9] = [
    "id",
    "actor",
    "actor_login",
    "action",
    "object",
    "at_ms",
    "result",
    "source_ip",
    "detail",
];

impl AuditPage {
    fn entries(&self, db: &Connection, tenant: &str, export: bool) -> Result<Vec<Value>> {
        let limit = match export {
            true => self.limit.unwrap_or(10_000).clamp(1, 10_000),
            false => self.limit.unwrap_or(50).clamp(1, 200),
        };
        let mut statement = db.prepare_cached(
            "SELECT e.id,e.actor,a.login,e.action,e.object,e.at_ms,e.result,e.source_ip,e.detail_json
             FROM audit e LEFT JOIN account a ON a.tenant=e.tenant AND a.id=e.actor
             WHERE e.tenant=?1 AND e.id<?2 AND e.at_ms BETWEEN ?3 AND ?4
               AND (?5 IS NULL OR e.actor=?5 OR a.login=?5)
               AND (?6 IS NULL OR e.action=?6)
               AND (?7 IS NULL OR e.result=?7)
               AND (?8 IS NULL OR e.source_ip=?8)
               AND (?9 IS NULL OR instr(lower(e.actor),lower(?9)) OR instr(lower(a.login),lower(?9))
                    OR instr(lower(e.action),lower(?9)) OR instr(lower(e.object),lower(?9)))
             ORDER BY e.id DESC LIMIT ?10",
        )?;
        Ok(statement.query_map(params![
            tenant, self.before_id.unwrap_or(i64::MAX), self.from_ms.unwrap_or(i64::MIN),
            self.to_ms.unwrap_or(i64::MAX), self.actor, self.action, self.result, self.source_ip,
            self.q, limit,
        ], |row| Ok(json!({
            "id":row.get::<_,i64>(0)?, "actor":row.get::<_,String>(1)?,
            "actor_login":row.get::<_,Option<String>>(2)?, "action":row.get::<_,String>(3)?,
            "object":row.get::<_,String>(4)?, "at_ms":row.get::<_,i64>(5)?,
            "result":row.get::<_,String>(6)?, "source_ip":row.get::<_,String>(7)?,
            "detail":json_column::<Value>(row,8)?,
        })))?.collect::<rusqlite::Result<_>>()?)
    }
}

pub(super) async fn audit_log(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Query(page): Query<AuditPage>,
) -> Reply {
    a.require_global("audit:read")?;
    c.store
        .read(|db| Ok(Json(Value::Array(page.entries(db, &a.tenant, false)?))))
}

fn audit_csv(entries: &[Value]) -> Vec<u8> {
    let mut csv = AUDIT_COLUMNS.join(",");
    csv.push_str("\r\n");
    for entry in entries {
        for (index, column) in AUDIT_COLUMNS.iter().enumerate() {
            if index > 0 {
                csv.push(',');
            }
            let value = match &entry[column] {
                Value::Null => String::new(),
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            csv.push('"');
            if value.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']) {
                csv.push('\'');
            }
            csv.push_str(&value.replace('"', "\"\""));
            csv.push('"');
        }
        csv.push_str("\r\n");
    }
    csv.into_bytes()
}

pub(super) async fn export_audit(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(page): Query<AuditPage>,
) -> Result<([(HeaderName, &'static str); 3], Vec<u8>)> {
    a.require_global("audit:read")?;
    tokio::task::spawn_blocking(move || {
        let format = page.format.as_deref().unwrap_or("json");
        let (content_type, disposition) = match format {
            "csv" => (
                "text/csv; charset=utf-8",
                "attachment; filename=\"audit.csv\"",
            ),
            "json" => ("application/json", "attachment; filename=\"audit.json\""),
            _ => return Err(invalid("INVALID_INPUT")),
        };
        let entries = c.store.read(|db| page.entries(db, &a.tenant, true))?;
        let bytes = match format {
            "csv" => audit_csv(&entries),
            _ => serde_json::to_vec(&entries)?,
        };
        c.store.write(|db| {
            audit_event(
                db,
                &a.tenant,
                &a.id,
                "audit.exported",
                &a.tenant,
                "ok",
                &peer.ip().to_canonical().to_string(),
                &json!({"format":format, "row_count":entries.len(), "filters":page}),
            )
        })?;
        Ok((
            [
                (header::CONTENT_TYPE, content_type),
                (header::CONTENT_DISPOSITION, disposition),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        ))
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}
