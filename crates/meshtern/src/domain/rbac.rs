use crate::{
    api::{Created, Reply, Tenant},
    auth::{Actor, Role, label},
    control::Center,
    error::{DENIED, Result, conflict, invalid},
    store::{advance, audit_event, id, json_column, now},
};
use axum::{
    Json,
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr};

const FULL: &[&str] = &["read", "write", "deploy", "admin"];
const STANDARD: &[&str] = &["read", "write", "admin"];
pub fn catalog() -> BTreeMap<&'static str, &'static [&'static str]> {
    BTreeMap::from([
        ("satellites", FULL),
        ("devices", FULL),
        ("networks", FULL),
        ("resources", FULL),
        ("policies", FULL),
        ("members", STANDARD),
        ("audit", &["read", "admin"][..]),
        ("settings", STANDARD),
    ])
}

fn preset(role: Role) -> Vec<String> {
    catalog()
        .into_iter()
        .flat_map(|(domain, actions)| {
            actions.iter().filter_map(move |&action| {
                let allowed = match role {
                    Role::Admin => true,
                    Role::Auditor => action == "read",
                    Role::SatelliteOps => {
                        domain == "satellites"
                            || action == "read"
                                && matches!(domain, "devices" | "networks" | "resources")
                    }
                    Role::GroupAdmin => {
                        domain == "devices" && action != "deploy"
                            || action == "read"
                                && matches!(
                                    domain,
                                    "networks" | "resources" | "policies" | "satellites"
                                )
                    }
                    Role::Member | Role::Support => false,
                };
                allowed.then(|| format!("{domain}:{action}"))
            })
        })
        .collect()
}

pub(crate) fn seed(db: &Connection, t: &str) -> rusqlite::Result<()> {
    for role in [
        Role::Admin,
        Role::GroupAdmin,
        Role::SatelliteOps,
        Role::Auditor,
        Role::Member,
    ] {
        db.execute(
            "INSERT INTO rbac_role(tenant,id,name,builtin,permissions,resource_scopes,updated_at)
            VALUES(?1,?2,?2,1,?3,'{}',?4) ON CONFLICT(tenant,id) DO NOTHING",
            params![t, role.name(), json!(preset(role)).to_string(), now()],
        )?;
    }
    Ok(())
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResourceScopes {
    pub networks: Vec<String>,
    pub groups: Vec<String>,
    pub satellites: Vec<String>,
}

impl ResourceScopes {
    pub fn unrestricted(&self) -> bool {
        self.networks.is_empty() && self.groups.is_empty() && self.satellites.is_empty()
    }

    fn validate(&self, db: &Connection, t: &str) -> Result<()> {
        for (objects, sql) in [
            (
                &self.networks,
                "SELECT 1 FROM network WHERE tenant=? AND id=?",
            ),
            (
                &self.groups,
                "SELECT 1 FROM group_policy WHERE tenant=? AND name=?",
            ),
            (
                &self.satellites,
                "SELECT 1 FROM device WHERE tenant=? AND id=? AND status!='deleted'",
            ),
        ] {
            for object in objects {
                db.query_row(sql, params![t, object], |_| Ok(()))?;
            }
        }
        Ok(())
    }

    fn restrict(&mut self, account: Self) -> Result<()> {
        for (role, assigned) in [
            (&mut self.networks, account.networks),
            (&mut self.groups, account.groups),
            (&mut self.satellites, account.satellites),
        ] {
            if assigned.is_empty() {
                continue;
            }
            if role.is_empty() {
                *role = assigned;
                continue;
            }
            role.retain(|v| assigned.contains(v));
            if role.is_empty() {
                return Err(conflict("DISJOINT_RESOURCE_SCOPES"));
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct Definition {
    id: String,
    name: String,
    description: String,
    builtin: bool,
    permissions: Vec<String>,
    resource_scopes: ResourceScopes,
    updated_at: i64,
    member_count: usize,
}

impl Definition {
    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            name: r.get(1)?,
            description: r.get(2)?,
            builtin: r.get(3)?,
            permissions: json_column(r, 4)?,
            resource_scopes: json_column(r, 5)?,
            updated_at: r.get(6)?,
            member_count: r.get(7)?,
        })
    }
    fn editable(&self, a: &Actor) -> Result<()> {
        if self.builtin {
            return Err(conflict("BUILTIN_ROLE"));
        }
        authorize_grant(a, &self.permissions)
    }
}

const ROLES: &str =
    "SELECT r.id,r.name,r.description,r.builtin,r.permissions,r.resource_scopes,r.updated_at,
    (SELECT count(*) FROM account a LEFT JOIN account_rbac b ON b.tenant=a.tenant AND b.account=a.id
     WHERE a.tenant=r.tenant AND coalesce(b.role_id,a.role)=r.id)
    FROM rbac_role r WHERE r.tenant=?";

fn definition(db: &Connection, t: &str, key: &str) -> Result<Definition> {
    Ok(db.query_row(
        &format!("{ROLES} AND r.id=?"),
        params![t, key],
        Definition::row,
    )?)
}

pub(crate) fn roles(db: &Connection, a: &Actor) -> Result<Vec<Definition>> {
    let mut roles = db
        .prepare_cached(&format!("{ROLES} ORDER BY r.builtin DESC,r.name"))?
        .query_map([&a.tenant], Definition::row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for role in &mut roles {
        role.resource_scopes.networks.retain(|n| a.can_network(n));
        role.resource_scopes.groups.retain(|g| a.can_group(g));
        role.resource_scopes
            .satellites
            .retain(|d| a.can_satellite(d));
    }
    Ok(roles)
}

pub(crate) fn filter_scopes(a: &Actor, scopes: &mut Value) {
    scopes["networks"]
        .as_array_mut()
        .unwrap()
        .retain(|n| a.can_network(n.as_str().unwrap()));
    scopes["groups"]
        .as_array_mut()
        .unwrap()
        .retain(|g| a.can_group(g.as_str().unwrap()));
    scopes["satellites"]
        .as_array_mut()
        .unwrap()
        .retain(|d| a.can_satellite(d.as_str().unwrap()));
}

pub(crate) fn resolve(db: &Connection, actor: &mut Actor, assigned: ResourceScopes) -> Result<()> {
    let (permissions, mut scopes) = db.query_row(
        "SELECT permissions,resource_scopes FROM rbac_role WHERE tenant=? AND id=?",
        params![actor.tenant, actor.role_id],
        |r| Ok((json_column(r, 0)?, json_column::<ResourceScopes>(r, 1)?)),
    )?;
    scopes.restrict(assigned)?;
    actor.permissions = permissions;
    actor.resource_scopes = scopes;
    Ok(())
}

fn authorize_grant(a: &Actor, permissions: &[String]) -> Result<()> {
    if !a.resource_scopes.unrestricted() || permissions.iter().any(|p| !a.can(p)) {
        return Err(DENIED);
    }
    Ok(())
}

fn validate_permissions(permissions: &[String]) -> Result<()> {
    let matrix = catalog();
    for p in permissions {
        if !p.split_once(':').is_some_and(|(d, action)| {
            matrix
                .get(d)
                .is_some_and(|actions| actions.contains(&action))
        }) {
            return Err(invalid("INVALID_PERMISSION"));
        }
    }
    Ok(())
}

pub(crate) fn assignment(
    db: &Connection,
    t: &str,
    key: &str,
    scopes: &ResourceScopes,
    by: Option<&Actor>,
) -> Result<Role> {
    let role = definition(db, t, key)?;
    if let Some(a) = by {
        authorize_grant(a, &role.permissions)?;
        if key == "admin" && a.role != Role::Admin {
            return Err(DENIED);
        }
    }
    scopes.validate(db, t)?;
    if key == "admin" && !scopes.unrestricted() {
        return Err(invalid("ADMIN_UNRESTRICTED"));
    }
    let mut effective = role.resource_scopes;
    effective.restrict(scopes.clone())?;
    Ok(match key {
        "admin" => Role::Admin,
        "group_admin" => Role::GroupAdmin,
        "auditor" => Role::Auditor,
        "satellite_ops" => Role::SatelliteOps,
        _ => Role::Member,
    })
}

pub(crate) fn bind(
    db: &Connection,
    t: &str,
    account: &str,
    key: &str,
    scopes: &ResourceScopes,
) -> Result<()> {
    db.execute(
        "INSERT INTO account_rbac VALUES(?,?,?,?) ON CONFLICT(tenant,account) DO UPDATE SET
        role_id=excluded.role_id,resource_scopes=excluded.resource_scopes",
        params![t, account, key, serde_json::to_string(scopes)?],
    )?;
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RoleInput {
    name: Option<String>,
    description: Option<String>,
    permissions: Option<Vec<String>>,
    resource_scopes: Option<ResourceScopes>,
}

pub(crate) async fn list(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if !a.can("members:read") && !a.can("members:admin") {
        return Err(DENIED);
    }
    c.store.read(|db| {
        Ok(Json(
            json!({"roles":roles(db,&a)?,"permission_catalog":catalog()}),
        ))
    })
}

fn save(
    db: &Connection,
    a: &Actor,
    key: Option<&str>,
    source: Option<&str>,
    input: RoleInput,
    peer: SocketAddr,
) -> Result<Definition> {
    a.require_global("members:admin")?;
    let t = &a.tenant;
    let old = key
        .or(source)
        .map(|key| definition(db, t, key))
        .transpose()?;
    if key.is_some() {
        old.as_ref().unwrap().editable(a)?
    }
    let name = input
        .name
        .or_else(|| {
            old.as_ref().map(|r| match source {
                Some(_) => format!("{} copy", r.name),
                None => r.name.clone(),
            })
        })
        .ok_or(invalid("INVALID_NAME"))?;
    label(&name)?;
    let description = input
        .description
        .or_else(|| old.as_ref().map(|r| r.description.clone()))
        .unwrap_or_default();
    let permissions = input
        .permissions
        .or_else(|| old.as_ref().map(|r| r.permissions.clone()))
        .unwrap_or_default();
    let scopes = input
        .resource_scopes
        .or_else(|| old.as_ref().map(|r| r.resource_scopes.clone()))
        .unwrap_or_default();
    validate_permissions(&permissions)?;
    scopes.validate(db, t)?;
    authorize_grant(a, &permissions)?;
    let role_id = key.map(str::to_owned).unwrap_or_else(id);
    if key.is_some()
        && old
            .as_ref()
            .is_some_and(|r| r.permissions != permissions || r.resource_scopes != scopes)
    {
        let mut q = db.prepare(
            "SELECT account,resource_scopes FROM account_rbac WHERE tenant=? AND role_id=?",
        )?;
        for row in q.query_map(params![t, role_id], |r| {
            Ok((r.get::<_, String>(0)?, json_column(r, 1)?))
        })? {
            let (account, assigned) = row?;
            scopes.clone().restrict(assigned)?;
            db.execute(
                "DELETE FROM session WHERE tenant=? AND account=?",
                params![t, account],
            )?;
            db.execute(
                "DELETE FROM mfa_challenge WHERE tenant=? AND account=?",
                params![t, account],
            )?;
            db.execute("UPDATE enrollment_key SET disabled=1 WHERE tenant=? AND owner=? AND satellite_plan IS NOT NULL",params![t,account])?;
        }
    }
    db.execute("INSERT INTO rbac_role(tenant,id,name,description,permissions,resource_scopes,updated_at)
        VALUES(?,?,?,?,?,?,?) ON CONFLICT(tenant,id) DO UPDATE SET name=excluded.name,description=excluded.description,
        permissions=excluded.permissions,resource_scopes=excluded.resource_scopes,updated_at=excluded.updated_at",
        params![t,role_id,name,description,serde_json::to_string(&permissions)?,serde_json::to_string(&scopes)?,now()])?;
    let action = match (key, source) {
        (Some(_), _) => "role.updated",
        (_, Some(_)) => "role.cloned",
        _ => "role.created",
    };
    let role = definition(db, t, &role_id)?;
    audit_event(
        db,
        t,
        &a.id,
        action,
        &role_id,
        "ok",
        &peer.ip().to_canonical().to_string(),
        &json!({"before":old, "after":role}),
    )?;
    Ok(role)
}

pub(crate) async fn create(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<RoleInput>,
) -> Created {
    let role = c.store.change(|db| save(db, &a, None, None, input, peer))?;
    Ok((StatusCode::CREATED, Json(json!(role))))
}

pub(crate) async fn update(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((_, key)): Path<(String, String)>,
    Json(input): Json<RoleInput>,
) -> Reply {
    Ok(Json(json!(c.store.change(|db| save(
        db,
        &a,
        Some(&key),
        None,
        input,
        peer
    ))?)))
}

pub(crate) async fn clone_role(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((_, key)): Path<(String, String)>,
    input: Option<Json<RoleInput>>,
) -> Created {
    let role = c.store.change(|db| {
        save(
            db,
            &a,
            None,
            Some(&key),
            input.map(|i| i.0).unwrap_or_default(),
            peer,
        )
    })?;
    Ok((StatusCode::CREATED, Json(json!(role))))
}

pub(crate) async fn delete_role(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((t, key)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("members:admin")?;
    c.store.change(|db| {
        let role = definition(db, &t, &key)?;
        role.editable(&a)?;
        if role.member_count > 0 {
            return Err(conflict("ROLE_IN_USE"));
        }
        db.execute(
            "DELETE FROM rbac_role WHERE tenant=? AND id=?",
            params![t, key],
        )?;
        audit_event(
            db,
            &t,
            &a.id,
            "role.deleted",
            &key,
            "ok",
            &peer.ip().to_canonical().to_string(),
            &json!({"before":role,"after":null}),
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileInput {
    name: String,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
    #[serde(default)]
    resource_scopes: ResourceScopes,
    max_ttl_secs: u64,
}

pub(crate) fn profiles(db: &Connection, a: &Actor) -> Result<Vec<Value>> {
    let mut profiles=crate::api::rows(db,&a.tenant,"SELECT json_object('id',id,'name',name,'description',description,
        'permissions',json(permissions),'resource_scopes',json(resource_scopes),'max_ttl_secs',max_ttl_secs,
        'created_by',created_by,'created_at',created_at) FROM api_token_profile WHERE tenant=? ORDER BY name")?;
    for profile in &mut profiles {
        filter_scopes(a, &mut profile["resource_scopes"]);
    }
    Ok(profiles)
}

pub(crate) async fn list_profiles(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if !a.can("members:read") && !a.can("settings:read") {
        return Err(DENIED);
    }
    c.store
        .read(|db| Ok(Json(json!({"token_profiles":profiles(db,&a)?}))))
}

fn manage_profiles(a: &Actor) -> Result<()> {
    if a.resource_scopes.unrestricted() && (a.can("members:admin") || a.can("settings:admin")) {
        return Ok(());
    }
    Err(DENIED)
}

pub(crate) async fn create_profile(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<ProfileInput>,
) -> Created {
    manage_profiles(&a)?;
    label(&input.name)?;
    validate_permissions(&input.permissions)?;
    if input.max_ttl_secs == 0 || input.max_ttl_secs > i64::MAX as u64 {
        return Err(invalid("INVALID_TTL"));
    }
    let key = id();
    let at = now();
    c.store.change(|db| {
        input.resource_scopes.validate(db, &a.tenant)?;
        db.execute(
            "INSERT INTO api_token_profile VALUES(?,?,?,?,?,?,?,?,?)",
            params![
                a.tenant,
                key,
                input.name,
                input.description,
                serde_json::to_string(&input.permissions)?,
                serde_json::to_string(&input.resource_scopes)?,
                input.max_ttl_secs,
                a.id,
                at
            ],
        )?;
        audit_event(
            db,
            &a.tenant,
            &a.id,
            "token_profile.created",
            &key,
            "ok",
            &peer.ip().to_canonical().to_string(),
            &json!({"before":null,"after":input}),
        )
    })?;
    let mut result = json!(input);
    result["id"] = json!(key);
    result["created_by"] = json!(a.id);
    result["created_at"] = json!(at);
    Ok((StatusCode::CREATED, Json(result)))
}

pub(crate) async fn delete_profile(
    State(c): State<Center>,
    Tenant(a): Tenant,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((t, key)): Path<(String, String)>,
) -> Result<StatusCode> {
    manage_profiles(&a)?;
    c.store.change(|db| {
        let before = db.query_row(
            "DELETE FROM api_token_profile WHERE tenant=? AND id=?
             RETURNING name,description,permissions,resource_scopes,max_ttl_secs",
            params![t, key],
            |row| {
                Ok(ProfileInput {
                    name: row.get(0)?,
                    description: row.get(1)?,
                    permissions: json_column(row, 2)?,
                    resource_scopes: json_column(row, 3)?,
                    max_ttl_secs: row.get(4)?,
                })
            },
        )?;
        audit_event(
            db,
            &t,
            &a.id,
            "token_profile.deleted",
            &key,
            "ok",
            &peer.ip().to_canonical().to_string(),
            &json!({"before":before,"after":null}),
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountUpdate {
    groups: Option<Vec<String>>,
    active: Option<bool>,
    #[serde(default, deserialize_with = "explicit_expiry")]
    expires: Option<Option<i64>>,
    role: Option<Role>,
    role_id: Option<String>,
    scope: Option<Vec<String>>,
    resource_scopes: Option<ResourceScopes>,
}

fn explicit_expiry<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

pub(crate) fn edit_account(
    db: &Connection,
    a: &Actor,
    u: &str,
    input: AccountUpdate,
    source_ip: &str,
) -> Result<()> {
    let t = &a.tenant;
    a.require_global("members:admin")?;
    let (current,mut scope,mut scopes,expires,active,groups)=db.query_row(
        "SELECT coalesce(b.role_id,a.role),a.scope_json,coalesce(b.resource_scopes,'{}'),a.expires,a.active,a.groups_json
         FROM account a LEFT JOIN account_rbac b ON b.tenant=a.tenant AND b.account=a.id WHERE a.tenant=? AND a.id=?",
        params![t,u],|r| Ok((r.get::<_,String>(0)?,json_column::<Vec<String>>(r,1)?,json_column::<ResourceScopes>(r,2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,bool>(4)?,json_column::<Vec<String>>(r,5)?)))?;
    let before = json!({"role_id":current, "scope":scope, "resource_scopes":scopes, "expires":expires,
        "active":active,"groups":groups});
    let key = input
        .role_id
        .as_deref()
        .or(input.role.map(Role::name))
        .unwrap_or(&current);
    if key == "support" {
        return Err(invalid("INVALID_ROLE"));
    }
    if current != key {
        scope.clear();
        scopes = ResourceScopes::default()
    }
    let scope = input.scope.unwrap_or(scope);
    if !scope.is_empty() && key != "group_admin" {
        return Err(invalid("INVALID_SCOPE"));
    }
    crate::auth::check_scope(db, t, &scope)?;
    let scopes = input.resource_scopes.unwrap_or(scopes);
    let role = assignment(db, t, key, &scopes, Some(a))?;
    let active = input.active.unwrap_or(active);
    let expires = input.expires.unwrap_or(expires);
    if role == Role::Admin && active && db.query_row(
        "SELECT s.require_admin_mfa AND a.totp IS NULL FROM account a JOIN settings s ON s.tenant=a.tenant
         WHERE a.tenant=? AND a.id=?", params![t,u], |r| r.get::<_, bool>(0),
    )? {
        return Err(invalid("ADMIN_MFA_REQUIRED"));
    }
    if current=="admin" && (role!=Role::Admin || !active || expires.is_some()) && !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM account a JOIN settings s ON s.tenant=a.tenant WHERE a.tenant=? AND a.id!=?
         AND a.role='admin' AND a.active=1 AND (a.expires IS NULL OR a.expires>?)
         AND (NOT s.require_admin_mfa OR a.totp IS NOT NULL))",
        params![t,u,now()],|r|r.get::<_,bool>(0))? {
        return Err(conflict("LAST_ADMIN"))
    }
    if a.role != Role::Admin {
        if u == a.id || current == "admin" {
            return Err(DENIED);
        }
        authorize_grant(a, &definition(db, t, &current)?.permissions)?;
    }
    for group in input.groups.iter().flatten() {
        db.query_row(
            "SELECT 1 FROM group_policy WHERE tenant=? AND name=?",
            params![t, group],
            |_| Ok(()),
        )?;
    }
    db.execute("UPDATE account SET role=?,scope_json=?,groups_json=coalesce(?,groups_json),active=?,expires=? WHERE tenant=? AND id=?",
        params![role.name(),serde_json::to_string(&scope)?,input.groups.as_ref().map(serde_json::to_string).transpose()?,active,expires,t,u])?;
    bind(db, t, u, key, &scopes)?;
    db.execute(
        "DELETE FROM session WHERE tenant=? AND account=?",
        params![t, u],
    )?;
    db.execute(
        "DELETE FROM mfa_challenge WHERE tenant=? AND account=?",
        params![t, u],
    )?;
    db.execute(
        "UPDATE enrollment_key SET disabled=1 WHERE tenant=? AND owner=?",
        params![t, u],
    )?;
    if !active {
        db.execute("UPDATE device SET session=session+1,status='disabled' WHERE tenant=? AND owner=? AND status='active'",params![t,u])?;
    }
    audit_event(
        db,
        t,
        &a.id,
        "account.updated",
        u,
        "ok",
        source_ip,
        &json!({"before":before,"after":{"role_id":key,"scope":scope,"resource_scopes":scopes,
            "expires":expires,"active":active,"groups":input.groups.unwrap_or(groups)}}),
    )?;
    advance(db, t)?;
    Ok(())
}
