pub use crate::policy::ExitControl;
use crate::{
    error::{DENIED, Fault, MISSING, Result, UNAUTHENTICATED, UNAVAILABLE, conflict, invalid},
    rbac::{self, ResourceScopes},
    store::{
        Store, advance, audit, audit_event, audit_source_ip, digest, id, json_column, now, secret,
    },
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::Sha1;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    GroupAdmin,
    SatelliteOps,
    Auditor,
    Member,
    Support,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::SatelliteOps => "satellite_ops",
            Self::GroupAdmin => "group_admin",
            Self::Auditor => "auditor",
            Self::Member => "member",
            Self::Support => "support",
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    #[default]
    Auto,
    Manual,
    Deny,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Group {
    pub approval: Approval,
    pub max_devices: Option<u32>,
    pub group_limit: Option<u32>,
    pub networks: Vec<String>,
    pub require_sso: bool,
    pub require_mfa: bool,
    pub systems: Vec<String>,
    pub exit: ExitControl,
    pub force_exit: Option<String>,
    pub allow_fallback: bool,
    pub rx_bps: Option<u64>,
    pub tx_bps: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Actor {
    pub tenant: String,
    pub id: String,
    pub login: String,
    pub role: Role,
    pub groups: Vec<String>,
    pub scope: Vec<String>,
    #[serde(default)]
    pub role_id: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub resource_scopes: ResourceScopes,
}

impl Actor {
    pub fn delegated(&self) -> bool {
        matches!(self.role, Role::Support | Role::GroupAdmin)
    }

    pub fn can(&self, perm: &str) -> bool {
        if self.role == Role::Support {
            return matches!(
                perm,
                "networks:read" | "devices:read" | "resources:read" | "policies:read"
            );
        }
        if self.role == Role::Auditor {
            return perm.ends_with(":read") && self.permissions.iter().any(|p| p == perm);
        }
        self.permissions.iter().any(|p| p == perm)
    }

    pub fn require(&self, perm: &str) -> Result<()> {
        if !self.can(perm) {
            return Err(DENIED);
        }
        Ok(())
    }

    pub fn require_global(&self, perm: &str) -> Result<()> {
        if self.delegated() || !self.resource_scopes.unrestricted() {
            return Err(DENIED);
        }
        self.require(perm)
    }

    pub fn network_scoped(&self) -> bool {
        self.delegated() || !self.resource_scopes.networks.is_empty()
    }

    pub fn group_scoped(&self) -> bool {
        self.delegated() || !self.resource_scopes.groups.is_empty()
    }

    fn within(&self, allowed: &[String], object: &str) -> bool {
        if self.delegated() && (!self.scope.is_empty() || self.role == Role::Support) {
            return self.scope.iter().any(|s| s == object)
                && (allowed.is_empty() || allowed.iter().any(|s| s == object));
        }
        (!self.delegated() && allowed.is_empty()) || allowed.iter().any(|s| s == object)
    }

    pub fn can_network(&self, n: &str) -> bool {
        self.within(&self.resource_scopes.networks, n)
    }
    pub fn can_group(&self, g: &str) -> bool {
        self.within(&self.resource_scopes.groups, g)
    }
    pub fn can_satellite(&self, d: &str) -> bool {
        self.role != Role::Support
            && (self.resource_scopes.satellites.is_empty()
                || self.resource_scopes.satellites.iter().any(|s| s == d))
    }

    pub fn can_enroll<'a>(
        &self,
        owner: &str,
        role: &str,
        groups: impl Iterator<Item = &'a str>,
    ) -> bool {
        if !self.delegated() {
            return (self.can("devices:deploy") || self.can("devices:admin"))
                && role != Role::Auditor.name()
                && (!self.group_scoped() || {
                    let groups = groups.collect::<Vec<_>>();
                    !groups.is_empty() && groups.iter().all(|g| self.can_group(g))
                });
        }
        let mut groups = groups.peekable();
        matches!(self.role, Role::GroupAdmin | Role::Support)
            && self.id != owner
            && role == Role::Member.name()
            && groups.peek().is_some()
            && groups.all(|g| self.can_group(g))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountInput {
    pub login: String,
    pub password: Option<String>,
    pub role: Option<Role>,
    pub role_id: Option<String>,
    #[serde(default)]
    pub resource_scopes: ResourceScopes,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub scope: Vec<String>,
    pub totp: Option<String>,
    pub issuer: Option<String>,
    pub subject: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantInput {
    pub name: String,
    pub login: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct Login {
    pub tenant: Option<String>,
    pub login: String,
    pub password: String,
    pub code: Option<String>,
    pub captcha_id: Option<String>,
    pub captcha_answer: Option<String>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum LoginResponse {
    SignedIn(Box<Session>),
    Challenge {
        mfa_required: bool,
        mfa_token: String,
        organization: String,
    },
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub actor: Actor,
    pub organization: String,
    pub expires: i64,
}

pub struct Organization {
    pub tenant: String,
    pub name: String,
    pub oidc: bool,
    pub suspended: bool,
}

pub fn single_organization(db: &Connection) -> Result<Option<Organization>> {
    let mut query = db.prepare_cached(
        "SELECT id,name,EXISTS(SELECT 1 FROM provider WHERE tenant=t.id),status='suspended'
         FROM tenant t WHERE status!='deleted' ORDER BY status='active' DESC LIMIT 2",
    )?;
    let mut rows = query.query_map([], |row| {
        Ok(Organization {
            tenant: row.get(0)?,
            name: row.get(1)?,
            oidc: row.get(2)?,
            suspended: row.get(3)?,
        })
    })?;
    let first = rows.next().transpose()?;
    if rows.next().transpose()?.is_some_and(|org| !org.suspended) {
        return Err(conflict("MULTIPLE_ACTIVE_TENANTS"));
    }
    Ok(first)
}

pub fn default_tenant(db: &Connection) -> Result<String> {
    single_organization(db)?
        .filter(|org| !org.suspended)
        .map(|org| org.tenant)
        .ok_or(conflict("NO_ACTIVE_TENANT"))
}

pub fn resolve_tenant(store: &Store, tenant: Option<String>) -> Result<String> {
    match tenant {
        Some(tenant) => Ok(tenant),
        None => store.read(default_tenant),
    }
}

pub fn label(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 120
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(invalid("INVALID_NAME"));
    }
    Ok(())
}

pub(crate) fn verify_password(hash: &str, password: &str) -> Result<()> {
    let parsed = PasswordHash::new(hash).map_err(|_| UNAUTHENTICATED)?;
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| UNAUTHENTICATED)
}

pub(crate) fn password_hash(password: &str, minimum: usize) -> Result<String> {
    if password.len() > 512 || password.chars().count() < minimum {
        return Err(invalid("PASSWORD_LENGTH"));
    }
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|p| p.to_string())
        .map_err(|_| UNAVAILABLE)
}

fn tenant_password_hash(store: &Store, t: &str, password: &str) -> Result<String> {
    let minimum = store.read(|db| {
        Ok(db.query_row(
            "SELECT min_password_len FROM settings WHERE tenant=?",
            [t],
            |r| r.get(0),
        )?)
    })?;
    password_hash(password, minimum)
}

pub fn account(db: &Connection, t: &str, owner: &str) -> Result<Actor> {
    let (mut actor,assigned)=db.query_row(
        "SELECT a.login,a.role,a.groups_json,a.scope_json,coalesce(b.role_id,a.role),coalesce(b.resource_scopes,'{}')
         FROM account a LEFT JOIN account_rbac b ON b.tenant=a.tenant AND b.account=a.id
         WHERE a.tenant=? AND a.id=? AND a.active=1 AND (a.expires IS NULL OR a.expires>?)",
        params![t,owner,now()],|r|{
            let role=match r.get::<_,String>(1)?.as_str() {
                "admin"=>Role::Admin,"group_admin"=>Role::GroupAdmin,"auditor"=>Role::Auditor,
                "member"=>Role::Member,"satellite_ops"=>Role::SatelliteOps,
                _=>return Err(rusqlite::Error::InvalidQuery),
            };
            Ok((Actor {tenant:t.into(),id:owner.into(),login:r.get(0)?,role,groups:json_column(r,2)?,scope:json_column(r,3)?,
                role_id:r.get(4)?,permissions:vec![],resource_scopes:ResourceScopes::default()},json_column(r,5)?))
        })?;
    rbac::resolve(db, &mut actor, assigned)?;
    Ok(actor)
}

pub fn group_policies(db: &Connection, actor: &Actor) -> Result<Vec<Group>> {
    let mut q = db.prepare_cached("SELECT policy FROM group_policy WHERE tenant=? AND name=?")?;
    actor
        .groups
        .iter()
        .map(|name| Ok(q.query_row(params![actor.tenant, name], |r| json_column(r, 0))?))
        .collect()
}

pub fn check_scope(db: &Connection, tenant: &str, scopes: &[String]) -> Result<()> {
    for object in scopes {
        db.query_row(
            "SELECT 1 FROM network WHERE tenant=?1 AND id=?2 UNION ALL
             SELECT 1 FROM group_policy WHERE tenant=?1 AND name=?2",
            params![tenant, object],
            |_| Ok(()),
        )?;
    }
    Ok(())
}

pub(crate) fn totp_key(key: &str) -> Result<Vec<u8>> {
    BASE32_NOPAD
        .decode(key.as_bytes())
        .ok()
        .filter(|bytes| bytes.len() >= 20)
        .ok_or(invalid("INVALID_TOTP_SECRET"))
}

pub fn create_account(
    db: &Connection,
    tenant: &str,
    input: &AccountInput,
    hash: Option<&str>,
) -> Result<Actor> {
    label(&input.login)?;
    let key = input
        .role_id
        .as_deref()
        .or(input.role.map(Role::name))
        .ok_or(invalid("INVALID_ROLE"))?;
    if key == "support"
        || (key != "group_admin" && !input.scope.is_empty())
        || (hash.is_none() && input.issuer.is_none())
        || input.issuer.is_some() != input.subject.is_some()
    {
        return Err(invalid("INVALID_IDENTITY"));
    }
    if let Some(key) = &input.totp {
        totp_key(key)?;
    }
    check_scope(db, tenant, &input.scope)?;
    let role = rbac::assignment(db, tenant, key, &input.resource_scopes, None)?;
    if role == Role::Admin
        && input.totp.is_none()
        && db.query_row(
            "SELECT require_admin_mfa FROM settings WHERE tenant=?",
            [tenant],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(invalid("ADMIN_MFA_REQUIRED"));
    }
    let uid = id();
    db.execute("INSERT INTO account(tenant,id,login,password,role,groups_json,scope_json,totp,issuer,subject)
        VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![tenant,uid,input.login,hash,role.name(),serde_json::to_string(&input.groups)?,
            serde_json::to_string(&input.scope)?,input.totp,input.issuer,input.subject])?;
    rbac::bind(db, tenant, &uid, key, &input.resource_scopes)?;
    let actor = account(db, tenant, &uid)?;
    group_policies(db, &actor)?;
    Ok(actor)
}

pub const COMMUNITY_TENANT_LIMIT: u32 = 1;

pub fn create_tenant(store: &Store, input: TenantInput, idem: &str) -> Result<Actor> {
    label(idem)?;
    label(&input.name)?;
    let signature = digest(serde_json::to_vec(&(&input.name, &input.login))?);
    let hash = password_hash(&input.password, 12)?;
    store.change(|db| {
        if let Some((tenant, request, deleted)) = db
            .query_row(
                "SELECT id,digest,status='deleted' FROM tenant WHERE creation=?",
                [idem],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?
        {
            if deleted || request != signature {
                return Err(conflict("IDEMPOTENCY_CONFLICT"));
            }
            let owner: String = db.query_row(
                "SELECT id FROM account WHERE tenant=? AND login=?",
                params![tenant, input.login],
                |r| r.get(0),
            )?;
            return account(db, &tenant, &owner);
        }
        let count: u32 = db.query_row(
            "SELECT count(*) FROM tenant WHERE status!='deleted'",
            [],
            |r| r.get(0),
        )?;
        if count >= COMMUNITY_TENANT_LIMIT {
            return Err(conflict("COMMUNITY_SINGLE_ORG"));
        }
        insert_tenant(db, input, idem, &signature, &hash, None)
    })
}

fn insert_tenant(
    db: &Connection,
    input: TenantInput,
    idem: &str,
    signature: &str,
    hash: &str,
    totp: Option<String>,
) -> Result<Actor> {
    let tenant = id();
    db.execute(
        "INSERT INTO tenant(id,name,creation,digest) VALUES(?,?,?,?)",
        params![tenant, input.name, idem, signature],
    )?;
    rbac::seed(db, &tenant)?;
    let actor = create_account(
        db,
        &tenant,
        &AccountInput {
            login: input.login,
            password: None,
            role: Some(Role::Admin),
            role_id: None,
            resource_scopes: ResourceScopes::default(),
            groups: vec![],
            scope: vec![],
            totp,
            issuer: None,
            subject: None,
        },
        Some(hash),
    )?;
    audit(db, &tenant, "platform", "tenant.created", &actor.id)?;
    Ok(actor)
}

pub fn bootstrap(
    db: &Connection,
    input: TenantInput,
    totp: Option<String>,
) -> Result<Option<Actor>> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM tenant)", [], |row| {
        row.get::<_, bool>(0)
    })? {
        return Ok(None);
    }
    label(&input.name)?;
    let hash = password_hash(&input.password, 12)?;
    let signature = digest(serde_json::to_vec(&(&input.name, &input.login))?);
    insert_tenant(db, input, &id(), &signature, &hash, totp).map(Some)
}

pub fn setup(store: &Store, input: TenantInput, totp: Option<String>) -> Result<Session> {
    store.change(|db| {
        let actor = bootstrap(db, input, totp)?.ok_or(conflict("ALREADY_INITIALIZED"))?;
        new_session(db, actor, "setup", false, &audit_source_ip())
    })
}

pub fn add_user(store: &Store, admin: &Actor, input: AccountInput) -> Result<Actor> {
    add_user_from(store, admin, input, "")
}

pub(crate) fn add_user_from(
    store: &Store,
    admin: &Actor,
    input: AccountInput,
    source_ip: &str,
) -> Result<Actor> {
    admin.require_global("members:admin")?;
    let hash = input
        .password
        .as_deref()
        .map(|p| tenant_password_hash(store, &admin.tenant, p))
        .transpose()?;
    store.change(|db| {
        let actor = create_account(db, &admin.tenant, &input, hash.as_deref())?;
        if actor.permissions.iter().any(|p| !admin.can(p))
            || actor.role == Role::Admin && admin.role != Role::Admin
        {
            return Err(DENIED);
        }
        audit_event(db, &admin.tenant, &admin.id, "account.created", &actor.id, "ok", source_ip,
            &json!({"before":null,"after":{"login":actor.login,"role_id":actor.role_id,
                "groups":actor.groups,"scope":actor.scope,"resource_scopes":input.resource_scopes,
                "active":true,"expires":null,"mfa":input.totp.is_some(),"oidc":input.issuer.is_some()}}))?;
        advance(db, &admin.tenant)?;
        Ok(actor)
    })
}

pub fn recovery_admin(store: &Store, t: &str, login: &str, password: &str) -> Result<()> {
    let hash = tenant_password_hash(store, t, password)?;
    store.change(|db|{
        if store.epoch<2 || db.execute("UPDATE account SET password=?,active=1,expires=NULL,groups_json='[]',
            issuer=NULL,subject=NULL,totp=CASE WHEN (SELECT require_admin_mfa FROM settings WHERE tenant=?2)
            THEN totp END,totp_step=-1 WHERE tenant=?2 AND login=?3 AND role='admin'
            AND (totp IS NOT NULL OR NOT (SELECT require_admin_mfa FROM settings WHERE tenant=?2))
            AND NOT EXISTS(SELECT 1 FROM account WHERE tenant=?2 AND active=1)",
            rusqlite::params![hash,t,login])?!=1{return Err(DENIED)}
        advance(db,t)?;
        audit(db,t,"local-recovery","admin.restored",login)
    })
}

pub(crate) fn totp_step(bytes: &[u8], code: &str) -> Result<i64> {
    let at = now();
    let current = at / 30_000;
    let key = Hmac::<Sha1>::new_from_slice(bytes).map_err(|_| UNAUTHENTICATED)?;
    [current, current - 1]
        .into_iter()
        .find(|candidate| {
            if *candidate < current && at % 30_000 >= 5000 {
                return false;
            }
            let mut mac = key.clone();
            mac.update(&candidate.to_be_bytes());
            let value = mac.finalize().into_bytes();
            let offset = (value[19] & 15) as usize;
            let digits =
                u32::from_be_bytes(value[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
            let expected = format!("{:06}", digits % 1_000_000);
            bool::from(expected.as_bytes().ct_eq(code.as_bytes()))
        })
        .ok_or(UNAUTHENTICATED)
}

pub(crate) fn verify_mfa(db: &Connection, actor: &Actor, key: &str, code: &str) -> Result<()> {
    let bytes = BASE32_NOPAD
        .decode(key.as_bytes())
        .map_err(|_| UNAUTHENTICATED)?;
    let step = totp_step(&bytes, code)?;
    if db.execute(
        "UPDATE account SET totp_step=? WHERE tenant=? AND id=? AND totp_step<?",
        params![step, actor.tenant, actor.id, step],
    )? != 1
    {
        return Err(UNAUTHENTICATED);
    }
    Ok(())
}

fn login_factor(db: &Connection, actor: &Actor, method: &str) -> Result<Option<String>> {
    let (key, require_admin_mfa, oidc_enabled): (Option<String>, bool, bool) = db
        .query_row(
            "SELECT a.totp,s.require_admin_mfa,s.oidc_enabled FROM account a JOIN tenant t ON t.id=a.tenant
        JOIN settings s ON s.tenant=t.id
        WHERE t.status='active' AND a.tenant=? AND a.id=? AND a.active=1",
            params![actor.tenant, actor.id],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        )
        .optional()?
        .ok_or(UNAUTHENTICATED)?;
    let policies = group_policies(db, actor)?;
    if method == "local" && policies.iter().any(|p| p.require_sso) {
        return Err(Fault(DENIED.0, "SSO_REQUIRED"));
    }
    if method == "oidc" && !oidc_enabled {
        return Err(DENIED);
    }
    if key.is_none()
        && (actor.role == Role::Admin && require_admin_mfa
            || policies.iter().any(|p| p.require_mfa))
    {
        return Err(DENIED);
    }
    Ok(key)
}

pub fn issue_session(
    db: &Connection,
    actor: Actor,
    method: &str,
    code: Option<&str>,
) -> Result<Session> {
    let key = login_factor(db, &actor, method)?;
    if let Some(key) = &key {
        verify_mfa(db, &actor, key, code.ok_or(invalid("MFA_REQUIRED"))?)?;
    }
    new_session(db, actor, method, key.is_some(), &audit_source_ip())
}

fn new_session(
    db: &Connection,
    actor: Actor,
    method: &str,
    mfa: bool,
    source_ip: &str,
) -> Result<Session> {
    let (organization, hours): (String, i64) = db.query_row(
        "SELECT t.name,s.session_ttl_hours FROM tenant t JOIN settings s ON s.tenant=t.id WHERE t.id=?",
        [&actor.tenant], |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let session = Session {
        organization,
        token: secret(),
        actor,
        expires: now() + hours * 3_600_000,
    };
    db.execute(
        "INSERT INTO session VALUES(?,?,?,?,?,?)",
        params![
            digest(&session.token),
            session.actor.tenant,
            session.actor.id,
            session.expires,
            method,
            mfa
        ],
    )?;
    if mfa {
        audit_event(
            db,
            &session.actor.tenant,
            &session.actor.id,
            "mfa",
            method,
            "ok",
            source_ip,
            &json!({"method":method}),
        )?;
    }
    audit_event(
        db,
        &session.actor.tenant,
        &session.actor.id,
        "login",
        method,
        "ok",
        source_ip,
        &json!({"method":method,"mfa":mfa}),
    )?;
    Ok(session)
}

pub(crate) fn login_account(db: &Connection, tenant: &str, owner: &str) -> Result<Actor> {
    account(db, tenant, owner).map_err(|fault| match fault.1 {
        code if code == MISSING.1 => UNAUTHENTICATED,
        _ => fault,
    })
}

pub fn login(store: &Store, tenant: &str, login: Login) -> Result<LoginResponse> {
    login_from(store, tenant, login, "")
}

pub fn record_login_lockout(store: &Store, tenant: &str, source_ip: &str) -> Result<()> {
    store.write(|db| {
        audit_event(
            db,
            tenant,
            "anonymous",
            "login.lockout",
            "local",
            "denied",
            source_ip,
            &json!({"reason":"RATE_LIMITED"}),
        )
    })
}

fn record_failure(
    store: &Store,
    tenant: &str,
    owner: &str,
    action: &str,
    source_ip: &str,
    fault: &Fault,
) -> Result<()> {
    let result = match fault.0 == DENIED.0 {
        true => "denied",
        false => "failed",
    };
    store.write(|db| {
        audit_event(
            db,
            tenant,
            owner,
            action,
            "local",
            result,
            source_ip,
            &json!({"reason":fault.1}),
        )
    })
}

pub fn login_from(
    store: &Store,
    tenant: &str,
    login: Login,
    source_ip: &str,
) -> Result<LoginResponse> {
    let identity = store.read(|db| {
        Ok(db
            .query_row(
                "SELECT id,password FROM account
             WHERE tenant=? AND login=? AND password IS NOT NULL AND active=1",
                params![tenant, login.login],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?)
    })?;
    let Some((owner, hash)) = identity else {
        // Do the same expensive password work for an unknown login.
        let salt = SaltString::generate(&mut rand::rngs::OsRng);
        Argon2::default()
            .hash_password(login.password.as_bytes(), &salt)
            .map_err(|_| UNAVAILABLE)?;
        record_failure(
            store,
            tenant,
            "anonymous",
            "login",
            source_ip,
            &UNAUTHENTICATED,
        )?;
        return Err(UNAUTHENTICATED);
    };
    if verify_password(&hash, &login.password).is_err() {
        record_failure(store, tenant, &owner, "login", source_ip, &UNAUTHENTICATED)?;
        return Err(UNAUTHENTICATED);
    }
    let code = login.code.as_deref().filter(|s| !s.is_empty());
    let result = store.write(|db| {
        // A concurrent password change can finish while Argon2 is running.
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM account WHERE tenant=? AND id=? AND password=?)",
            params![tenant, owner, hash],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(UNAUTHENTICATED);
        }
        let actor = login_account(db, tenant, &owner)?;
        let key = login_factor(db, &actor, "local")?;
        if key.is_none() || code.is_some() {
            if let (Some(key), Some(code)) = (&key, code) {
                verify_mfa(db, &actor, key, code)?;
            }
            return new_session(db, actor, "local", key.is_some(), source_ip)
                .map(|session| LoginResponse::SignedIn(Box::new(session)));
        }
        let at = now();
        let mfa_token = secret();
        db.execute("DELETE FROM mfa_challenge WHERE expires<=?", [at])?;
        db.execute(
            "INSERT INTO mfa_challenge(id,tenant,account,expires) VALUES(?,?,?,?)",
            params![digest(&mfa_token), tenant, owner, at + 300_000],
        )?;
        audit_event(
            db,
            tenant,
            &owner,
            "mfa.challenge",
            "local",
            "ok",
            source_ip,
            &json!({"expires":at + 300_000}),
        )?;
        Ok(LoginResponse::Challenge {
            mfa_required: true,
            mfa_token,
            organization: db
                .query_row("SELECT name FROM tenant WHERE id=?", [tenant], |r| r.get(0))?,
        })
    });
    if let Err(fault) = &result {
        let action = match code {
            Some(_) if fault.0 == UNAUTHENTICATED.0 => "mfa",
            _ => "login",
        };
        record_failure(store, tenant, &owner, action, source_ip, fault)?;
    }
    result
}

pub(crate) fn consume_mfa(store: &Store, token: &str) -> Result<(String, String, String)> {
    // Commit the deletion before verification, including when the code will fail.
    store.write(|db| {
        db.query_row(
            "DELETE FROM mfa_challenge WHERE id=? AND expires>? RETURNING tenant,account,
             (SELECT login FROM account a WHERE a.tenant=mfa_challenge.tenant AND a.id=mfa_challenge.account)",
            params![digest(token), now()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional()?.ok_or(UNAUTHENTICATED)
    })
}

pub fn finish_mfa_from(
    store: &Store,
    tenant: &str,
    owner: &str,
    code: &str,
    source_ip: &str,
) -> Result<Session> {
    let result = store.write(|db| {
        let actor = login_account(db, tenant, owner)?;
        let key = login_factor(db, &actor, "local")?.ok_or(UNAUTHENTICATED)?;
        verify_mfa(db, &actor, &key, code)?;
        new_session(db, actor, "local", true, source_ip)
    });
    if let Err(fault) = &result {
        record_failure(store, tenant, owner, "mfa", source_ip, fault)?;
    }
    result
}

pub fn authenticate(db: &Connection, token: &str, tenant: &str) -> Result<Actor> {
    Ok(authenticated_session(db, token, Some(tenant))?.0)
}

pub(crate) fn authenticated_session(
    db: &Connection,
    token: &str,
    tenant: Option<&str>,
) -> Result<(Actor, String, i64)> {
    authenticated_digest(db, &digest(token), tenant)
}

pub(crate) fn authenticated_digest(
    db: &Connection,
    hash: &str,
    tenant: Option<&str>,
) -> Result<(Actor, String, i64)> {
    let (t, owner, method, mfa, organization, expires): (String, String, String, bool, String, i64) = db
        .query_row(
            "SELECT s.tenant,s.account,s.method,s.mfa,t.name,s.expires FROM session s JOIN tenant t ON t.id=s.tenant
             JOIN settings config ON config.tenant=s.tenant
             JOIN account a ON a.tenant=s.tenant AND a.id=s.account
             WHERE s.digest=? AND s.expires>? AND t.status='active'
             AND (s.method!='oidc' OR config.oidc_enabled)
             AND (a.role!='admin' OR NOT config.require_admin_mfa OR s.mfa)",
            params![hash, now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?
        .ok_or(UNAUTHENTICATED)?;
    if tenant.is_some_and(|expected| t != expected) {
        return Err(MISSING);
    }
    let actor = account(db, &t, &owner)?;
    let policies = group_policies(db, &actor)?;
    if policies
        .iter()
        .any(|p| (p.require_sso && method != "oidc") || (p.require_mfa && !mfa))
    {
        return Err(UNAUTHENTICATED);
    }
    Ok((actor, organization, expires))
}
