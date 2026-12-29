use super::{Reply, Tenant, session_token, spawn_blocking};
use crate::{
    auth::{self, Actor, Role},
    control::Center,
    error::{DENIED, Fault, RATE_LIMITED, Result, UNAUTHENTICATED, UNAVAILABLE, conflict, invalid},
    store::{audit, audit_event, digest, now},
};
use axum::{
    Extension, Json,
    extract::{FromRequestParts, State},
    http::{header, request::Parts},
};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub(super) struct Me {
    actor: Actor,
    current: String,
}

impl FromRequestParts<Center> for Me {
    type Rejection = Fault;
    async fn from_request_parts(parts: &mut Parts, c: &Center) -> Result<Self> {
        let Tenant(actor) = Tenant::from_request_parts(parts, c).await?;
        if actor.role == Role::Support {
            return Err(DENIED);
        }
        Ok(Self {
            actor,
            current: digest(session_token(&parts.headers)?),
        })
    }
}

fn required(db: &Connection, a: &Actor) -> Result<bool> {
    Ok(a.role == Role::Admin
        && db.query_row(
            "SELECT require_admin_mfa FROM settings WHERE tenant=?",
            [&a.tenant],
            |r| r.get(0),
        )?
        || auth::group_policies(db, a)?.iter().any(|g| g.require_mfa))
}

type PrivateReply = Result<([(header::HeaderName, &'static str); 1], Json<Value>)>;

pub(super) async fn profile(State(c): State<Center>, me: Me) -> PrivateReply {
    let a = &me.actor;
    c.store.read(|db| {
        let (name,mfa,oidc,password,minimum): (String,bool,bool,bool,usize) = db.query_row(
            "SELECT r.name,a.totp IS NOT NULL,a.issuer IS NOT NULL,a.password IS NOT NULL,s.min_password_len
             FROM account a JOIN settings s ON a.tenant=s.tenant
             JOIN rbac_role r ON r.tenant=a.tenant AND r.id=?
             WHERE a.tenant=? AND a.id=?",
            params![a.role_id,a.tenant,a.id], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
        )?;
        let sessions = db.prepare_cached(
            "SELECT digest,method,mfa,expires FROM session WHERE tenant=? AND account=? AND expires>? ORDER BY expires DESC"
        )?.query_map(params![a.tenant,a.id,now()], |r| {
            let hash = r.get::<_,String>(0)?;
            Ok(json!({"id":HEXLOWER.encode(&Sha256::digest(&hash)[..8]),"method":r.get::<_,String>(1)?,
                "mfa":r.get::<_,bool>(2)?,"expires":r.get::<_,i64>(3)?,"current":hash==me.current}))
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(([(header::CACHE_CONTROL,"no-store")],Json(json!({
            "id":a.id,"login":a.login,"role":a.role,"role_id":a.role_id,"role_name":name,
            "groups":a.groups,"resource_scopes":a.resource_scopes,"mfa":mfa,"oidc":oidc,
            "has_password":password,"require_mfa":required(db,a)?,"min_password_len":minimum,"sessions":sessions
        }))))
    })
}

pub(super) async fn setup(me: Me) -> PrivateReply {
    let secret = BASE32_NOPAD.encode(&rand::random::<[u8; 20]>());
    let mut login = String::new();
    for &byte in me.actor.login.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            login.push(char::from(byte));
            continue;
        }
        login.push_str(&format!("%{byte:02X}"));
    }
    let uri = format!("otpauth://totp/MeshTern:{login}?secret={secret}&issuer=MeshTern");
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"secret":secret,"otpauth_uri":uri})),
    ))
}

impl Me {
    fn authenticated(&self, db: &Connection) -> Result<Actor> {
        let (actor, _, _) =
            auth::authenticated_digest(db, &self.current, Some(&self.actor.tenant))?;
        if actor.role == Role::Support {
            return Err(DENIED);
        }
        Ok(actor)
    }

    fn revoke_others(&self, db: &Connection, after: i64) -> Result<usize> {
        Ok(db.execute(
            "DELETE FROM session WHERE tenant=? AND account=? AND digest!=? AND expires>?",
            params![self.actor.tenant, self.actor.id, self.current, after],
        )?)
    }
}

pub(super) async fn revoke(State(c): State<Center>, me: Me) -> Reply {
    c.store.write(|db| {
        let a = me.authenticated(db)?;
        let revoked = me.revoke_others(db, now())?;
        audit(db, &a.tenant, &a.id, "account.sessions_revoked", &a.id)?;
        Ok(Json(json!({"revoked":revoked})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Password {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enable {
    current_password: Option<String>,
    secret: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Disable {
    current_password: Option<String>,
    code: String,
}

enum Change {
    Password(String),
    Enable(String, String),
    Disable(String),
}

pub(super) async fn password(
    State(c): State<Center>,
    me: Me,
    Extension(ip): Extension<IpAddr>,
    Json(body): Json<Password>,
) -> Reply {
    change(
        c,
        me,
        ip,
        Some(body.current_password),
        Change::Password(body.new_password),
    )
    .await
}

pub(super) async fn enable(
    State(c): State<Center>,
    me: Me,
    Extension(ip): Extension<IpAddr>,
    Json(body): Json<Enable>,
) -> Reply {
    change(
        c,
        me,
        ip,
        body.current_password,
        Change::Enable(body.secret, body.code),
    )
    .await
}

pub(super) async fn disable(
    State(c): State<Center>,
    me: Me,
    Extension(ip): Extension<IpAddr>,
    Json(body): Json<Disable>,
) -> Reply {
    change(c, me, ip, body.current_password, Change::Disable(body.code)).await
}

async fn change(c: Center, me: Me, ip: IpAddr, current: Option<String>, change: Change) -> Reply {
    c.limits
        .mfa
        .take_shared(ip, c.redis.as_deref(), "mfa", ip)
        .await?;
    let account = format!("{}:{}", me.actor.tenant, me.actor.id);
    c.limits
        .me_auth
        .take_shared(account.clone(), c.redis.as_deref(), "me_auth", account)
        .await?;
    let permit = c
        .limits
        .passwords
        .clone()
        .try_acquire_owned()
        .map_err(|_| RATE_LIMITED)?;
    spawn_blocking(move || {
        let _permit = permit;
        let action = match change {
            Change::Password(_) => "account.password_changed",
            Change::Enable(..) => "account.mfa_enabled",
            Change::Disable(_) => "account.mfa_disabled",
        };
        let result = change.execute(&c, &me, current.as_deref(), action);
        if result.as_ref().is_err_and(|fault| fault.1 == DENIED.1) {
            let a = &me.actor;
            c.store.write(|db| {
                audit_event(
                    db,
                    &a.tenant,
                    &a.id,
                    action,
                    &a.id,
                    "denied",
                    &ip.to_string(),
                    &json!({}),
                )
            })?;
        }
        result
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

impl Change {
    fn execute(self, c: &Center, me: &Me, current: Option<&str>, action: &str) -> Reply {
        let a = &me.actor;
        let (password, minimum): (Option<String>, usize) = c.store.read(|db| {
            if matches!(self, Change::Disable(_)) && required(db, a)? {
                return Err(conflict("MFA_REQUIRED"));
            }
            Ok(db.query_row(
                "SELECT a.password,s.min_password_len FROM account a
                 JOIN settings s ON a.tenant=s.tenant WHERE a.tenant=? AND a.id=?",
                params![a.tenant, a.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })?;
        if let Some(hash) = &password {
            auth::verify_password(hash, current.ok_or(DENIED)?).map_err(|_| DENIED)?;
        }
        let new_hash = match &self {
            Change::Password(_) if password.is_none() => return Err(DENIED),
            Change::Password(new) => Some(auth::password_hash(new, minimum)?),
            _ => None,
        };
        c.store.change(|db| {
            let actor = me.authenticated(db)?;
            if !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM account WHERE tenant=? AND id=? AND password IS ?)",
                params![actor.tenant, actor.id, password],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(UNAUTHENTICATED);
            }
            self.apply(db, &actor, me, new_hash)?;
            db.execute(
                "DELETE FROM mfa_challenge WHERE tenant=? AND account=?",
                params![actor.tenant, actor.id],
            )?;
            audit(db, &actor.tenant, &actor.id, action, &actor.id)?;
            Ok(Json(json!({"ok":true})))
        })
    }

    fn apply(self, db: &Connection, a: &Actor, me: &Me, new_hash: Option<String>) -> Result<()> {
        match self {
            Self::Password(new) => {
                if db.execute(
                    "UPDATE account SET password=? WHERE tenant=? AND id=? AND
                     (SELECT min_password_len FROM settings WHERE tenant=account.tenant)<=?",
                    params![new_hash, a.tenant, a.id, new.chars().count()],
                )? != 1
                {
                    return Err(invalid("PASSWORD_LENGTH"));
                }
                me.revoke_others(db, i64::MIN)?;
                Ok(())
            }
            Self::Enable(secret, code) => {
                let key = auth::totp_key(&secret)?;
                let step = auth::totp_step(&key, &code).map_err(|_| DENIED)?;
                if db.execute(
                    "UPDATE account SET totp=?,totp_step=? WHERE tenant=? AND id=? AND totp IS NULL",
                    params![secret,step,a.tenant,a.id],
                )? != 1 {
                    return Err(conflict("MFA_ALREADY_ENABLED"));
                }
                db.execute(
                    "UPDATE session SET mfa=1 WHERE digest=? AND tenant=? AND account=?",
                    params![me.current, a.tenant, a.id],
                )?;
                Ok(())
            }
            Self::Disable(code) => {
                if required(db, a)? {
                    return Err(conflict("MFA_REQUIRED"));
                }
                let secret: Option<String> = db.query_row(
                    "SELECT totp FROM account WHERE tenant=? AND id=?",
                    params![a.tenant, a.id],
                    |r| r.get(0),
                )?;
                auth::verify_mfa(db, a, &secret.ok_or(DENIED)?, &code).map_err(
                    |fault| match fault.0 == UNAUTHENTICATED.0 {
                        true => DENIED,
                        false => fault,
                    },
                )?;
                db.execute(
                    "UPDATE account SET totp=NULL,totp_step=-1 WHERE tenant=? AND id=?",
                    params![a.tenant, a.id],
                )?;
                Ok(())
            }
        }
    }
}
