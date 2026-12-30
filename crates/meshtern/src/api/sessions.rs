use super::{Reply, session_token};
use crate::{
    auth::{self, LoginResponse},
    control::{Center, Redis},
    error::{INVALID_SETUP_TOKEN, RATE_LIMITED, Result, UNAUTHENTICATED, UNAVAILABLE},
    oidc,
    store::{AUDIT_IP, digest, now},
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;

fn client_ip(peer: IpAddr, headers: &HeaderMap, proxies: &[ipnet::IpNet]) -> IpAddr {
    let trusted = |ip: &IpAddr| proxies.iter().any(|net| net.contains(ip));
    let peer = peer.to_canonical();
    if !trusted(&peer) {
        return peer;
    }
    let parse = |value: &str| {
        value
            .trim()
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_canonical())
    };
    let name = match headers.contains_key("x-forwarded-for") {
        true => "x-forwarded-for",
        false => "forwarded",
    };
    let chain = headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|entry| {
            if name == "x-forwarded-for" {
                return parse(entry);
            }
            let value = entry.split(';').find_map(|pair| {
                let (key, value) = pair.trim().split_once('=')?;
                key.trim()
                    .eq_ignore_ascii_case("for")
                    .then(|| value.trim().trim_matches('"'))
            })?;
            parse(value.trim_matches(['[', ']'])).or_else(|| {
                value
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| addr.ip().to_canonical())
            })
        });
    let mut leftmost = None;
    for ip in chain.rev() {
        if !trusted(&ip) {
            return ip;
        }
        leftmost = Some(ip);
    }
    leftmost
        .or_else(|| parse(headers.get("x-real-ip")?.to_str().ok()?))
        .unwrap_or(peer)
}

#[derive(Clone, Copy)]
pub(super) struct Tls(pub bool);

#[derive(Serialize)]
struct Authenticated<'a, S> {
    #[serde(flatten)]
    session: &'a S,
    public_grpc: Option<String>,
    ca_pem: Option<&'a String>,
}

impl Tls {
    fn authenticated<'a, S>(
        self,
        c: &'a Center,
        tenant: &str,
        session: &'a S,
    ) -> Result<Json<Authenticated<'a, S>>> {
        Ok(Json(Authenticated {
            session,
            public_grpc: c.tenant_settings(tenant)?.grpc_address(),
            ca_pem: self.0.then_some(&c.ca.ca_pem),
        }))
    }

    fn cookie(self, token: &str, seconds: i64) -> String {
        let secure = match self.0 {
            true => "; Secure",
            false => "",
        };
        format!(
            "meshtern_session={token}; Path=/api/v1; HttpOnly; SameSite=Strict; Max-Age={seconds}{secure}"
        )
    }

    async fn signed_in(self, c: &Center, session: auth::Session) -> Result<Response> {
        if c.redis.is_some() {
            let _ = session_summary(c, &session.token, false).await;
        }
        let seconds = (session.expires - now() + 999) / 1000;
        let cookie = self.cookie(&session.token, seconds);
        let body = self.authenticated(c, &session.actor.tenant, &session)?;
        Ok(([(header::SET_COOKIE, cookie)], body).into_response())
    }
}

pub(super) async fn source(
    State(c): State<Center>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(params): Path<std::collections::BTreeMap<String, String>>,
    tls: Option<Extension<Tls>>,
    mut request: Request,
    next: Next,
) -> Result<Response> {
    let (ip, secure) = {
        let runtime = c.runtime()?;
        let proxies = match params.get("t") {
            Some(tenant) => runtime.get(tenant).map(|s| &s.trusted_proxies),
            None if runtime.len() == 1 => {
                Some(&runtime.first_key_value().unwrap().1.trusted_proxies)
            }
            None => None,
        }
        .unwrap_or(&c.trusted_proxies);
        let forwarded = request
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"https"))
            && proxies
                .iter()
                .any(|net| net.contains(&peer.ip().to_canonical()));
        (
            client_ip(peer.ip(), request.headers(), proxies),
            matches!(tls, Some(Extension(Tls(true)))) || forwarded,
        )
    };
    request.extensions_mut().insert(ip);
    request.extensions_mut().insert(Tls(secure));
    Ok(AUDIT_IP.scope(ip, next.run(request)).await)
}

pub(super) async fn limit_public(
    State(c): State<Center>,
    Extension(ip): Extension<IpAddr>,
    request: Request,
    next: Next,
) -> Result<Response> {
    c.limits
        .source
        .take_shared(ip, c.redis.as_deref(), "source", ip)
        .await?;
    c.limits
        .public
        .take_shared((), c.redis.as_deref(), "public", "all")
        .await?;
    Ok(next.run(request).await)
}

pub(super) async fn captcha(State(c): State<Center>) -> impl axum::response::IntoResponse {
    let image = c.issue_captcha().await;
    ([(header::CACHE_CONTROL, "no-store")], Json(image))
}

pub(super) async fn bootstrap_status(
    State(c): State<Center>,
    Extension(ip): Extension<IpAddr>,
) -> Reply {
    let (org, initialized) = c.store.read(|db| {
        let org = auth::single_organization(db)?;
        let initialized = org.is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM tenant)", [], |row| row.get(0))?;
        Ok((org, initialized))
    })?;
    let settings = org
        .as_ref()
        .map(|o| c.tenant_settings(&o.tenant))
        .transpose()?;
    let captcha_required = org
        .as_ref()
        .zip(settings.as_ref())
        .is_some_and(|(org, settings)| {
            c.captcha
                .lock()
                .required(settings, &format!("{}/{ip}", org.tenant))
        });
    let oidc_enabled = org.as_ref().is_some_and(|org| !org.suspended && org.oidc)
        && settings.as_ref().is_some_and(|s| s.oidc_enabled);
    let endpoints = settings.as_ref().map(|s| s.endpoints()).unwrap_or_default();
    Ok(Json(json!({
        "initialized": initialized,
        "public_url": endpoints["public_url"],
        "suspended": org.as_ref().is_some_and(|org| org.suspended),
        "organization": org.as_ref().map(|org| &org.name),
        "tenant": org.as_ref().map(|org| &org.tenant),
        "oidc": oidc_enabled,
        "oidc_enabled": oidc_enabled,
        "captcha_mode": settings.as_ref().map_or("on_failure", |s| s.captcha_mode.as_str()),
        "captcha_required": captcha_required,
        "captcha_url": crate::infra::captcha::URL,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Setup {
    setup_token: String,
    organization: String,
    login: String,
    password: String,
    totp: Option<String>,
}

pub(super) async fn bootstrap_init(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
    Json(input): Json<Setup>,
) -> Result<(StatusCode, Response)> {
    let hash = digest(input.setup_token.trim());
    if !bool::from(c.ca.operator_hash.as_bytes().ct_eq(hash.as_bytes())) {
        return Err(INVALID_SETUP_TOKEN);
    }
    let tenant = auth::TenantInput {
        name: input.organization,
        login: input.login,
        password: input.password,
    };
    let store = c.store.clone();
    let session = super::spawn_blocking(move || auth::setup(&store, tenant, input.totp))
        .await
        .map_err(|_| UNAVAILABLE)??;
    c.settings.write().take();
    Ok((StatusCode::CREATED, tls.signed_in(&c, session).await?))
}

fn failure_keys(tenant: &str, ip: IpAddr, login: &str) -> Result<[String; 2]> {
    Ok([
        format!("{tenant}/{ip}"),
        digest(serde_json::to_vec(&(tenant, login))?),
    ])
}

pub(super) async fn login(
    State(c): State<Center>,
    Extension(ip): Extension<IpAddr>,
    Extension(tls): Extension<Tls>,
    Json(mut input): Json<auth::Login>,
) -> Result<Response> {
    let tenant = auth::resolve_tenant(&c.store, input.tenant.take())?;
    let settings = c.runtime()?.get(&tenant).cloned().ok_or(UNAUTHENTICATED)?;
    password_login(&c, &tenant, ip, tls, input, &settings)
        .await
        .inspect_err(|e| record_denial(&c, &tenant, ip, e.0))
}

fn record_denial(c: &Center, tenant: &str, ip: IpAddr, code: StatusCode) {
    if !matches!(
        code,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
    ) {
        return;
    }
    c.auth_denied
        .lock()
        .entry(tenant.into())
        .or_default()
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if code == RATE_LIMITED.0 {
        c.webhooks.failed_burst(tenant, &ip.to_string());
    }
}

async fn password_login(
    c: &Center,
    tenant: &str,
    ip: IpAddr,
    tls: Tls,
    input: auth::Login,
    settings: &crate::domain::settings::Settings,
) -> Result<Response> {
    let source_ip = ip.to_string();
    if settings.captcha_mode == "always" {
        let verified = c
            .verify_captcha(input.captcha_id.as_deref(), input.captcha_answer.as_deref())
            .await;
        // Keep burst alerts for repeated challenges without blocking a solved CAPTCHA.
        let budget = c
            .limits
            .take_captcha(tenant, ip, settings.login_rate_per_min, c.redis.as_deref())
            .await;
        if let Err(error) = verified {
            budget?;
            return Err(error);
        }
    }
    if let Err(err) = c
        .limits
        .take_login(tenant, ip, settings.login_rate_per_min, c.redis.as_deref())
        .await
    {
        if c.limits
            .login_lockout_audit
            .take((tenant.to_owned(), ip))
            .is_ok()
        {
            auth::record_login_lockout(&c.store, tenant, &source_ip)?;
        }
        return Err(err);
    }
    let keys = failure_keys(tenant, ip, &input.login)?;
    if settings.captcha_mode == "on_failure"
        && (input.captcha_id.is_some()
            || keys
                .iter()
                .any(|key| c.captcha.lock().required(settings, key)))
    {
        c.verify_captcha(input.captcha_id.as_deref(), input.captcha_answer.as_deref())
            .await?;
    }
    let permit = c
        .limits
        .passwords
        .clone()
        .try_acquire_owned()
        .map_err(|_| RATE_LIMITED)?;
    let store = c.store.clone();
    let tenant = tenant.to_owned();
    let result = super::spawn_blocking(move || {
        let _permit = permit;
        auth::login_from(&store, &tenant, input, &source_ip)
    })
    .await
    .map_err(|_| UNAVAILABLE)?;
    if settings.captcha_mode == "on_failure" {
        match &result {
            Ok(LoginResponse::SignedIn(_)) => c.captcha.lock().record(keys, true),
            Err(err) if err.0 == StatusCode::UNAUTHORIZED => c.captcha.lock().record(keys, false),
            _ => {}
        }
    }
    let response = result?;
    Ok(match response {
        LoginResponse::SignedIn(session) => tls.signed_in(c, *session).await?,
        LoginResponse::Challenge { ref mfa_token, .. } => {
            if let Some(redis) = &c.redis {
                cache_mfa(c, redis, mfa_token).await;
            }
            Json(response).into_response()
        }
    })
}

#[derive(Deserialize)]
pub(super) struct Mfa {
    mfa_token: String,
    code: String,
}

pub(super) async fn login_mfa(
    State(c): State<Center>,
    Extension(ip): Extension<IpAddr>,
    Extension(tls): Extension<Tls>,
    Json(input): Json<Mfa>,
) -> Result<Response> {
    c.limits
        .mfa
        .take_shared(ip, c.redis.as_deref(), "mfa", ip)
        .await?;
    let (tenant, owner, login) = consume_mfa(&c, &input.mfa_token).await?;
    let result = auth::finish_mfa_from(&c.store, &tenant, &owner, &input.code, &ip.to_string())
        .inspect_err(|e| record_denial(&c, &tenant, ip, e.0));
    if c.tenant_settings(&tenant)?.captcha_mode == "on_failure" {
        c.captcha
            .lock()
            .record(failure_keys(&tenant, ip, &login)?, result.is_ok());
    }
    tls.signed_in(&c, result?).await
}

async fn cache_mfa(c: &Center, redis: &Redis, token: &str) {
    let id = digest(token);
    let row = c.store.read(|db| {
        Ok(db.query_row(
            "SELECT json_array(m.tenant,m.account,a.login),m.expires FROM mfa_challenge m
             JOIN account a ON a.tenant=m.tenant AND a.id=m.account WHERE m.id=?",
            [&id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )?)
    });
    if let Ok((value, expires)) = row {
        let _ = redis
            .set_ex(&format!("meshtern:mfa:{id}"), &value, ttl(expires))
            .await;
    }
}

async fn consume_mfa(c: &Center, token: &str) -> Result<(String, String, String)> {
    let Some(redis) = &c.redis else {
        return auth::consume_mfa(&c.store, token);
    };
    let id = digest(token);
    // SQLite commits consumption even if Redis lost a GETDEL reply or
    // another center consumed the same token while disconnected.
    if let Ok(Some(value)) = redis.get_del(&format!("meshtern:mfa:{id}")).await
        && let Ok((tenant, owner, login)) = serde_json::from_str::<(String, String, String)>(&value)
        && c.store.write(|db| {
            Ok(db.execute(
                "DELETE FROM mfa_challenge WHERE id=? AND tenant=? AND account=? AND expires>?
                 AND EXISTS(SELECT 1 FROM account a WHERE a.tenant=mfa_challenge.tenant
                    AND a.id=mfa_challenge.account AND a.login=?)",
                params![id, tenant, owner, now(), login],
            )? == 1)
        })?
    {
        return Ok((tenant, owner, login));
    }
    auth::consume_mfa(&c.store, token)
}

fn ttl(expires: i64) -> u64 {
    ((expires - now()).max(0) as u64).div_ceil(1000)
}

#[derive(Serialize, Deserialize)]
struct SessionSummary {
    tenant: String,
    organization: String,
    expires: i64,
}

async fn session_summary(c: &Center, token: &str, read_cache: bool) -> Result<SessionSummary> {
    let load = |db: &rusqlite::Connection| {
        let (actor, organization, expires) = auth::authenticated_session(db, token, None)?;
        Ok(SessionSummary {
            tenant: actor.tenant,
            organization,
            expires,
        })
    };
    let Some(redis) = &c.redis else {
        return c.store.read(load);
    };
    let hash = digest(token);
    let key = format!("meshtern:session:{hash}");
    let cached = match read_cache {
        true => redis
            .get(&key)
            .await
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str::<(String, SessionSummary)>(&s).ok()),
        false => None,
    };
    // A policy, role or settings change rotates the authority fence. Logout
    // and expiry do not, so a hit must still match a live SQLite session.
    let (summary, version) = c.store.read(|db| {
        let fence: String = db.prepare_cached("SELECT fence FROM authority WHERE singleton=1")?
            .query_row([], |r| r.get(0))?;
        let version = digest(format!("{hash}:{fence}"));
        let at = now();
        if let Some((cached_version, summary)) = cached
            && version == cached_version
            && db.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM session s JOIN account a ON a.tenant=s.tenant AND a.id=s.account
                 JOIN tenant t ON t.id=s.tenant WHERE s.digest=? AND s.tenant=? AND t.name=?
                 AND s.expires=? AND s.expires>?5 AND t.status='active' AND a.active=1
                 AND (a.expires IS NULL OR a.expires>?5))"
            )?.query_row(
                params![hash, summary.tenant, summary.organization, summary.expires, at],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok((summary, None));
        }
        Ok((load(db)?, Some(version)))
    })?;
    if let Some(version) = version {
        let value = json!([version, summary]).to_string();
        let _ = redis.set_ex(&key, &value, ttl(summary.expires)).await;
    }
    Ok(summary)
}

pub(super) async fn current(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
    h: HeaderMap,
) -> Result<Response> {
    let summary = session_summary(&c, session_token(&h)?, true)
        .await
        .map_err(|err| match err.0 {
            StatusCode::NOT_FOUND => UNAUTHENTICATED,
            _ => err,
        })?;
    let body = tls.authenticated(&c, &summary.tenant, &summary)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], body).into_response())
}

pub(super) async fn logout(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
    h: HeaderMap,
) -> Result<Response> {
    let hash = digest(session_token(&h)?);
    c.store.write(|db| {
        db.execute("DELETE FROM session WHERE digest=?", [&hash])?;
        Ok(())
    })?;
    if let Some(redis) = &c.redis {
        let _ = redis.del(&format!("meshtern:session:{hash}")).await;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, tls.cookie("", 0))],
    )
        .into_response())
}

#[derive(Deserialize)]
pub(super) struct TenantId {
    tenant: Option<String>,
}

pub(super) async fn begin_oidc(State(c): State<Center>, Json(input): Json<TenantId>) -> Reply {
    let tenant = auth::resolve_tenant(&c.store, input.tenant)?;
    Ok(Json(
        json!({"url":oidc::start(&c.store,&tenant)?, "tenant": tenant}),
    ))
}

pub(super) async fn finish_oidc(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<oidc::Authorization>,
) -> Result<Response> {
    let settings = c
        .tenant_settings(&input.tenant)
        .map_err(|_| UNAUTHENTICATED)?;
    let ip = client_ip(peer.ip(), &headers, &settings.trusted_proxies);
    let session = AUDIT_IP
        .scope(
            ip,
            oidc::complete(&c.store, input, |tenant| c.online(tenant, now())),
        )
        .await?;
    tls.signed_in(&c, session).await
}
