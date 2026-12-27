use super::{Created, Reply, bearer};
use crate::{
    auth::{self, LoginResponse},
    control::Center,
    error::{INVALID_SETUP_TOKEN, RATE_LIMITED, Result, UNAUTHENTICATED, UNAVAILABLE},
    infra::captcha::Image,
    oidc,
    store::digest,
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::Response,
};
use serde::Deserialize;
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
    let chain = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(parse);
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

pub(super) async fn limit_public(
    State(c): State<Center>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Result<Response> {
    let ip = {
        let runtime = c.runtime()?;
        let proxies = match runtime.len() {
            1 => &runtime.first_key_value().unwrap().1.trusted_proxies,
            _ => &c.trusted_proxies,
        };
        client_ip(peer.ip(), request.headers(), proxies)
    };
    c.limits.source.take(ip)?;
    c.limits.public.take(())?;
    request.extensions_mut().insert(ip);
    Ok(next.run(request).await)
}

pub(super) async fn captcha(State(c): State<Center>) -> impl axum::response::IntoResponse {
    let image: Image = c.captcha.lock().issue();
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
    Ok(Json(json!({
        "initialized": initialized,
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

pub(super) async fn bootstrap_init(State(c): State<Center>, Json(input): Json<Setup>) -> Created {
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
    let session = tokio::task::spawn_blocking(move || auth::setup(&store, tenant, input.totp))
        .await
        .map_err(|_| UNAVAILABLE)??;
    c.settings.write().take();
    Ok((StatusCode::CREATED, Json(json!(session))))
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
    Json(mut input): Json<auth::Login>,
) -> Reply {
    let tenant = auth::resolve_tenant(&c.store, input.tenant.take())?;
    let settings = c.runtime()?.get(&tenant).cloned().ok_or(UNAUTHENTICATED)?;
    c.limits.take_login(&tenant, settings.login_rate_per_min)?;
    let keys = failure_keys(&tenant, ip, &input.login)?;
    if settings.captcha_mode != "off" {
        let mut captcha = c.captcha.lock();
        if input.captcha_id.is_some() || keys.iter().any(|key| captcha.required(&settings, key)) {
            captcha.verify(input.captcha_id.as_deref(), input.captcha_answer.as_deref())?;
        }
    }
    let permit = c
        .limits
        .passwords
        .clone()
        .try_acquire_owned()
        .map_err(|_| RATE_LIMITED)?;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth::login(&c.store, &tenant, input)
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
    Ok(Json(json!(result?)))
}

#[derive(Deserialize)]
pub(super) struct Mfa {
    mfa_token: String,
    code: String,
}

pub(super) async fn login_mfa(
    State(c): State<Center>,
    Extension(ip): Extension<IpAddr>,
    Json(input): Json<Mfa>,
) -> Reply {
    c.limits.mfa.take(ip)?;
    let (tenant, owner, login) = auth::consume_mfa(&c.store, &input.mfa_token)?;
    let result = auth::finish_mfa(&c.store, &tenant, &owner, &input.code);
    if c.tenant_settings(&tenant)?.captcha_mode == "on_failure" {
        c.captcha
            .lock()
            .record(failure_keys(&tenant, ip, &login)?, result.is_ok());
    }
    Ok(Json(json!(result?)))
}

pub(super) async fn logout(State(c): State<Center>, h: HeaderMap) -> Result<StatusCode> {
    c.store.write(|db| {
        db.execute("DELETE FROM session WHERE digest=?", [digest(bearer(&h)?)])?;
        Ok(StatusCode::NO_CONTENT)
    })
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
    Json(input): Json<oidc::Authorization>,
) -> Reply {
    Ok(Json(json!(oidc::complete(&c.store, input).await?)))
}
