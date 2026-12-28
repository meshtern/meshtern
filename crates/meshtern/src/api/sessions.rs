use super::{Reply, session_token};
use crate::{
    auth::{self, LoginResponse},
    control::Center,
    error::{INVALID_SETUP_TOKEN, RATE_LIMITED, Result, UNAUTHENTICATED, UNAVAILABLE},
    infra::captcha::Image,
    oidc,
    store::{digest, now},
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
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

#[derive(Clone, Copy)]
pub(super) struct Tls(pub bool);

impl Tls {
    fn cookie(self, token: &str, seconds: i64) -> String {
        let secure = match self.0 {
            true => "; Secure",
            false => "",
        };
        format!(
            "meshtern_session={token}; Path=/api/v1; HttpOnly; SameSite=Strict; Max-Age={seconds}{secure}"
        )
    }

    fn signed_in(self, session: auth::Session) -> Response {
        let seconds = (session.expires - now() + 999) / 1000;
        let cookie = self.cookie(&session.token, seconds);
        ([(header::SET_COOKIE, cookie)], Json(session)).into_response()
    }
}

pub(super) async fn source(
    State(c): State<Center>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    tls: Option<Extension<Tls>>,
    mut request: Request,
    next: Next,
) -> Result<Response> {
    let (ip, secure) = {
        let runtime = c.runtime()?;
        let proxies = match runtime.len() {
            1 => &runtime.first_key_value().unwrap().1.trusted_proxies,
            _ => &c.trusted_proxies,
        };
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
    Ok(next.run(request).await)
}

pub(super) async fn limit_public(
    State(c): State<Center>,
    Extension(ip): Extension<IpAddr>,
    request: Request,
    next: Next,
) -> Result<Response> {
    c.limits.source.take(ip)?;
    c.limits.public.take(())?;
    Ok(next.run(request).await)
}

pub(super) async fn captcha(State(c): State<Center>) -> impl axum::response::IntoResponse {
    let image: Image = c.captcha.lock().issue();
    ([(header::CACHE_CONTROL, "no-store")], Json(image))
}

pub(super) async fn bootstrap_status(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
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
        "public_grpc": endpoints["public_grpc"],
        "ca_pem": (initialized && tls.0).then_some(&c.ca.ca_pem),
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
    let session = tokio::task::spawn_blocking(move || auth::setup(&store, tenant, input.totp))
        .await
        .map_err(|_| UNAVAILABLE)??;
    c.settings.write().take();
    Ok((StatusCode::CREATED, tls.signed_in(session)))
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
    Ok(match result? {
        LoginResponse::SignedIn(session) => tls.signed_in(*session),
        challenge => Json(challenge).into_response(),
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
    c.limits.mfa.take(ip)?;
    let (tenant, owner, login) = auth::consume_mfa(&c.store, &input.mfa_token)?;
    let result = auth::finish_mfa(&c.store, &tenant, &owner, &input.code);
    if c.tenant_settings(&tenant)?.captcha_mode == "on_failure" {
        c.captcha
            .lock()
            .record(failure_keys(&tenant, ip, &login)?, result.is_ok());
    }
    Ok(tls.signed_in(result?))
}

pub(super) async fn current(State(c): State<Center>, h: HeaderMap) -> Result<Response> {
    let token = session_token(&h)?;
    let (actor, organization, expires) = c
        .store
        .read(|db| auth::authenticated_session(db, token, None))
        .map_err(|err| match err.0 {
            StatusCode::NOT_FOUND => UNAUTHENTICATED,
            _ => err,
        })?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "tenant": actor.tenant, "organization": organization, "expires": expires
        })),
    )
        .into_response())
}

pub(super) async fn logout(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
    h: HeaderMap,
) -> Result<Response> {
    c.store.write(|db| {
        db.execute(
            "DELETE FROM session WHERE digest=?",
            [digest(session_token(&h)?)],
        )?;
        Ok(())
    })?;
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
    Json(input): Json<oidc::Authorization>,
) -> Result<Response> {
    let session = oidc::complete(&c.store, input, |tenant| c.online(tenant, now())).await?;
    Ok(tls.signed_in(session))
}
