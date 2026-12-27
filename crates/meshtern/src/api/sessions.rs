use super::{Created, Reply, bearer};
use crate::{
    auth,
    control::Center,
    error::{INVALID_SETUP_TOKEN, RATE_LIMITED, Result, UNAVAILABLE},
    oidc,
    store::digest,
};
use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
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
    request: Request,
    next: Next,
) -> Result<Response> {
    c.limits
        .source
        .take(client_ip(peer.ip(), request.headers(), &c.trusted_proxies))?;
    c.limits.public.take(())?;
    Ok(next.run(request).await)
}

pub(super) async fn bootstrap_status(State(c): State<Center>) -> Reply {
    let (org, initialized) = c.store.read(|db| {
        let org = auth::single_organization(db)?;
        let initialized = org.is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM tenant)", [], |row| row.get(0))?;
        Ok((org, initialized))
    })?;
    Ok(Json(json!({
        "initialized": initialized,
        "suspended": org.as_ref().is_some_and(|org| org.suspended),
        "organization": org.as_ref().map(|org| &org.name),
        "tenant": org.as_ref().map(|org| &org.tenant),
        "oidc": org.is_some_and(|org| !org.suspended && org.oidc),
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
    let session = tokio::task::spawn_blocking(move || auth::setup(&c.store, tenant, input.totp))
        .await
        .map_err(|_| UNAVAILABLE)??;
    Ok((StatusCode::CREATED, Json(json!(session))))
}

pub(super) async fn login(State(c): State<Center>, Json(mut input): Json<auth::Login>) -> Reply {
    let tenant = auth::resolve_tenant(&c.store, input.tenant.take())?;
    c.limits
        .login
        .take(digest(serde_json::to_vec(&(&tenant, &input.login))?))?;
    let permit = c
        .limits
        .passwords
        .clone()
        .try_acquire_owned()
        .map_err(|_| RATE_LIMITED)?;
    let s = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth::login(&c.store, &tenant, input)
    })
    .await
    .map_err(|_| UNAVAILABLE)??;
    Ok(Json(json!(s)))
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
