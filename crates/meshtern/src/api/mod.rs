mod admin;
mod batch;
mod devices;
mod inventory;
mod operations;
mod self_service;
mod sessions;
mod settings;
mod webhooks;
mod wireguard;

use crate::{
    auth::{self, Actor, Role},
    control::Center,
    error::{DENIED, Fault, INVALID_PLATFORM_TOKEN, MISSING, Result, UNAUTHENTICATED, invalid},
    rbac, satellites,
    store::{AUDIT_IP, audit, digest, json_column, now},
};
use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, State},
    http::{HeaderMap, StatusCode, request::Parts},
    middleware::from_fn_with_state,
    routing::{delete, get, post, put},
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr};
use subtle::ConstantTimeEq;

pub(crate) type Reply = Result<Json<Value>>;
pub(crate) type Created = Result<(StatusCode, Json<Value>)>;

// Blocking tasks do not inherit the request's task-local audit context.
fn spawn_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let ip = AUDIT_IP.get();
    tokio::task::spawn_blocking(move || AUDIT_IP.sync_scope(ip, work))
}

pub async fn listen(
    center: Center,
    home: std::path::PathBuf,
    listener: tokio::net::TcpListener,
    web: Option<std::path::PathBuf>,
    plain_http: bool,
) -> anyhow::Result<()> {
    use axum_server::tls_rustls::{RustlsConfig, from_tcp_rustls};
    let mut reload = center.tls_reload.subscribe();
    let service = router(center.clone())
        .merge(console(web.as_deref())?)
        .layer(axum::Extension(sessions::Tls(!plain_http)))
        .into_make_service_with_connect_info::<SocketAddr>();
    if plain_http {
        axum::serve(listener, service).await?;
        return Ok(());
    }
    // Startup may coincide with the first automatic renewal.
    let read_pair = || {
        center.store.read(|_| {
            let read =
                |name: &str| std::fs::read(home.join(name)).map_err(|_| crate::error::UNAVAILABLE);
            Ok((read("server.pem")?, read("server.key")?))
        })
    };
    let (cert, key) = read_pair()?;
    let config = RustlsConfig::from_pem(cert, key).await?;
    let server = from_tcp_rustls(listener.into_std()?, config.clone())?.serve(service);
    let refresh = async {
        while reload.changed().await.is_ok() {
            let (cert, key) = match read_pair() {
                Ok(pair) => pair,
                Err(error) => {
                    eprintln!("HTTPS certificate read failed: {error}");
                    continue;
                }
            };
            if let Err(error) = config.reload_from_pem(cert, key).await {
                eprintln!("HTTPS certificate reload failed: {error}");
            }
        }
    };
    tokio::select! {
        result = server => Ok(result?),
        _ = refresh => unreachable!(),
    }
}

fn console(directory: Option<&std::path::Path>) -> anyhow::Result<Router> {
    use axum::{body::Bytes, http::header};
    let mut routes = Router::new();
    macro_rules! asset {
        ($file:literal) => {
            match directory {
                Some(dir) => Bytes::from(std::fs::read(dir.join($file))?),
                #[cfg(feature = "console")]
                None => Bytes::from_static(include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../apps/web/dist/",
                    $file
                ))),
                #[cfg(not(feature = "console"))]
                None => return Ok(routes),
            }
        };
    }
    let mut assets = vec![
        (
            &["/", "/oidc/callback"][..],
            "text/html; charset=utf-8",
            asset!("index.html"),
        ),
        (
            &["/console.js"][..],
            "text/javascript; charset=utf-8",
            asset!("console.js"),
        ),
        (
            &["/console.css"][..],
            "text/css; charset=utf-8",
            asset!("console.css"),
        ),
        (&["/team.png"][..], "image/png", asset!("team.png")),
        (&["/tern.svg"][..], "image/svg+xml", asset!("tern.svg")),
    ];
    if directory.is_none_or(|dir| dir.join("apple-touch-icon.png").is_file()) {
        assets.push((
            &["/apple-touch-icon.png"],
            "image/png",
            asset!("apple-touch-icon.png"),
        ));
    }
    for (paths, content_type, data) in assets {
        let handler = get(move || async move {
            (
                [
                    (header::CONTENT_TYPE, content_type),
                    (header::CACHE_CONTROL, "no-cache"),
                    (header::REFERRER_POLICY, "no-referrer"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (
                        header::CONTENT_SECURITY_POLICY,
                        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'; img-src 'self' data:",
                    ),
                ],
                data,
            )
        });
        for path in paths {
            routes = routes.route(path, handler.clone());
        }
    }
    Ok(routes)
}

fn session_token(h: &HeaderMap) -> Result<&str> {
    crate::infra::bearer(h)
        .or_else(|| {
            h.get_all(axum::http::header::COOKIE)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|cookies| cookies.split(';'))
                .find_map(|pair| pair.trim().strip_prefix("meshtern_session="))
        })
        .ok_or(UNAUTHENTICATED)
}

fn platform(c: &Center, h: &HeaderMap) -> Result<String> {
    if h.contains_key("x-meshtern-delegation") {
        return Err(DENIED);
    }
    operator_token(c, h)
}

fn operator_token(c: &Center, h: &HeaderMap) -> Result<String> {
    let token = crate::infra::bearer(h).ok_or(INVALID_PLATFORM_TOKEN)?;
    let hash = digest(token);
    if bool::from(c.ca.operator_hash.as_bytes().ct_eq(hash.as_bytes())) {
        return Ok(hash);
    }
    let signed_in = c.store.read(|db| {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM session WHERE digest=? AND expires>?)",
            params![hash, now()],
            |row| row.get::<_, bool>(0),
        )?)
    })?;
    if signed_in {
        return Err(DENIED);
    }
    Err(INVALID_PLATFORM_TOKEN)
}

fn idem(h: &HeaderMap) -> Result<&str> {
    h.get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .ok_or(invalid("IDEMPOTENCY_KEY_REQUIRED"))
}

pub(crate) struct Tenant(pub(crate) Actor);

impl FromRequestParts<Center> for Tenant {
    type Rejection = Fault;
    async fn from_request_parts(parts: &mut Parts, c: &Center) -> Result<Self> {
        let Path(params) = Path::<BTreeMap<String, String>>::from_request_parts(parts, c)
            .await
            .map_err(|_| MISSING)?;
        let t = params.get("t").ok_or(MISSING)?;
        let h = &parts.headers;
        if let Some(grant) = h.get("x-meshtern-delegation") {
            let operator = operator_token(c, h)?;
            let key = grant.to_str().map_err(|_| DENIED)?;
            return c.store.write(|db|{
                let scopes=db.query_row("SELECT scopes FROM delegation d JOIN tenant t ON t.id=d.tenant
                    WHERE d.tenant=? AND d.id=? AND operator=? AND expires>? AND revoked=0 AND t.status='active'",
                    params![t,key,operator,now()],|r|json_column(r,0))?;
                let path = parts.uri.path();
                if parts.method != axum::http::Method::GET || !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM audit WHERE tenant=? AND actor=? AND action='delegation.used' AND object=?)",
                    params![t,key,path], |r| r.get::<_,bool>(0)
                )? {
                    audit(db,t,key,"delegation.used",path)?;
                }
                Ok(Tenant(Actor{tenant:t.clone(),id:key.into(),login:"Support".into(),role:Role::Support,groups:vec![],scope:scopes,role_id:"support".into(),permissions:vec![],resource_scopes:Default::default()}))
            });
        }
        c.store
            .read(|db| auth::authenticate(db, session_token(h)?, t).map(Tenant))
    }
}

#[derive(Deserialize)]
struct Status {
    status: String,
}

pub(crate) fn rows(db: &Connection, tenant: &str, sql: &str) -> Result<Vec<Value>> {
    Ok(db
        .prepare_cached(sql)?
        .query_map([tenant], |r| json_column(r, 0))?
        .collect::<rusqlite::Result<_>>()?)
}

async fn health(State(c): State<Center>) -> Reply {
    c.store.read(|_| {
        Ok(Json(
            json!({"ready":true,"version":env!("CARGO_PKG_VERSION")}),
        ))
    })
}

pub fn router(c: Center) -> Router {
    c.webhooks.start(&c.store);
    let tenant = Router::new()
        .route("/webhooks", get(webhooks::list).post(webhooks::create))
        .route(
            "/webhooks/{id}",
            put(webhooks::update).delete(webhooks::delete),
        )
        .route("/webhooks/{id}/test", post(webhooks::test))
        .route("/settings/metrics", get(settings::metrics_config))
        .route(
            "/settings/metrics/token",
            post(settings::rotate_metrics).delete(settings::revoke_metrics),
        )
        .route("/roles", get(rbac::list).post(rbac::create))
        .route("/roles/{id}", put(rbac::update).delete(rbac::delete_role))
        .route("/roles/{id}/clone", post(rbac::clone_role))
        .route(
            "/token-profiles",
            get(rbac::list_profiles).post(rbac::create_profile),
        )
        .route("/token-profiles/{id}", delete(rbac::delete_profile))
        .route("/satellites", get(satellites::list))
        .route("/satellites/{id}", put(satellites::update))
        .route("/satellites/{id}/promote", post(satellites::promote))
        .route("/satellites/{id}/demote", delete(satellites::demote))
        .route("/satellites/deploy-plan", post(satellites::deploy))
        .route("/me", get(inventory::me))
        .route("/me/profile", get(self_service::profile))
        .route("/me/password", put(self_service::password))
        .route("/me/totp/setup", post(self_service::setup))
        .route(
            "/me/totp",
            put(self_service::enable).delete(self_service::disable),
        )
        .route("/me/sessions", delete(self_service::revoke))
        .route("/inventory", get(inventory::inventory))
        .route("/telemetry", get(inventory::telemetry))
        .route("/settings", get(settings::get).put(settings::put))
        .route("/settings/certificates", get(settings::certificates))
        .route(
            "/settings/certificates/server/reissue",
            post(settings::reissue),
        )
        .route("/settings/ca.pem", get(settings::ca))
        .route("/settings/backup", post(settings::backup))
        .route("/audit", get(admin::audit_log))
        .route("/audit/export", get(admin::export_audit))
        .route("/enrollment-keys", post(devices::key))
        .route("/enrollment-keys/{id}", delete(devices::disable_key))
        .route("/enrollments/{e}/approve", post(devices::approve))
        .route("/enrollments/{e}", delete(devices::reject))
        .route("/provider", put(admin::provider))
        .route("/accounts/batch", post(batch::accounts))
        .route("/wireguard/peers", post(wireguard::create))
        .route(
            "/devices/{d}/wireguard",
            get(wireguard::get).delete(wireguard::revoke),
        )
        .route("/devices/{d}/wireguard/rotate", post(wireguard::rotate))
        .route("/devices/batch", post(batch::devices))
        .route("/networks/batch", post(batch::networks))
        .route("/resources/batch", post(batch::resources))
        .route("/accounts", post(admin::user))
        .route("/accounts/{u}", put(admin::update_user))
        .route("/groups/{g}", put(admin::group))
        .route("/networks", post(devices::network))
        .route("/networks/{n}", put(devices::rename_network))
        .route("/networks/{n}/pools", post(devices::pool))
        .route(
            "/networks/{n}/members/{d}",
            put(devices::join).delete(devices::leave),
        )
        .route("/networks/{n}/migrate", post(devices::migrate))
        .route("/devices/{d}", put(devices::rename_device))
        .route("/devices/{d}/posture", put(devices::posture))
        .route("/devices/{d}/diagnostics", get(devices::diagnostics))
        .route("/devices/{d}/status", put(devices::set_status))
        .route("/devices/{d}/rotate", post(devices::rotate))
        .route("/devices/{d}/revoke", post(devices::revoke))
        .route("/policy/preview", post(operations::preview))
        .route("/policy/changes", post(operations::submit))
        .route("/access/explain", get(operations::explain))
        .route("/operations", get(operations::recent))
        .route("/operations/{op}", get(operations::progress))
        .route("/delegations", post(admin::delegate))
        .route("/delegations/{k}", delete(admin::undelegate));
    let public = Router::new()
        .route("/bootstrap/status", get(sessions::bootstrap_status))
        .route("/bootstrap/init", post(sessions::bootstrap_init))
        .route("/login", post(sessions::login))
        .route("/login/mfa", post(sessions::login_mfa))
        .route("/captcha", get(sessions::captcha))
        .route("/oidc/start", post(sessions::begin_oidc))
        .route("/oidc/complete", post(sessions::finish_oidc))
        .route("/challenge", post(devices::challenge))
        .route("/enroll", post(devices::enroll))
        .route_layer(from_fn_with_state(c.clone(), sessions::limit_public))
        .route("/logout", post(sessions::logout));
    let v1 = Router::new()
        .merge(public)
        .route("/tenants", get(admin::tenants).post(admin::create))
        .route("/tenants/{t}", delete(admin::delete_tenant))
        .route("/tenants/{t}/status", put(admin::tenant_status))
        .route("/session", get(sessions::current))
        .nest("/tenants/{t}", tenant)
        .route_layer(from_fn_with_state(c.clone(), sessions::source))
        .route("/health", get(health))
        .layer(axum::middleware::map_response(
            |mut response: axum::response::Response| async move {
                response.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        ));
    Router::new()
        .route("/metrics", get(settings::metrics))
        .nest("/api/v1", v1)
        .with_state(c)
}
