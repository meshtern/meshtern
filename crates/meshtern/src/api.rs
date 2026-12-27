use crate::{
    auth::{self, Actor, Group, Role},
    changes::{self, Batch, Mutation},
    control::Center,
    enroll::{self, KeyInput},
    error::{
        DENIED, Fault, INVALID_PLATFORM_TOKEN, INVALID_SETUP_TOKEN, MISSING, RATE_LIMITED, Result,
        UNAUTHENTICATED, UNAVAILABLE, invalid,
    },
    identity::Proof,
    network::{self, NetworkInput, PoolInput},
    oidc::{self, Provider},
    policy::{Policy, Protocol, Transport},
    rbac, satellites,
    store::{advance, audit, changed, digest, id, json_column, now},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State},
    http::{HeaderMap, StatusCode, request::Parts},
    middleware::{Next, from_fn_with_state},
    response::Response,
    routing::{delete, get, post, put},
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use subtle::ConstantTimeEq;

pub(crate) type Reply = Result<Json<Value>>;
pub(crate) type Created = Result<(StatusCode, Json<Value>)>;

pub async fn listen(
    center: Center,
    home: std::path::PathBuf,
    listener: tokio::net::TcpListener,
    web: Option<std::path::PathBuf>,
    plain_http: bool,
) -> anyhow::Result<()> {
    use axum_server::tls_rustls::{RustlsConfig, from_tcp_rustls};
    let service = router(center)
        .merge(console(web.as_deref())?)
        .into_make_service_with_connect_info::<SocketAddr>();
    if plain_http {
        axum::serve(listener, service).await?;
        return Ok(());
    }
    let config =
        RustlsConfig::from_pem_file(home.join("server.pem"), home.join("server.key")).await?;
    from_tcp_rustls(listener.into_std()?, config)?
        .serve(service)
        .await?;
    Ok(())
}

fn console(directory: Option<&std::path::Path>) -> anyhow::Result<Router> {
    use axum::{body::Bytes, http::header};
    let mut routes = Router::new();
    macro_rules! asset {
        ($file:literal) => {
            match directory {
                Some(dir) => Bytes::from(std::fs::read(dir.join($file))?),
                #[cfg(feature = "console")]
                None => Bytes::from_static(include_bytes!(concat!("../../../web/dist/", $file))),
                #[cfg(not(feature = "console"))]
                None => return Ok(routes),
            }
        };
    }
    for (paths, content_type, data) in [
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
    ] {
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

pub(crate) fn bearer(h: &HeaderMap) -> Result<&str> {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim_start().strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or(UNAUTHENTICATED)
}

fn platform(c: &Center, h: &HeaderMap) -> Result<String> {
    if h.contains_key("x-meshtern-delegation") {
        return Err(DENIED);
    }
    operator_token(c, h)
}

fn operator_token(c: &Center, h: &HeaderMap) -> Result<String> {
    let token = bearer(h).map_err(|_| INVALID_PLATFORM_TOKEN)?;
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
            .read(|db| auth::authenticate(db, bearer(h)?, t).map(Tenant))
    }
}

async fn health(State(c): State<Center>) -> Reply {
    c.store.read(|_| {
        Ok(Json(
            json!({"ready":true,"version":env!("CARGO_PKG_VERSION")}),
        ))
    })
}

async fn tenants(State(c): State<Center>, h: HeaderMap) -> Reply {
    let operator = platform(&c, &h)?;
    c.store.read(|db|{
        let tenants=db.prepare_cached("SELECT id,name,status FROM tenant WHERE status!='deleted' ORDER BY name")?
            .query_map([],|r|Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"status":r.get::<_,String>(2)?})))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(json!({"operator":operator,"edition":"community","limit":3,"tenants":tenants})))
    })
}

async fn create(
    State(c): State<Center>,
    h: HeaderMap,
    Json(input): Json<auth::TenantInput>,
) -> Created {
    platform(&c, &h)?;
    let key = idem(&h)?.to_string();
    let actor = tokio::task::spawn_blocking(move || auth::create_tenant(&c.store, input, &key))
        .await
        .map_err(|_| UNAVAILABLE)??;
    Ok((StatusCode::CREATED, Json(json!(actor))))
}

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

async fn limit_public(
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

async fn bootstrap_status(State(c): State<Center>) -> Reply {
    let org = c.store.read(auth::single_organization)?;
    Ok(Json(json!({
        "initialized": org.is_some(),
        "organization": org.as_ref().map(|org| &org.name),
        "tenant": org.as_ref().map(|org| &org.tenant),
        "oidc": org.is_some_and(|org| org.oidc),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Setup {
    setup_token: String,
    organization: String,
    login: String,
    password: String,
    totp: Option<String>,
}

async fn bootstrap_init(State(c): State<Center>, Json(input): Json<Setup>) -> Created {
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

async fn login(State(c): State<Center>, Json(mut input): Json<auth::Login>) -> Reply {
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

async fn logout(State(c): State<Center>, h: HeaderMap) -> Result<StatusCode> {
    c.store.write(|db| {
        db.execute("DELETE FROM session WHERE digest=?", [digest(bearer(&h)?)])?;
        Ok(StatusCode::NO_CONTENT)
    })
}

#[derive(Deserialize)]
struct TenantId {
    tenant: Option<String>,
}

async fn begin_oidc(State(c): State<Center>, Json(input): Json<TenantId>) -> Reply {
    let tenant = auth::resolve_tenant(&c.store, input.tenant)?;
    Ok(Json(
        json!({"url":oidc::start(&c.store,&tenant)?, "tenant": tenant}),
    ))
}

async fn finish_oidc(State(c): State<Center>, Json(input): Json<oidc::Authorization>) -> Reply {
    Ok(Json(json!(oidc::complete(&c.store, input).await?)))
}

async fn provider(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(p): Json<Provider>,
) -> Result<StatusCode> {
    c.store.change(|db| p.save(db, &a))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn challenge(State(c): State<Center>) -> Reply {
    Ok(Json(json!(enroll::challenge(&c.store, &c.ca)?)))
}

async fn enroll(State(c): State<Center>, Json(proof): Json<Proof>) -> Reply {
    Ok(Json(json!(enroll::register(&c.store, &c.ca, proof)?)))
}

async fn key(State(c): State<Center>, Tenant(a): Tenant, Json(input): Json<KeyInput>) -> Created {
    let token = c.store.change(|db| enroll::issue_key(db, &a, &input))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"key":token,"id":digest(&token)})),
    ))
}

async fn disable_key(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, k)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("devices:admin")?;
    c.store.change(|db| {
        changed(db.execute(
            "UPDATE enrollment_key SET disabled=1 WHERE tenant=? AND digest=?",
            params![t, k],
        )?)?;
        audit(db, &t, &a.id, "credential.disabled", &k)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn approve(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, request)): Path<(String, String)>,
) -> Created {
    let d = enroll::approve(&c.store, &c.ca, &a, &request)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"device_id":d,"request":request})),
    ))
}

async fn reject(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, request)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("devices:admin")?;
    c.store.change(|db| {
        changed(db.execute(
            "UPDATE enrollment SET status='cancelled' WHERE tenant=? AND request=? AND status='pending'",
            params![t, request],
        )?)?;
        audit(db, &t, &a.id, "enrollment.rejected", &request)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn user(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<auth::AccountInput>,
) -> Created {
    let actor = tokio::task::spawn_blocking(move || auth::add_user(&c.store, &a, input))
        .await
        .map_err(|_| UNAVAILABLE)??;
    Ok((StatusCode::CREATED, Json(json!(actor))))
}

async fn update_user(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, u)): Path<(String, String)>,
    Json(input): Json<rbac::AccountUpdate>,
) -> Reply {
    let progress = changes::track(&c.store, &a, |db| rbac::edit_account(db, &a, &u, input))?;
    Ok(Json(json!(c.progress(&t, progress))))
}

async fn group(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, g)): Path<(String, String)>,
    Json(input): Json<Group>,
) -> Reply {
    a.require_global("members:write")?;
    auth::label(&g)?;
    let progress = changes::track(&c.store, &a, |db| {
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

async fn network(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<NetworkInput>,
) -> Created {
    let network = c.store.change(|db| network::create(db, &a, input))?;
    Ok((StatusCode::CREATED, Json(json!({"id":network}))))
}

async fn pool(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, network)): Path<(String, String)>,
    Json(input): Json<PoolInput>,
) -> Reply {
    c.store
        .change(|db| network::pool(db, &a, &network, input))?;
    Ok(Json(json!({"network":network})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Join {
    address: Option<Ipv4Addr>,
}

type MembershipReply = Result<([(&'static str, String); 1], Json<network::Membership>)>;

async fn join(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, n, d)): Path<(String, String, String)>,
    Json(body): Json<Join>,
) -> MembershipReply {
    a.require("networks:write")?;
    if !a.can_network(&n) {
        return Err(DENIED);
    }
    c.store.change(|db| {
        satellites::target(db, &a, &d)?;
        let (op, member) = changes::track_in_transaction(db, &a, |db| {
            let member = network::join(db, &t, &n, &d, body.address)?;
            advance(db, &t)?;
            audit(db, &t, &a.id, "member.joined", &member.id)?;
            Ok(member)
        })?;
        Ok(([("x-operation-id", op)], Json(member)))
    })
}

type Tracked = Result<(StatusCode, [(&'static str, String); 1])>;

async fn leave(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, n, d)): Path<(String, String, String)>,
) -> Tracked {
    let progress = changes::track(&c.store, &a, |db| {
        a.require("networks:write")?;
        if !a.can_network(&n) {
            return Err(DENIED);
        }
        satellites::target(db, &a, &d)?;
        network::leave(db, &t, &n, &d)?;
        advance(db, &t)?;
        audit(db, &t, &a.id, "member.left", &format!("{n}/{d}"))
    })?;
    Ok((
        StatusCode::NO_CONTENT,
        [("x-operation-id", progress.operation_id)],
    ))
}

#[derive(Deserialize)]
struct Migration {
    address: Ipv4Addr,
    previous: String,
    replacement: String,
}

async fn migrate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, n)): Path<(String, String)>,
    Json(body): Json<Migration>,
) -> MembershipReply {
    c.store.change(|db| {
        let (op, member) = changes::track_in_transaction(db, &a, |db| {
            network::migrate(db, &a, &n, body.address, &body.previous, &body.replacement)
        })?;
        Ok(([("x-operation-id", op)], Json(member)))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Posture {
    compliant: bool,
    tags: Vec<String>,
    transports: Option<BTreeSet<Transport>>,
}

async fn posture(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, d)): Path<(String, String)>,
    Json(input): Json<Posture>,
) -> Reply {
    let progress = changes::track(&c.store, &a, |db| {
        a.require("devices:write")?;
        let target = satellites::target(db, &a, &d)?;
        let caps = satellites::Capabilities::from_tags(&input.tags);
        if target.satellite || caps != satellites::Capabilities::default() {
            a.require("satellites:write")?;
            if !a.can_satellite(&d) {
                return Err(DENIED);
            }
            db.execute(
                "UPDATE satellite_meta SET p2p_assist=?,updated_at=? WHERE tenant=? AND device=?",
                params![caps.p2p, now(), t, d],
            )?;
        }
        changed(db.execute(
            "UPDATE device SET compliant=?,tags=?,transports=coalesce(?,transports)
             WHERE tenant=? AND id=? AND status='active'",
            params![input.compliant, serde_json::to_string(&input.tags)?,
                input.transports.as_ref().map(serde_json::to_string).transpose()?, t, d],
        )?)?;
        audit(db, &t, &a.id, "device.posture", &d)?;
        advance(db, &t)?;
        Ok(())
    })?;
    Ok(Json(json!(c.progress(&t, progress))))
}

#[derive(Deserialize)]
struct Status {
    status: String,
}

async fn set_status(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, d)): Path<(String, String)>,
    Json(input): Json<Status>,
) -> Tracked {
    if input.status == "revoked" {
        return Err(invalid("USE_REVOKE_OPERATION"));
    }
    let progress = changes::track(&c.store, &a, |db| {
        enroll::set_status(db, &a, &d, &input.status)
    })?;
    Ok((
        StatusCode::NO_CONTENT,
        [("x-operation-id", progress.operation_id)],
    ))
}

async fn tenant_status(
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
        db.execute("UPDATE device SET session=session+1 WHERE tenant=?", [&t])?;
        audit(db, &t, "platform", "tenant.status", &input.status)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteTenant {
    name: String,
}

async fn delete_tenant(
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

async fn revoke(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, d)): Path<(String, String)>,
    h: HeaderMap,
) -> Created {
    let result = changes::submit(&c.store, &a, idem(&h)?, Mutation::Revoke(d), now())?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!(c.progress(&a.tenant, result))),
    ))
}

async fn preview(State(c): State<Center>, Tenant(a): Tenant, Json(input): Json<Batch>) -> Reply {
    let result = c.store.read(|db| changes::preview(db, &a, &input))?;
    Ok(Json(json!(result)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    base_policy_rev: Option<Value>,
    changes: Vec<changes::Change>,
}

async fn submit(
    State(c): State<Center>,
    Tenant(a): Tenant,
    h: HeaderMap,
    Json(input): Json<Submit>,
) -> Created {
    let base = h
        .get("if-match")
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
        .ok_or(invalid("PREVIEW_REQUIRED"))?;
    if input.base_policy_rev.is_some_and(|value| match value {
        Value::String(rev) => rev != base.to_string(),
        rev => rev != base,
    }) {
        return Err(invalid("PREVIEW_MISMATCH"));
    }
    let action = Mutation::Policy(
        Batch {
            changes: input.changes,
        },
        base,
    );
    let result = changes::submit(&c.store, &a, idem(&h)?, action, now())?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!(c.progress(&a.tenant, result))),
    ))
}

async fn progress(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, op)): Path<(String, String)>,
) -> Reply {
    let result = c.store.read(|db| changes::status(db, &a, &op))?;
    Ok(Json(json!(c.progress(&a.tenant, result))))
}

async fn recent(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if a.permissions.is_empty() && !a.delegated() {
        return Err(DENIED);
    }
    c.store.read(|db| {
        let mut query = db.prepare_cached(
            "SELECT id,rev,accepted FROM operation WHERE tenant=? AND (actor=? OR ?)
             ORDER BY accepted DESC LIMIT 30",
        )?;
        let entries = query
            .query_map(
                params![a.tenant, a.id, a.require_global("audit:read").is_ok()],
                |r| {
                    Ok(json!({"id":r.get::<_, String>(0)?,"rev":r.get::<_,u64>(1)?,
                          "accepted":r.get::<_,i64>(2)?}))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(json!(entries)))
    })
}

#[derive(Deserialize)]
struct Explain {
    device: String,
    network: String,
    resource: String,
    protocol: Protocol,
    port: u16,
}

async fn explain(State(c): State<Center>, Tenant(a): Tenant, Query(q): Query<Explain>) -> Reply {
    a.require("policies:read")?;
    if !a.can_network(&q.network) {
        return Err(MISSING);
    }
    c.store.read(|db| {
        if satellites::hidden_devices(db, &a)?.contains(&q.device) {
            return Err(MISSING);
        }
        let p = Policy::load(db, &a.tenant)?;
        let r = p
            .resources
            .get(&q.resource)
            .filter(|r| a.visible_resource(r))
            .ok_or(MISSING)?;
        let compiled = p.compile(now())?;
        let reasons = compiled
            .reasons
            .iter()
            .filter(|(k, _)| {
                k.source == q.device
                    && k.network == q.network
                    && k.resource == r.id
                    && k.service.includes(q.protocol, q.port)
            })
            .flat_map(|(_, sources)| sources)
            .filter(|(rule, _)| a.visible_rule(&p.rules[*rule], r))
            .collect::<BTreeMap<_, _>>();
        Ok(Json(
            json!({"allowed":!reasons.is_empty(),"sources":reasons,"rev":p.rev}),
        ))
    })
}

#[derive(Deserialize)]
struct Delegation {
    operator: String,
    scopes: Vec<String>,
    expires: i64,
}

async fn delegate(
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

async fn undelegate(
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
struct AuditPage {
    before: Option<i64>,
}

async fn audit_log(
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

pub(crate) fn rows(db: &Connection, tenant: &str, sql: &str) -> Result<Vec<Value>> {
    Ok(db
        .prepare_cached(sql)?
        .query_map([tenant], |r| json_column(r, 0))?
        .collect::<rusqlite::Result<_>>()?)
}

async fn me(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    c.store.read(|db| {
        let mut allowed = auth::group_policies(db, &a)?
            .into_iter()
            .flat_map(|g| g.networks)
            .collect::<Vec<_>>();
        allowed.sort();
        allowed.dedup();
        let networks = rows(
            db,
            &a.tenant,
            "SELECT json_object('id',id,'name',name) FROM network WHERE tenant=? ORDER BY name",
        )?
        .into_iter()
        .filter(|v| {
            a.can_network(v["id"].as_str().unwrap())
                && (a.role == Role::Admin || allowed.iter().any(|n| n == &v["id"]))
        })
        .collect::<Vec<_>>();
        let organization: String =
            db.query_row("SELECT name FROM tenant WHERE id=?", [&a.tenant], |r| {
                r.get(0)
            })?;
        let invalidated = db.prepare_cached(
            "SELECT id FROM device WHERE tenant=? AND owner=? AND status IN ('revoked','deleted')"
        )?.query_map(params![a.tenant,a.id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(Json(
            json!({"actor":a,"organization":organization,"networks":networks,
                "recovery_epoch":c.store.epoch,"invalidated":invalidated}),
        ))
    })
}

async fn inventory(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if a.permissions.is_empty() && !a.delegated() {
        return Err(DENIED);
    }
    c.store.read(|db| inventory_payload(db, &c, &a))
}

fn inventory_payload(db: &Connection, c: &Center, a: &Actor) -> Reply {
    let t = &a.tenant;
    let p = Policy::load(db, t)?;
    let mut networks = rows(
        db,
        t,
        "SELECT json_object('id',id,'name',name) FROM network WHERE tenant=? ORDER BY name",
    )?;
    networks.retain(|v| a.can("networks:read") && a.can_network(v["id"].as_str().unwrap()));
    for net in &mut networks {
        let mut pools = network::pools(db, t, net["id"].as_str().unwrap())?;
        pools.retain(|p| p.group.is_empty() || a.can_group(&p.group));
        net["pools"] = json!(pools);
    }
    let mut groups = rows(
        db,
        t,
        "SELECT json_object('name',name,'policy',json(policy)) FROM group_policy WHERE tenant=? ORDER BY name",
    )?;
    let members = a.can("members:read") || a.delegated();
    groups.retain(|v| members && a.can_group(v["name"].as_str().unwrap()));
    for group in &mut groups {
        let policy = &mut group["policy"];
        policy["networks"]
            .as_array_mut()
            .unwrap()
            .retain(|id| a.can_network(id.as_str().unwrap()));
        if let Some(exit) = policy["force_exit"].as_str()
            && !p.resources.get(exit).is_some_and(|r| a.visible_resource(r))
        {
            policy["force_exit"] = Value::Null;
        }
    }
    let satellites::Inventory {
        devices,
        satellites,
    } = satellites::inventory(db, c, a)?;
    let mut accounts=rows(db,t,"SELECT json_object('id',a.id,'login',login,'role',role,'groups',json(groups_json),'active',active,
            'role_id',coalesce(b.role_id,a.role),'resource_scopes',json(coalesce(b.resource_scopes,json_object('networks',json_array(),'groups',json_array(),'satellites',json_array()))),
            'scope',json(scope_json),'expires',expires,'mfa',totp IS NOT NULL,'oidc',issuer IS NOT NULL) FROM account a
            LEFT JOIN account_rbac b ON b.tenant=a.tenant AND b.account=a.id WHERE a.tenant=? ORDER BY login")?;
    accounts.retain_mut(|u| {
        if !members {
            return false;
        }
        u["scope"].as_array_mut().unwrap().retain(|v| {
            let object = v.as_str().unwrap();
            a.can_network(object) && a.can_group(object)
        });
        rbac::filter_scopes(a, &mut u["resource_scopes"]);
        u["can_enroll"] = json!(
            a.can_enroll(
                u["id"].as_str().unwrap(),
                u["role_id"].as_str().unwrap(),
                u["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|g| g.as_str().unwrap())
            )
        );
        let groups = u["groups"].as_array_mut().unwrap();
        groups.retain(|g| a.can_group(g.as_str().unwrap()));
        !a.group_scoped() || !groups.is_empty()
    });
    let mut pending=rows(db,t,"SELECT json_object('id',e.request,'name',e.intent->>'name','os',e.intent->>'os','owner',k.owner,
            'networks',json(k.networks),'kind',k.kind,'fingerprint',e.intent->>'data_key')
            FROM enrollment e JOIN enrollment_key k ON e.tenant=k.tenant AND e.credential=k.digest
            WHERE e.tenant=? AND e.status='pending' AND k.disabled=0 AND k.remaining>0
            AND k.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)")?;
    pending.retain(|u| {
        a.can("devices:read")
            && u["networks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|n| a.can_network(n.as_str().unwrap()))
            && accounts.iter().any(|acc| {
                acc["id"] == u["owner"] && (acc["can_enroll"] == true || a.role == Role::Auditor)
            })
    });
    for item in &mut pending {
        item["fingerprint"] = json!(digest(item["fingerprint"].as_str().unwrap()));
    }
    let resources = p
        .resources
        .values()
        .filter(|r| a.can("resources:read") && a.visible_resource(r))
        .collect::<Vec<_>>();
    let rules = db
        .prepare_cached("SELECT id FROM rule WHERE tenant=? ORDER BY rowid DESC")?
        .query_map([t], |r| r.get::<_, String>(0))?
        .map(|id| id.map(|key| &p.rules[&key]))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let rules = rules
        .into_iter()
        .filter(|r| a.can("policies:read") && a.visible_rule(r, &p.resources[&r.resource]))
        .collect::<Vec<_>>();
    let organization: String =
        db.query_row("SELECT name FROM tenant WHERE id=?", [t], |r| r.get(0))?;
    let timestamp = now();
    let active = rules
        .iter()
        .filter(|r| r.scheduled(timestamp))
        .map(|r| &r.id)
        .collect::<Vec<_>>();
    let mut response = json!({"actor":a,"organization":organization,"scheduled_rules":active,"policy_rev":p.rev,"networks":networks,"accounts":accounts,
            "groups":groups,"devices":devices,"pending":pending,"rules":rules,"resources":resources,"edition":"community","tenant_limit":3});
    response["summary"] = json!({
        "satellites_total":satellites.len(),"satellites_online":satellites.iter().filter(|v|v["online"]==true).count(),
        "devices_total":devices.len(),"devices_online":devices.iter().filter(|v|v["online"]==true).count(),
        "pending_enrollments":pending.len(),"networks_total":networks.len(),"resources_total":resources.len(),"rules_total":rules.len()
    });
    response["satellites"] = json!(satellites);
    response["permission_catalog"] = json!(rbac::catalog());
    if a.can("members:read") || a.can("members:admin") {
        response["roles"] = json!(rbac::roles(db, a)?);
    }
    if a.can("members:read") || a.can("settings:read") {
        response["token_profiles"] = json!(rbac::profiles(db, a)?);
    }
    if a.require_global("settings:read").is_ok() {
        response["delegations"] = json!(rows(
            db,
            t,
            "SELECT json_object('id',id,'operator',operator,'scopes',json(scopes),
                'expires',expires,'revoked',revoked) FROM delegation WHERE tenant=?"
        )?);
    }
    if a.require_global("devices:read").is_ok() && (a.can("members:read") || a.can("devices:admin"))
    {
        response["credentials"]=json!(rows(db,t,"SELECT json_object('id',digest,'owner',owner,'networks',json(networks),
                'kind',kind,'remaining',remaining,'expires',expires,'disabled',disabled) FROM enrollment_key WHERE tenant=?")?);
    }
    Ok(Json(response))
}

pub fn router(c: Center) -> Router {
    let tenant = Router::new()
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
        .route("/me", get(me))
        .route("/inventory", get(inventory))
        .route("/audit", get(audit_log))
        .route("/enrollment-keys", post(key))
        .route("/enrollment-keys/{id}", delete(disable_key))
        .route("/enrollments/{e}/approve", post(approve))
        .route("/enrollments/{e}", delete(reject))
        .route("/provider", put(provider))
        .route("/accounts", post(user))
        .route("/accounts/{u}", put(update_user))
        .route("/groups/{g}", put(group))
        .route("/networks", post(network))
        .route("/networks/{n}/pools", post(pool))
        .route("/networks/{n}/members/{d}", put(join).delete(leave))
        .route("/networks/{n}/migrate", post(migrate))
        .route("/devices/{d}/posture", put(posture))
        .route("/devices/{d}/status", put(set_status))
        .route("/devices/{d}/revoke", post(revoke))
        .route("/policy/preview", post(preview))
        .route("/policy/changes", post(submit))
        .route("/access/explain", get(explain))
        .route("/operations", get(recent))
        .route("/operations/{op}", get(progress))
        .route("/delegations", post(delegate))
        .route("/delegations/{k}", delete(undelegate));
    let public = Router::new()
        .route("/bootstrap/status", get(bootstrap_status))
        .route("/bootstrap/init", post(bootstrap_init))
        .route("/login", post(login))
        .route("/oidc/start", post(begin_oidc))
        .route("/oidc/complete", post(finish_oidc))
        .route("/challenge", post(challenge))
        .route("/enroll", post(enroll))
        .route_layer(from_fn_with_state(c.clone(), limit_public));
    let v1 = Router::new()
        .merge(public)
        .route("/health", get(health))
        .route("/tenants", get(tenants).post(create))
        .route("/tenants/{t}", delete(delete_tenant))
        .route("/tenants/{t}/status", put(tenant_status))
        .route("/logout", post(logout))
        .nest("/tenants/{t}", tenant);
    Router::new().nest("/api/v1", v1).with_state(c)
}
