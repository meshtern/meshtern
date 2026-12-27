use super::{
    Shared,
    node::{Node, live_views},
};
use crate::{
    auth::ExitControl,
    lease::{Networks, Time},
    policy::{Kind, Protocol, Transport},
    store::{secret, write_file},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap, fs, net::SocketAddr, path::Path, sync::atomic::Ordering, time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Serialize, Deserialize, Clone)]
struct Connection {
    port: u16,
    token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Status,
    Connect,
    Disconnect,
    Exit { resource: Option<String> },
    Diagnose { resource: Option<String> },
}

pub async fn call(home: &Path, action: Action) -> Result<Value> {
    let server: Connection = serde_json::from_slice(
        &fs::read(home.join("service.json")).context("Start the agent first")?,
    )?;
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?
        .post(format!("http://127.0.0.1:{}/local/v1", server.port))
        .bearer_auth(server.token)
        .json(&action)
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "Local agent returned {}",
        response.status()
    );
    Ok(response.json().await?)
}

pub(super) fn agent(shared: Shared) -> Router {
    Router::new()
        .route("/local/v1", post(invoke))
        .with_state(shared)
}

pub(super) async fn open(home: &Path, router: Router) -> Result<(TcpListener, Router)> {
    let socket = TcpListener::bind("127.0.0.1:0").await?;
    let connection = Connection {
        port: socket.local_addr()?.port(),
        token: secret(),
    };
    write_file(&home.join("service.json"), serde_json::to_vec(&connection)?)?;
    let app = router
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(connection, authorize));
    Ok((socket, app))
}

pub(super) type LocalResult = Result<Json<Value>, StatusCode>;

fn exit_control(nets: &Networks) -> ExitControl {
    live_views(nets)
        .map(|v| {
            let r = &v.view.restrictions;
            if r.exit == ExitControl::Choose && (r.force_exit.is_some() || r.conflict) {
                return ExitControl::Locked;
            }
            r.exit.clone()
        })
        .max()
        .unwrap_or(ExitControl::Hidden)
}

fn status(node: &Node, nets: &Networks, at: Time) -> Value {
    let control = exit_control(nets);
    let mut services = BTreeMap::new();
    let mut networks = Vec::new();
    for live in live_views(nets) {
        let view = &live.view;
        networks.push(json!({"id":view.local.network,"address":view.local.address,
            "online":live.online(at),"revision":live.rev,"sequence":live.seq,
            "issued_ms":live.issued,"snapshot_age_ms":live.server_time(at)-live.issued,
            "confirmation_age_ms":live.last_confirmed.map(|tick|at.tick-tick),
            "disconnected_for_ms":live.disconnected.map(|tick|at.tick-tick)}));
        for target in &view.outgoing {
            let g = &target.grant;
            if !live.valid(&g.limit, at) || (g.kind == Kind::Exit && control == ExitControl::Hidden)
            {
                continue;
            }
            let choice = node.choose(g, at);
            let path = match choice {
                None => "unavailable",
                Some(None) => "direct",
                Some(Some(_)) => "relay",
            };
            let key = (&g.resource, g.destination, &g.services);
            if services
                .get(&key)
                .is_some_and(|s: &Value| s["reachable"] == true)
            {
                continue;
            }
            let link = match &choice {
                Some(None) => node.links.get(&g.peer.device),
                Some(Some(_)) => g
                    .path
                    .as_ref()
                    .and_then(|p| node.links.get(&p.adjacent.device)),
                None => None,
            };
            let latency = link.map(|l| l.latency.load(Ordering::Relaxed));
            let transport = link.and_then(|l| l.protocol.get());
            let healthy = view
                .outgoing
                .iter()
                .filter(|candidate| {
                    candidate.grant.generation == g.generation
                        && node.choose(&candidate.grant, at).is_some()
                })
                .count();
            services.insert(key,json!({"id":g.resource,"name":target.name,"kind":g.kind,
                "healthy_executors":healthy,
                "names":target.names,"address":g.destination,"services":g.services,"reachable":choice.is_some(),
                "path":path,"transport":transport,"latency_ms":latency,"active":node.exit_active(live,target),"mandatory":target.mandatory}));
        }
    }
    let online = networks.iter().any(|v| v["online"] == true);
    json!({"connected":node.connected,"control_online":online,"tenant":node.local.tenant,
        "device":node.local.device,"networks":networks,"services":services.into_values().collect::<Vec<_>>(),
        "exit_control":control,"selected_exit":node.preferences.selected.as_ref().filter(|_|control==ExitControl::Choose),
        "exit_status":node.exit_status,"managed_unavailable":node.managed_down,
        "dns_available":node.dns_available,"error":node.last_error})
}

fn diagnostics(
    node: &Node,
    nets: &Networks,
    resource: &Option<String>,
    at: Time,
) -> (Value, Option<SocketAddr>) {
    let stats = &node.stats;
    let mut transports = BTreeMap::new();
    for link in node.links.values().filter(|l| l.available(at)) {
        if let Some(protocol) = link.protocol.get() {
            *transports.entry(protocol).or_insert(0u32) += 1;
        }
    }
    let mut summary = json!({"control_online":live_views(nets).any(|v|v.online(at)),
        "connected":node.connected,"transports":transports,"delivered":stats.delivered,"denied":stats.denied,
        "retired":stats.retired,"relay_forwarded":stats.relayed,"relay_rejected":stats.rejected_hops,
        "queue_drops":stats.queue_drops,"links":node.links.values().filter(|l|l.available(at)).count(),
        "session_count":node.flows.outgoing.len()+node.flows.replies.len(),
        "dns_available":node.dns_available,"error":node.last_error,"status":"no_target"});
    #[cfg(all(feature = "lab", debug_assertions))]
    {
        summary["lab"] = node.local.observer.report(node.relay.len());
    }
    let Some(requested) = resource else {
        return (summary, None);
    };
    summary["status"] = json!("not_authorized");
    for live in live_views(nets) {
        for target in &live.view.outgoing {
            let g = &target.grant;
            if g.resource != *requested
                || !live.valid(&g.limit, at)
                || !node.exit_active(live, target)
                || (g.kind == Kind::Exit && exit_control(nets) == ExitControl::Hidden)
            {
                continue;
            }
            if node.conflicts.contains(&g.generation) {
                summary["status"] = json!("address_conflict");
                continue;
            }
            if node.choose(g, at).is_none() {
                let adjacent = g
                    .path
                    .as_ref()
                    .filter(|p| p.required)
                    .map_or(&g.peer, |p| &p.adjacent);
                if live.view.local.transports.is_disjoint(&adjacent.transports) {
                    summary["status"] = json!("no_common_transport");
                    continue;
                }
                if adjacent.transports.contains(&Transport::Udp)
                    && live.view.local.transports.contains(&Transport::Udp)
                    && live
                        .observed_endpoints
                        .get(&adjacent.device)
                        .and_then(|endpoint| endpoint.udp())
                        .or(adjacent.endpoint)
                        .is_some_and(|ep| node.ambiguous.contains(&ep))
                {
                    summary["status"] = json!("endpoint_conflict");
                    continue;
                }
                if node.path(g, at).is_some() {
                    summary["status"] = json!("subnet_unavailable");
                }
                if summary["status"] == "not_authorized" {
                    summary["status"] = json!("path_unavailable");
                }
                continue;
            }
            summary["status"] = json!("path_ready");
            let addr = target
                .alias
                .map(ipnet::IpNet::from)
                .unwrap_or(g.destination);
            if g.kind == Kind::Exit
                || !matches!(
                    (addr.addr().is_ipv4(), addr.prefix_len()),
                    (true, 32) | (false, 128)
                )
            {
                return (summary, None);
            }
            let service = g.services.iter().find(|s| s.protocol == Protocol::Tcp);
            return (
                summary,
                service.map(|s| SocketAddr::new(addr.addr(), s.port)),
            );
        }
    }
    (summary, None)
}

async fn authorize(
    State(connection): State<Connection>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let headers = request.headers();
    let auth = headers
        .get("authorization")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if headers.contains_key("origin")
        || !bool::from(
            auth.as_bytes()
                .ct_eq(format!("Bearer {}", connection.token).as_bytes()),
        )
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(request).await)
}

async fn invoke(State(shared): State<Shared>, Json(action): Json<Action>) -> LocalResult {
    execute(&shared, action).await
}

pub(super) async fn execute(shared: &Shared, action: Action) -> LocalResult {
    if let Action::Diagnose { resource } = action {
        let (mut response, probe) = {
            let nets = shared.state.read();
            diagnostics(&shared.node.lock(), &nets, &resource, Time::sample())
        };
        if let Some(addr) = probe {
            let reachable = matches!(
                timeout(Duration::from_millis(1500), TcpStream::connect(addr)).await,
                Ok(Ok(_))
            );
            let code = match reachable {
                true => "resource_reachable",
                false => "resource_unavailable",
            };
            response["status"] = json!(code);
        }
        return Ok(Json(response));
    }
    let nets = shared.state.read();
    let mut node = shared.node.lock();
    let at = Time::sample();
    match action {
        Action::Status => return Ok(Json(status(&node, &nets, at))),
        Action::Connect => node.connected = true,
        Action::Disconnect => node.connected = false,
        Action::Exit { resource } => {
            if exit_control(&nets) != ExitControl::Choose
                || !live_views(&nets).all(|v| v.online(at))
            {
                return Err(StatusCode::FORBIDDEN);
            }
            let range = match &resource {
                Some(selected) => Some(
                    live_views(&nets)
                        .find_map(|v| {
                            v.view
                                .outgoing
                                .iter()
                                .find(|r| {
                                    r.grant.kind == Kind::Exit
                                        && !r.mandatory
                                        && r.grant.resource == *selected
                                        && v.valid(&r.grant.limit, at)
                                })
                                .map(|r| r.grant.destination)
                        })
                        .ok_or(StatusCode::FORBIDDEN)?,
                ),
                None => None,
            };
            let pref = super::ExitPref {
                selected: resource,
                range,
            };
            write_file(&node.preference_file, serde_json::to_vec(&pref).unwrap())
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            node.preferences = pref;
            node.flows.outgoing.retain(|_, s| {
                !live_views(&nets).any(|v| {
                    v.view.outgoing.iter().any(|r| {
                        !r.mandatory && r.grant.kind == Kind::Exit && s.path.matches(&r.grant)
                    })
                })
            });
        }
        Action::Diagnose { .. } => unreachable!(),
    }
    node.reconcile(&nets, at)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(status(&node, &nets, at)))
}
