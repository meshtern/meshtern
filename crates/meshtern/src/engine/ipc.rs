use super::{
    Shared,
    node::{Node, live_views},
};
use crate::{
    lease::{Live, Networks, Time},
    policy::{ExitControl, Grant, Kind, Protocol, Service, Transport},
    store::{secret, write_file},
};
use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::CONTENT_TYPE,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    path::Path,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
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

pub(super) type LocalResult = Result<Value, StatusCode>;

pub(super) struct Server {
    socket: TcpListener,
    token: String,
}

pub(super) async fn open(home: &Path) -> Result<Server> {
    let socket = TcpListener::bind("127.0.0.1:0").await?;
    let connection = Connection {
        port: socket.local_addr()?.port(),
        token: secret(),
    };
    write_file(&home.join("service.json"), serde_json::to_vec(&connection)?)?;
    Ok(Server {
        socket,
        token: connection.token,
    })
}

async fn read_request<T: DeserializeOwned>(
    request: Request<Incoming>,
    expected: &str,
) -> Result<T, StatusCode> {
    if request.uri().path() != "/local/v1" {
        return Err(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let headers = request.headers();
    let token = crate::infra::bearer(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if headers.contains_key("origin") || !bool::from(token.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(StatusCode::FORBIDDEN);
    }
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next());
    if !content_type.is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json")) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let bytes = Limited::new(request.into_body(), 4096)
        .collect()
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|error| match error.classify() {
        serde_json::error::Category::Data => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::BAD_REQUEST,
    })
}

impl Server {
    pub(super) async fn serve<S, T, F>(self, state: S, invoke: fn(S, T) -> F) -> Result<()>
    where
        S: Clone + Send + Sync + 'static,
        T: DeserializeOwned + Send + 'static,
        F: Future<Output = LocalResult> + Send + 'static,
    {
        let mut clients = JoinSet::new();
        loop {
            let (stream, _) = tokio::select! {
                incoming = self.socket.accept(), if clients.len() < 16 => match crate::client::listener_result(incoming).await? {
                    Some(pair) => pair,
                    None => continue,
                },
                Some(_) = clients.join_next() => continue,
            };
            let state = state.clone();
            let token = self.token.clone();
            clients.spawn(async move {
                let service = service_fn(|request| async {
                    let result = match read_request(request, &token).await {
                        Ok(action) => invoke(state.clone(), action).await,
                        Err(status) => Err(status),
                    };
                    match result {
                        Ok(value) => Response::builder()
                            .header(CONTENT_TYPE, "application/json")
                            .header(hyper::header::CACHE_CONTROL, "no-store")
                            .body(Full::new(Bytes::from(value.to_string()))),
                        Err(status) => Response::builder().status(status).body(Full::default()),
                    }
                });
                let connection = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service);
                let _ = timeout(Duration::from_secs(60), connection).await;
            });
        }
    }
}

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

fn chosen_link<'a>(
    node: &'a Node,
    g: &Grant,
    choice: &Option<Option<String>>,
) -> Option<&'a super::transport::Link> {
    let peer = match choice.as_ref()? {
        None => &g.peer,
        Some(route) => &g.relay_paths().find(|p| &p.route == route)?.adjacent,
    };
    node.links.get(&peer.device)
}

fn relay_name<'a>(
    target: &'a crate::policy::Outbound,
    choice: &Option<Option<String>>,
) -> Option<&'a str> {
    let route = choice.as_ref()?.as_ref()?;
    let path = target.grant.relay_paths().find(|p| &p.route == route)?;
    path.name.as_deref().or(target.relay_name.as_deref())
}

fn latency(node: &Node, g: &Grant, choice: &Option<Option<String>>) -> Option<i64> {
    if let Some(Some(route)) = choice
        && let Some(ms) = node.relay.get(route)?.rtt_ms
    {
        return Some(ms);
    }
    chosen_link(node, g, choice).map(|l| l.latency.load(Ordering::Relaxed).max(0))
}

fn path_services(node: &Node, grant: &Grant, choice: &Option<Option<String>>) -> BTreeSet<Service> {
    if grant.kind == Kind::Device
        && !grant.allows_route(None)
        && let Some(Some(route)) = choice
        && let Some(active) = node
            .relay
            .get(route)
            .and_then(|r| r.router_services.as_ref())
    {
        return active.intersection(&grant.services).copied().collect();
    }
    grant.services.clone()
}

// Services are sorted by protocol and starting port. Split intervals only
// in the status projection, leaving the signed grants intact.
fn remaining_services(
    granted: &BTreeSet<Service>,
    covered: &BTreeSet<Service>,
) -> BTreeSet<Service> {
    let mut remaining = BTreeSet::new();
    'service: for &s in granted {
        let mut port = s.port;
        let end = s.last.unwrap_or(s.port);
        for cut in covered {
            let last = cut.last.unwrap_or(cut.port);
            if cut.protocol != s.protocol || last < port || cut.port > end {
                continue;
            }
            if port < cut.port {
                remaining.insert(Service {
                    port,
                    last: (port < cut.port - 1).then_some(cut.port - 1),
                    ..s
                });
            }
            if last >= end {
                continue 'service;
            }
            port = last + 1;
        }
        remaining.insert(Service {
            port,
            last: (port < end).then_some(end),
            ..s
        });
    }
    remaining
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
        let mut managed = BTreeMap::<_, BTreeSet<Service>>::new();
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
            // Required device paths precede ordinary ones. A partially managed
            // relay says nothing about the remaining ports on the same device.
            let offered = path_services(node, g, &choice);
            let endpoint = (&g.resource, g.destination);
            let ports = match managed.get(&endpoint) {
                Some(covered) if g.kind == Kind::Device => remaining_services(&offered, covered),
                _ => offered,
            };
            if g.kind == Kind::Device {
                if ports.is_empty() {
                    continue;
                }
                if choice.is_some() && !g.allows_route(None) {
                    managed.entry(endpoint).or_default().extend(&ports);
                }
            }
            let key = (&g.resource, g.destination, ports);
            if services
                .get(&key)
                .is_some_and(|s: &Value| s["reachable"] == true)
            {
                continue;
            }
            let link = chosen_link(node, g, &choice);
            let latency = latency(node, g, &choice);
            let transport = link.map(|l| l.protocol);
            let direct_kind = link
                .filter(|_| matches!(choice, Some(None)))
                .map(|l| l.direct_kind);
            let healthy = view
                .outgoing
                .iter()
                .filter(|candidate| {
                    candidate.grant.generation == g.generation
                        && node.choose(&candidate.grant, at).is_some()
                })
                .count();
            let row = json!({"id":g.resource,"name":target.name,"kind":g.kind,
                "same_owner":target.same_owner,
                "relay_name":relay_name(target,&choice),
                "healthy_executors":healthy,
                "names":target.names,"address":g.destination,"services":key.2,"reachable":choice.is_some(),
                "path":path,"direct_kind":direct_kind,"address_family":link.filter(|_|path=="direct").map(|l|l.address_family()),
                "transport":transport,"latency_ms":latency,"active":node.exit_active(live,target),"mandatory":target.mandatory});
            services.insert(key, row);
        }
    }
    let online = networks.iter().any(|v| v["online"] == true);
    json!({"client_version":env!("CARGO_PKG_VERSION"),"server_version":node.server_version,
        "update_available":node.server_version.as_deref().is_some_and(|v|crate::client::is_older_version(env!("CARGO_PKG_VERSION"),v)),
        "connected":node.connected,"denied":node.stats.denied,"control_online":online,"tenant":node.local.tenant,
        "bandwidth":{"rx_bps":node.stats.rx.rate,"tx_bps":node.stats.tx.rate},
        "qos_throttled":node.stats.qos_throttled(),
        "device":node.local.device,"networks":networks,"services":services.into_values().collect::<Vec<_>>(),
        "exit_control":control,"selected_exit":node.preferences.selected.as_ref().filter(|_|control==ExitControl::Choose),
        "exit_status":node.exit_status,"managed_unavailable":node.managed_down,
        "dns_available":node.dns_available,"error":node.last_error})
}

fn unavailable(node: &Node, live: &Live, g: &Grant, at: Time) -> &'static str {
    if node.conflicts.contains(&g.generation) {
        return "address_conflict";
    }
    if node.path(g, at).is_some() {
        return "subnet_unavailable";
    }
    let adjacent = g
        .path
        .as_ref()
        .filter(|p| p.required)
        .map_or(&g.peer, |p| &p.adjacent);
    let local = &live.view.local.transports;
    if local.is_disjoint(&adjacent.transports) {
        return "no_common_transport";
    }
    if adjacent.transports.contains(&Transport::Udp)
        && local.contains(&Transport::Udp)
        && live
            .observed_endpoints
            .get(&adjacent.device)
            .and_then(|endpoint| endpoint.udp())
            .or(adjacent.endpoint)
            .is_some_and(|ep| node.ambiguous.contains(&ep))
    {
        return "endpoint_conflict";
    }
    "path_unavailable"
}

fn target_probe(
    node: &Node,
    nets: &Networks,
    requested: &str,
    at: Time,
    summary: &mut Value,
) -> Option<SocketAddr> {
    summary["status"] = json!("not_authorized");
    let reason = match () {
        _ if !node.connected => "disconnected",
        _ if summary["control_online"] == false => "control_offline",
        _ => "not_authorized",
    };
    summary["target_probe"] = json!({"name":"","address":"","path":"unavailable","direct_kind":null,"address_family":null,
        "relay_name":null,"transport":null,"tunnel_rtt_ms":null,"tcp_probe":null,
        "local_transports":summary["netcheck"]["local_transports"],"peer_transports":[],"reason":reason});
    for live in live_views(nets) {
        for target in &live.view.outgoing {
            let g = &target.grant;
            if g.resource != requested
                || !live.valid(&g.limit, at)
                || !node.exit_active(live, target)
                || (g.kind == Kind::Exit && exit_control(nets) == ExitControl::Hidden)
            {
                continue;
            }
            let addr = target
                .alias
                .map(ipnet::IpNet::from)
                .unwrap_or(g.destination);
            let choice = node.choose(g, at);
            let link = chosen_link(node, g, &choice);
            let (path, status) = match choice {
                Some(None) => ("direct", "path_ready"),
                Some(Some(_)) => ("relay", "path_ready"),
                None => ("unavailable", unavailable(node, live, g, at)),
            };
            let reason = match () {
                _ if choice.is_some() => "ok",
                _ if !node.connected => "disconnected",
                _ if !live.online(at) => "control_offline",
                _ => status,
            };
            summary["status"] = json!(status);
            summary["target_probe"] = json!({"name":target.name,"address":addr,"path":path,
                "direct_kind":link.filter(|_|path=="direct").map(|l|l.direct_kind),
                "address_family":link.filter(|_|path=="direct").map(|l|l.address_family()),
                "relay_name":relay_name(target,&choice),
                "transport":link.map(|l|l.protocol),"tunnel_rtt_ms":latency(node,g,&choice),
                "local_transports":live.view.local.transports,"peer_transports":g.peer.transports,
                "tcp_probe":null,"reason":reason});
            if choice.is_none() {
                continue;
            }
            if !node.connected
                || g.kind == Kind::Exit
                || !matches!(
                    (addr.addr().is_ipv4(), addr.prefix_len()),
                    (true, 32) | (false, 128)
                )
            {
                return None;
            }
            return path_services(node, g, &choice)
                .iter()
                .find(|s| {
                    s.protocol == Protocol::Tcp && s.port > 0 && s.last.unwrap_or(s.port) == s.port
                })
                .map(|s| SocketAddr::new(addr.addr(), s.port));
        }
    }
    None
}

struct Diagnostics {
    response: Value,
    tcp: Option<SocketAddr>,
    listen: String,
    query: Option<String>,
    vpn: Option<Shared>,
}

fn diagnostics(shared: &Shared, resource: Option<&str>, at: Time) -> Diagnostics {
    let nets = &*shared.state.read();
    let node = &*shared.node.lock();
    let stats = &node.stats;
    let mut transports = BTreeMap::new();
    for link in node.links.values().filter(|l| l.available(at)) {
        *transports.entry(link.protocol).or_insert(0u32) += 1;
    }
    let mut addresses = BTreeSet::new();
    let mut local_transports = BTreeSet::new();
    let mut observed = None;
    let mut relays = BTreeMap::new();
    let mut query = None;
    let mut reachability = super::Reachability::default();
    for live in live_views(nets) {
        let local = &live.view.local;
        if let Some(state) = node.reachability.get(&local.network)
            && live.online(at)
        {
            reachability.public_v6 |= state.public_v6;
            reachability.mapped |= node
                .mapping
                .as_ref()
                .and_then(|m| m.endpoint(live, at))
                .is_some();
            if reachability.mapping == super::stun::Mapping::Unknown
                || state.mapping == super::stun::Mapping::Variable
            {
                reachability.mapping = state.mapping;
            }
        }
        addresses.insert(local.address);
        local_transports.extend(local.transports.iter().copied());
        observed = observed
            .or_else(|| {
                live.observed_endpoints
                    .get(&local.device)
                    .and_then(|ep| ep.udp())
            })
            .or_else(|| local.observed.and_then(|ep| ep.udp()))
            .or_else(|| local.reflected_endpoints.first().copied());
        for target in &live.view.outgoing {
            let g = &target.grant;
            if !live.valid(&g.limit, at) {
                continue;
            }
            if query.is_none()
                && target.alias.is_some_and(|ip| ip.is_ipv4())
                && !node.conflicts.contains(&g.generation)
            {
                query = target
                    .names
                    .iter()
                    .find(|n| {
                        n.ends_with(".mesh")
                            && !n
                                .split('.')
                                .any(|label| uuid::Uuid::try_parse(label).is_ok())
                    })
                    .cloned();
            }
            for path in g.relay_paths() {
                let id = &path.adjacent.device;
                relays.entry(id).or_insert_with(|| {
                    let link = node.links.get(id).filter(|l|l.available(at));
                    json!({"id":id,"name":path.name.as_deref().or(target.relay_name.as_deref()).unwrap_or(id),"reachable":link.is_some(),
                        "latency_ms":link.map(|l|l.latency.load(Ordering::Relaxed).max(0)),
                        "transport":link.map(|l|l.protocol)})
                });
            }
        }
    }
    let mut response = json!({"control_online":live_views(nets).any(|v|v.online(at)),
        "connected":node.connected,"transports":transports,"delivered":stats.delivered,"denied":stats.denied,
        "retired":stats.retired,"relay_forwarded":stats.relayed,"relay_rejected":stats.rejected_hops,
        "queue_drops":stats.queue_drops,"links":transports.values().sum::<u32>(),
        "session_count":node.flows.outgoing.len()+node.flows.replies.len(),
        "dns_available":node.dns_available,"error":node.last_error,"status":"no_target",
        "netcheck":{"addresses":addresses,"local_transports":local_transports,"observed_endpoint":observed,
            "ipv4_mapping":reachability.mapping,"public_ipv6":reachability.public_v6,"port_mapped":reachability.mapped,
            "relays":relays.into_values().collect::<Vec<_>>()}});
    #[cfg(all(feature = "lab", debug_assertions))]
    {
        response["lab"] = node.local.observer.report(node.relay.len());
    }
    let tcp = resource.and_then(|id| target_probe(node, nets, id, at, &mut response));
    let listen = match node.tun.vpn_network {
        Some(_) => SocketAddr::new(super::dns::vpn_server(&node.tun), 53).to_string(),
        None => std::env::var("MESHTERN_DNS").unwrap_or_else(|_| "127.77.0.53:53".into()),
    };
    if !node.dns_available {
        query = None;
    }
    Diagnostics {
        response,
        tcp,
        listen,
        query,
        vpn: node.tun.vpn_network.as_ref().map(|_| shared.clone()),
    }
}

async fn dns_udp(listen: &str, packet: &[u8]) -> Result<Vec<u8>> {
    let address: SocketAddr = listen.parse()?;
    let socket = UdpSocket::bind(match address.is_ipv4() {
        true => "0.0.0.0:0",
        false => "[::]:0",
    })
    .await?;
    #[cfg(windows)]
    crate::client::configure_udp(&socket)?;
    socket.connect(address).await?;
    socket.send(packet).await?;
    let mut buffer = vec![0; 4096];
    let size = socket.recv(&mut buffer).await?;
    buffer.truncate(size);
    Ok(buffer)
}

async fn dns_lookup(listen: &str, name: &str, vpn: Option<&Shared>) -> Result<Vec<String>> {
    let id = rand::random();
    let q = Query::query(Name::from_ascii(format!("{name}."))?, RecordType::A);
    let packet = Message::new()
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(q.clone())
        .to_vec()?;
    let buffer = match vpn {
        Some(shared) => super::dns::resolve(shared, &packet).await?,
        None => dns_udp(listen, &packet).await?,
    };
    let answer = Message::from_vec(&buffer)?;
    ensure!(
        answer.id() == id
            && answer.message_type() == MessageType::Response
            && !answer.truncated()
            && answer.queries() == std::slice::from_ref(&q)
            && answer.response_code() == ResponseCode::NoError,
        "Invalid local DNS reply"
    );
    Ok(answer
        .answers()
        .iter()
        .filter(|r| r.name() == q.name() && r.dns_class() == DNSClass::IN)
        .filter_map(|r| match r.data() {
            RData::A(ip) => Some(ip.0.to_string()),
            _ => None,
        })
        .collect())
}

impl Diagnostics {
    async fn run(mut self) -> Value {
        let response = &mut self.response;
        let start = Instant::now();
        let (resolved, latency) = match &self.query {
            Some(name) => {
                match timeout(
                    Duration::from_millis(500),
                    dns_lookup(&self.listen, name, self.vpn.as_ref()),
                )
                .await
                {
                    Ok(Ok(ips)) => (ips, Some(start.elapsed().as_millis() as u64)),
                    _ => (vec![], None),
                }
            }
            None => (vec![], None),
        };
        response["dns_probe"] = json!({"listen":self.listen,"query":self.query,"resolved":resolved,
            "latency_ms":latency,"ok":!resolved.is_empty()});
        if let Some(addr) = self.tcp {
            let start = Instant::now();
            let reachable = matches!(
                timeout(Duration::from_millis(1500), TcpStream::connect(addr)).await,
                Ok(Ok(_))
            );
            let elapsed = reachable.then(|| start.elapsed().as_millis() as u64);
            response["target_probe"]["tcp_probe"] =
                json!({"port":addr.port(),"reachable":reachable,"latency_ms":elapsed});
            response["status"] = match reachable {
                true => json!("resource_reachable"),
                false => {
                    response["target_probe"]["reason"] = json!("port_unreachable");
                    json!("resource_unavailable")
                }
            };
        }
        let check = |id: &str, (status, code): (&str, &str), latency: Option<u64>| json!({"id":id,"status":status,"code":code,"latency_ms":latency});
        let target = &response["target_probe"];
        let rtt = target["tunnel_rtt_ms"].as_u64();
        let checks = [
            check(
                "control",
                match response["control_online"] == true {
                    true => ("ok", "online"),
                    false => ("fail", "control_offline"),
                },
                None,
            ),
            check(
                "tunnel",
                match () {
                    _ if response["connected"] == false => ("fail", "disconnected"),
                    _ if response["links"] == 0 => ("warn", "no_links"),
                    _ => ("ok", "connected"),
                },
                rtt,
            ),
            check(
                "dns",
                match () {
                    _ if response["dns_available"] == false => ("fail", "dns_unavailable"),
                    _ if self.query.is_none() => ("warn", "no_query"),
                    _ if resolved.is_empty() => ("fail", "lookup_failed"),
                    _ => ("ok", "resolved"),
                },
                latency,
            ),
            check(
                "target",
                match target["reason"].as_str() {
                    None => ("warn", "no_target"),
                    Some("ok") => ("ok", "ok"),
                    Some(reason) => ("fail", reason),
                },
                target["tcp_probe"]["latency_ms"].as_u64().or(rtt),
            ),
        ];
        response["checks"] = json!(checks);
        self.response
    }
}

#[cfg(test)]
#[tokio::test]
async fn probes_local_dns_and_single_tcp_port() -> Result<()> {
    use hickory_proto::rr::{Record, rdata::A};
    let listener = UdpSocket::bind("127.0.0.1:0").await?;
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let plan = Diagnostics {
        response: json!({"dns_available":true,"target_probe":{"reason":"ok"}}),
        tcp: Some(tcp.local_addr()?),
        listen: listener.local_addr()?.to_string(),
        query: Some("plc110.mesh".into()),
        vpn: None,
    };
    let server = async {
        let mut buf = [0; 512];
        let (n, from) = listener.recv_from(&mut buf).await?;
        let mut answer = Message::from_vec(&buf[..n])?;
        let q = answer.queries()[0].clone();
        assert_eq!(q.name().to_ascii(), "plc110.mesh.");
        assert_eq!(q.query_type(), RecordType::A);
        answer.set_message_type(MessageType::Response);
        for host in [2, 3] {
            answer.add_answer(Record::from_rdata(
                q.name().clone(),
                0,
                RData::A(A::new(10, 0, 0, host)),
            ));
        }
        listener.send_to(&answer.to_vec()?, from).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (report, result) = tokio::join!(plan.run(), timeout(Duration::from_secs(2), server));
    result??;
    assert_eq!(report["dns_probe"]["ok"], true);
    assert_eq!(
        report["dns_probe"]["resolved"],
        json!(["10.0.0.2", "10.0.0.3"])
    );
    assert!(report["dns_probe"]["latency_ms"].is_u64());
    assert_eq!(report["target_probe"]["tcp_probe"]["reachable"], true);
    assert_eq!(report["status"], "resource_reachable");
    Ok(())
}

pub(super) async fn execute(shared: Shared, action: Action) -> LocalResult {
    if let Action::Diagnose { resource } = action {
        let plan = diagnostics(&shared, resource.as_deref(), Time::sample());
        return Ok(plan.run().await);
    }
    let completion = {
        let nets = shared.state.read();
        let mut node = shared.node.lock();
        let at = Time::sample();
        match action {
            Action::Status => return Ok(status(&node, &nets, at)),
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
        node.tun.completion()
    };
    completion
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let nets = shared.state.read();
    let node = shared.node.lock();
    Ok(status(&node, &nets, Time::sample()))
}
