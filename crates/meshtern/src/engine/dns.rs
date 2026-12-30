use super::{
    Packet, Shared,
    node::{Node, live_views},
    routes::Interface,
    transport::Business,
};
use crate::{
    lease::{Networks, Time},
    mapping,
    policy::{Grant, Kind, Protocol},
};
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

const VPN_SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

fn protected_resolver(tun: &Interface) -> Option<IpAddr> {
    // Send protected public queries through the normal, grant-checked packet path.
    tun.vpn_network
        .as_ref()
        .and_then(|network| {
            network
                .dns
                .iter()
                .find(|ip| tun.applied().protected.iter().any(|net| net.contains(*ip)))
        })
        .copied()
}

pub(super) fn vpn_server(tun: &Interface) -> IpAddr {
    protected_resolver(tun).unwrap_or(VPN_SERVER)
}

fn public_name(nets: &Networks, name: &str) -> bool {
    name.contains('.')
        && !name.ends_with(".mesh")
        && !live_views(nets).any(|live| {
            live.view
                .outgoing
                .iter()
                .any(|item| zone(name, &item.names).is_some())
        })
}

fn vpn_payload(packet: &Packet) -> &[u8] {
    let start = if packet.flow.src.is_ipv4() { 28 } else { 48 };
    &packet.bytes[start..]
}

pub(super) fn is_vpn_query(shared: &Shared, packet: &Packet) -> bool {
    if packet.flow.protocol != Protocol::Udp || packet.flow.port != 53 {
        return false;
    }
    let resolver = protected_resolver(&shared.node.lock().tun);
    if packet.flow.dst != resolver.unwrap_or(VPN_SERVER) {
        return false;
    }
    resolver.is_none()
        || query(vpn_payload(packet))
            .is_none_or(|(_, q)| !public_name(&shared.state.read(), &question(&q)))
}

pub(super) async fn vpn_reply(shared: Shared, packet: Packet) -> Option<()> {
    let payload = resolve(&shared, vpn_payload(&packet)).await.ok()?;
    let reply = match (packet.flow.dst, packet.flow.src) {
        (IpAddr::V4(server), IpAddr::V4(client)) => {
            etherparse::PacketBuilder::ipv4(server.octets(), client.octets(), 64)
        }
        (IpAddr::V6(server), IpAddr::V6(client)) => {
            etherparse::PacketBuilder::ipv6(server.octets(), client.octets(), 64)
        }
        _ => unreachable!(),
    }
    .udp(53, packet.flow.sport);
    let mut bytes = Vec::with_capacity(reply.size(payload.len()));
    reply.write(&mut bytes, &payload).ok()?;
    let node = shared.node.lock();
    node.tun.dev.borrow().as_ref()?.try_send(&bytes).ok()?;
    Some(())
}

#[cfg(all(test, unix))]
#[test]
fn protected_resolver_uses_grant_checked_routing_only_in_its_range() {
    let dns = "10.2.3.4".parse().unwrap();
    let mut tun = Interface::vpn_service(super::routes::PhysicalNetwork {
        subnets: vec![],
        dns: vec![dns],
    });
    let mut desired = super::routes::Desired::default();
    desired.protected.insert("203.0.113.0/24".parse().unwrap());
    tun.apply(desired.clone()).unwrap();
    assert_eq!(vpn_server(&tun), VPN_SERVER);
    desired.protected.insert("0.0.0.0/0".parse().unwrap());
    tun.apply(desired).unwrap();
    assert_eq!(vpn_server(&tun), dns);
}

pub struct Server {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
}

pub struct Pending {
    pub generation: String,
    peer: String,
    pub answer: oneshot::Sender<Vec<u8>>,
}

pub struct Forward {
    generation: String,
    peer: String,
    route: Option<String>,
    id: u64,
    dns_id: u16,
    query: Query,
}

fn query(raw: &[u8]) -> Option<(u16, Query)> {
    let mut request = Message::from_vec(raw).ok()?;
    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.queries().len() != 1
    {
        return None;
    }
    let q = request.take_queries().pop()?;
    if q.query_class() != DNSClass::IN
        || !matches!(q.query_type(), RecordType::A | RecordType::AAAA)
    {
        return None;
    }
    Some((request.id(), q))
}

fn zone(name: &str, zones: &[String]) -> Option<usize> {
    zones
        .iter()
        .filter(|s| {
            name == s.as_str()
                || name
                    .strip_suffix(s.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
        .map(String::len)
        .max()
}

fn question(q: &Query) -> String {
    q.name()
        .to_lowercase()
        .to_ascii()
        .trim_end_matches('.')
        .to_owned()
}

fn reply(
    id: u16,
    q: &Query,
    code: ResponseCode,
    ips: impl IntoIterator<Item = IpAddr>,
) -> Result<Vec<u8>> {
    let mut response = Message::new();
    response
        .set_id(id)
        .set_message_type(MessageType::Response)
        .set_recursion_desired(true)
        .set_recursion_available(true)
        .set_response_code(code)
        .add_query(q.clone());
    let records = ips.into_iter().filter_map(|ip| match (ip, q.query_type()) {
        (IpAddr::V4(v), RecordType::A) => Some(RData::A(A(v))),
        (IpAddr::V6(v), RecordType::AAAA) => Some(RData::AAAA(AAAA(v))),
        _ => None,
    });
    for data in records.take(8) {
        response.add_answer(Record::from_rdata(q.name().clone(), 0, data));
    }
    Ok(response.to_vec()?)
}

fn addresses<'a>(
    answer: &'a Message,
    owner: &'a Name,
    kind: RecordType,
) -> impl Iterator<Item = IpAddr> + 'a {
    answer
        .answers()
        .iter()
        .filter(move |r| r.name() == owner && r.dns_class() == DNSClass::IN)
        .filter_map(move |r| match (r.data(), kind) {
            (RData::A(v), RecordType::A) => Some(IpAddr::V4(v.0)),
            (RData::AAAA(v), RecordType::AAAA) => Some(IpAddr::V6(v.0)),
            _ => None,
        })
}

fn authenticated(g: &Grant, peer: &str, generation: &str, route: Option<&str>) -> bool {
    g.kind == Kind::Dns
        && g.generation == generation
        && g.peer.device == peer
        && g.allows_route(route)
}

impl Node {
    pub(super) fn receive_dns(
        &mut self,
        nets: &Networks,
        remote: &str,
        route: Option<&str>,
        body: Business,
        at: Time,
    ) -> Option<()> {
        if body.reply {
            #[cfg(feature = "wireguard")]
            if live_views(nets).any(|live| {
                live.view.wireguard_routes.iter().any(|g| {
                    authenticated(g, remote, &body.generation, route) && live.valid(&g.limit, at)
                })
            }) {
                return self.wireguard.as_mut()?.dns_reply(nets, body, at);
            }
            let pending = self.requests.get(&body.flow)?;
            if pending.peer != remote || pending.generation != body.generation {
                return None;
            }
            let valid = live_views(nets).any(|live| {
                live.view.outgoing.iter().any(|a| {
                    authenticated(&a.grant, remote, &body.generation, route)
                        && live.valid(&a.grant.limit, at)
                })
            });
            if !valid {
                return None;
            }
            return self.requests.remove(&body.flow)?.answer.send(body.dns).ok();
        }
        let (dns_id, query) = query(&body.dns)?;
        let name = question(&query);
        let authorized = live_views(nets).any(|l| {
            l.view.incoming.iter().any(|entry| {
                let g = &entry.grant;
                authenticated(g, remote, &body.generation, route)
                    && l.valid(&g.limit, at)
                    && zone(&name, &entry.zones).is_some()
                    && self.forwarding(g, at)
            })
        });
        if !authorized {
            return None;
        }
        self.resolver
            .try_send(Forward {
                generation: body.generation,
                peer: remote.to_string(),
                route: route.map(str::to_owned),
                id: body.flow,
                dns_id,
                query,
            })
            .ok()
    }
}

struct Resolver {
    priority: u16,
    resource: String,
    generation: String,
    peer: String,
}

#[derive(Default)]
struct Plan {
    local: BTreeSet<IpAddr>,
    servers: Vec<Resolver>,
    use_system: bool,
}

fn plan(shared: &Shared, name: &str) -> Plan {
    let mut plan = Plan::default();
    let state = shared.state.read();
    let node = shared.node.lock();
    if !node.connected {
        return plan;
    }
    let at = Time::sample();
    let mut specific = 0;
    plan.use_system = node.tun.vpn_network.as_ref().is_some_and(|network| {
        (node.tun.applied().protected.is_empty() || !network.dns.is_empty())
            && protected_resolver(&node.tun).is_none()
            && public_name(&state, name)
    });
    for live in live_views(&state) {
        for service in &live.view.outgoing {
            let g = &service.grant;
            if !live.valid(&g.limit, at) {
                continue;
            }
            if let Some(ip) = service.alias
                && !node.conflicts.contains(&g.generation)
                && service.names.iter().any(|s| s == name)
            {
                plan.local.insert(ip);
            }
            let Some(priority) = service.dns_priority else {
                continue;
            };
            let Some(length) = zone(name, &service.names) else {
                continue;
            };
            if length > specific {
                specific = length;
                plan.servers.clear();
            }
            if length == specific {
                plan.servers.push(Resolver {
                    priority,
                    resource: g.resource.clone(),
                    generation: g.generation.clone(),
                    peer: g.peer.device.clone(),
                });
            }
        }
    }
    plan.servers
        .sort_by(|a, b| (a.priority, &a.resource).cmp(&(b.priority, &b.resource)));
    plan
}

fn send_query(
    shared: &Shared,
    server: &Resolver,
    raw: &[u8],
) -> Option<oneshot::Receiver<Vec<u8>>> {
    let nets = shared.state.read();
    let mut node = shared.node.lock();
    let at = Time::sample();
    let (grant, until) = live_views(&nets).find_map(|l| {
        let g = &l
            .view
            .outgoing
            .iter()
            .find(|o| {
                o.grant.generation == server.generation && o.grant.peer.device == server.peer
            })?
            .grant;
        Some((g, l.deadline(&g.limit, at)?))
    })?;
    let route = node.choose(grant, at)?;
    let permit = node.permits.get(&grant.generation)?.clone();
    let (answer, rx) = oneshot::channel();
    let id = rand::random();
    let body = Business {
        generation: grant.generation.clone(),
        dns: raw.into(),
        flow: id,
        ..Default::default()
    };
    node.send_business(grant, route.as_deref(), body, &permit, until, at)?;
    node.requests.insert(
        id,
        Pending {
            generation: grant.generation.clone(),
            peer: server.peer.clone(),
            answer,
        },
    );
    Some(rx)
}

async fn ask(shared: &Shared, server: &Resolver, id: u16, q: &Query) -> Option<Message> {
    let request = Message::new()
        .set_id(id)
        .add_query(q.clone())
        .to_vec()
        .ok()?;
    let answer = send_query(shared, server, &request)?;
    let data = timeout(Duration::from_millis(1700), answer)
        .await
        .ok()?
        .ok()?;
    let message = Message::from_vec(&data).ok()?;
    (message.id() == id
        && message.message_type() == MessageType::Response
        && message.queries() == std::slice::from_ref(q)
        && !message.truncated()
        && matches!(
            message.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        ))
    .then_some(message)
}

pub(super) async fn resolve(shared: &Shared, raw: &[u8]) -> Result<Vec<u8>> {
    let Some((id, q)) = query(raw) else {
        let input = Message::from_vec(raw)?;
        return Ok(Message::new()
            .set_id(input.id())
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::Refused)
            .to_vec()?);
    };
    let name = question(&q);
    let plan = plan(shared, &name);
    if !plan.local.is_empty() {
        return reply(id, &q, ResponseCode::NoError, plan.local);
    }
    if plan.servers.is_empty() {
        if plan.use_system {
            let lookup = tokio::net::lookup_host((q.name().to_ascii(), 0));
            return match timeout(Duration::from_secs(4), lookup).await {
                Ok(Ok(addrs)) => reply(id, &q, ResponseCode::NoError, addrs.map(|addr| addr.ip())),
                Ok(Err(_)) => reply(id, &q, ResponseCode::NXDomain, []),
                Err(_) => reply(id, &q, ResponseCode::ServFail, []),
            };
        }
        return reply(id, &q, ResponseCode::NXDomain, []);
    }
    for server in plan.servers {
        let Some(mut message) = ask(shared, &server, id, &q).await else {
            continue;
        };
        // Only acknowledge an empty record set if the other family proves the name is visible.
        let mut verified = q.clone();
        if message.response_code() == ResponseCode::NoError && message.answers().is_empty() {
            verified.set_query_type(match q.query_type() {
                RecordType::AAAA => RecordType::A,
                _ => RecordType::AAAA,
            });
            let Some(other) = ask(shared, &server, id, &verified).await else {
                continue;
            };
            message = other;
        }
        if message.response_code() == ResponseCode::NXDomain {
            return reply(id, &q, ResponseCode::NXDomain, []);
        }
        let state = shared.state.read();
        let at = Time::sample();
        let node = shared.node.lock();
        let Some((live, dns)) = live_views(&state).find_map(|live| {
            let dns = live.view.outgoing.iter().find(|o| {
                o.grant.generation == server.generation
                    && o.grant.peer.device == server.peer
                    && live.valid(&o.grant.limit, at)
            })?;
            Some((live, dns))
        }) else {
            continue;
        };
        let mut allowed = addresses(&message, verified.name(), verified.query_type())
            .filter(|ip| {
                live.view.outgoing.iter().any(|o| {
                    let g = &o.grant;
                    dns.dns_subnets.contains(&g.resource)
                        && !node.conflicts.contains(&g.generation)
                        && g.destination.contains(ip)
                        && live.valid(&g.limit, at)
                })
            })
            .peekable();
        if allowed.peek().is_none() {
            return reply(id, &q, ResponseCode::NXDomain, []);
        }
        return reply(id, &q, ResponseCode::NoError, allowed);
    }
    reply(id, &q, ResponseCode::ServFail, [])
}

async fn read_frame(socket: &mut TcpStream) -> Result<Vec<u8>> {
    let size = socket.read_u16().await?;
    let mut bytes = vec![0; usize::from(size)];
    socket.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn write_frame(socket: &mut TcpStream, raw: &[u8]) -> Result<()> {
    socket.write_u16(raw.len().try_into()?).await?;
    socket.write_all(raw).await?;
    Ok(())
}

async fn lookup(
    address: SocketAddr,
    q: &Query,
    tcp: bool,
    #[cfg(windows)] index: u32,
) -> Result<(ResponseCode, Vec<IpAddr>)> {
    let id = rand::random();
    let bytes = Message::new()
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(q.clone())
        .to_vec()?;
    let data = match tcp {
        true => {
            let socket = match address {
                SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
                SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
            };
            #[cfg(windows)]
            super::windows::pin(&socket, index, address.is_ipv6())?;
            let mut socket = socket.connect(address).await?;
            write_frame(&mut socket, &bytes).await?;
            read_frame(&mut socket).await?
        }
        false => {
            let bind = match address.is_ipv4() {
                true => "0.0.0.0:0",
                false => "[::]:0",
            };
            let socket = UdpSocket::bind(bind).await?;
            #[cfg(windows)]
            crate::client::configure_udp(&socket)?;
            #[cfg(windows)]
            super::windows::pin(&socket, index, address.is_ipv6())?;
            socket.connect(address).await?;
            socket.send(&bytes).await?;
            let mut data = vec![0; 4096];
            let n = socket.recv(&mut data).await?;
            data.truncate(n);
            data
        }
    };
    let response = Message::from_vec(&data)?;
    ensure!(
        response.message_type() == MessageType::Response
            && response.id() == id
            && response.queries() == std::slice::from_ref(q)
            && !response.truncated(),
        "Mismatched DNS response"
    );
    // Follow only the chain returned for this question. Never query an alias outside the zone.
    let mut aliases = BTreeMap::new();
    for record in response.answers() {
        if record.dns_class() == DNSClass::IN
            && let RData::CNAME(target) = record.data()
        {
            ensure!(
                aliases.insert(record.name(), &target.0).is_none(),
                "Ambiguous DNS alias"
            );
        }
    }
    let mut owner = q.name();
    let mut remaining = aliases.len();
    while let Some(&next) = aliases.get(owner) {
        ensure!(remaining > 0, "Cyclic DNS alias");
        remaining -= 1;
        owner = next;
    }
    Ok((
        response.response_code(),
        addresses(&response, owner, q.query_type()).collect(),
    ))
}

async fn forward(shared: Shared, request: Forward) -> Option<()> {
    let (upstream, udp, tcp) = {
        let nets = shared.state.read();
        let at = Time::sample();
        live_views(&nets).find_map(|live| {
            let entry = live.view.incoming.iter().find(|i| {
                authenticated(
                    &i.grant,
                    &request.peer,
                    &request.generation,
                    request.route.as_deref(),
                ) && live.valid(&i.grant.limit, at)
            })?;
            let permits = |protocol| {
                entry
                    .grant
                    .services
                    .iter()
                    .any(|s| s.includes(protocol, 53))
            };
            Some((
                SocketAddr::new(entry.backend?.addr(), 53),
                permits(Protocol::Udp),
                permits(Protocol::Tcp),
            ))
        })?
    };
    #[cfg(windows)]
    let index = shared.node.lock().destinations.interface(upstream.ip())?;
    let mut result = None;
    for over_tcp in [false, true] {
        if over_tcp && !tcp || !over_tcp && !udp {
            continue;
        }
        if let Ok(Ok(response)) = timeout(
            Duration::from_millis(650),
            lookup(
                upstream,
                &request.query,
                over_tcp,
                #[cfg(windows)]
                index,
            ),
        )
        .await
        {
            result = Some(response);
            break;
        }
    }
    let state = shared.state.read();
    let at = Time::sample();
    let (live, entry, until) = live_views(&state).find_map(|live| {
        let entry = live.view.incoming.iter().find(|i| {
            authenticated(
                &i.grant,
                &request.peer,
                &request.generation,
                request.route.as_deref(),
            )
        })?;
        Some((live, entry, live.deadline(&entry.grant.limit, at)?))
    })?;
    let grant = &entry.grant;
    let mut allowed = BTreeSet::new();
    let mut code = ResponseCode::ServFail;
    if let Some((response, ips)) = result {
        code = response;
        for &raw in &ips {
            for mapping in &entry.dns_mappings {
                if !mapping.backend.contains(&raw) || !live.valid(&mapping.limit, at) {
                    continue;
                }
                allowed.insert(mapping::translate(raw, mapping.destination)?);
            }
        }
        if code == ResponseCode::NoError && !ips.is_empty() && allowed.is_empty() {
            code = ResponseCode::NXDomain;
        }
    }
    let bytes = reply(request.dns_id, &request.query, code, allowed).ok()?;
    let body = Business {
        generation: grant.generation.clone(),
        dns: bytes,
        reply: true,
        flow: request.id,
        ..Default::default()
    };
    let mut node = shared.node.lock();
    #[cfg(feature = "wireguard")]
    if grant.peer.wireguard {
        return node.wireguard.as_mut()?.dns_reply(&state, body, at);
    }
    let permit = node.permits.get(&grant.generation)?.clone();
    node.send_business(grant, request.route.as_deref(), body, &permit, until, at)
}

pub async fn forwarder(shared: Shared, mut upstream: mpsc::Receiver<Forward>) -> Result<()> {
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            Some(request) = upstream.recv(), if jobs.len() < 128 => {
                jobs.spawn(forward(shared.clone(), request));
            }
            Some(done) = jobs.join_next(), if !jobs.is_empty() => {done?;}
        }
    }
}

impl Server {
    pub async fn bind(vpn_service: bool) -> Result<Option<Self>> {
        if vpn_service {
            return Ok(None);
        }
        let address = std::env::var("MESHTERN_DNS")
            .unwrap_or_else(|_| "127.77.0.53:53".into())
            .parse::<SocketAddr>()?;
        ensure!(
            address.ip().is_loopback() && address.port() != 0,
            "DNS requires a loopback address and port"
        );
        let udp = Arc::new(UdpSocket::bind(address).await?);
        #[cfg(windows)]
        crate::client::configure_udp(&udp)?;
        let tcp = TcpListener::bind(address).await?;
        Ok(Some(Self { udp, tcp }))
    }

    pub async fn serve(self, shared: Shared) -> Result<()> {
        let mut jobs = JoinSet::new();
        let mut buf = [0; 4096];
        loop {
            tokio::select! {
                result=self.udp.recv_from(&mut buf), if jobs.len()<128 => {
                    let Some((n, addr)) = crate::client::listener_result(result).await? else { continue };
                    let socket=self.udp.clone();
                    let raw=buf[..n].to_vec();
                    let state=shared.clone();
                    jobs.spawn(async move {
                        if let Ok(answer)=resolve(&state,&raw).await {
                            let _=socket.send_to(&answer,addr).await;
                        }
                    });
                }
                result=self.tcp.accept(), if jobs.len()<128 => {
                    let Some((mut socket, _)) = crate::client::listener_result(result).await? else { continue };
                    let state=shared.clone();
                    jobs.spawn(async move {
                        let _=timeout(Duration::from_secs(8),async move {
                            let input=read_frame(&mut socket).await?;
                            let raw=resolve(&state,&input).await?;
                            write_frame(&mut socket,&raw).await
                        }).await;
                    });
                }
                Some(done)=jobs.join_next(), if !jobs.is_empty()=>{done?;}
            }
        }
    }
}
