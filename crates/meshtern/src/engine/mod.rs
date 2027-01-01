#[cfg(feature = "center")]
pub mod desktop;
mod dns;
pub mod employee;
mod flows;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod gateway;
mod ipc;
#[cfg(all(feature = "lab", debug_assertions))]
mod lab;
#[cfg(unix)]
pub mod mobile;
mod node;
mod packet;
#[cfg(any(windows, test))]
mod proxy;
mod relay;
#[cfg(target_os = "linux")]
mod router;
mod routes;
mod streams;
mod stun;
mod transport;
#[cfg(windows)]
mod windows;
#[cfg(feature = "wireguard")]
mod wireguard;

pub use ipc::{Action, call};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ExitPref {
    pub selected: Option<String>,
    pub range: Option<ipnet::IpNet>,
}

use crate::{
    client::{self, Profile, State},
    lease::Time,
    policy::{MAX_LOCAL_ENDPOINTS, MAX_REFLECTED_ENDPOINTS, Transport, candidate_ip},
};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use easytier_core::socket::udp::UdpSessionLayer;
use futures::{StreamExt, stream};
use node::Node;
use packet::Packet;
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::mpsc,
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep},
};
use transport::{Local, Socket};

#[derive(Clone)]
struct Shared {
    state: State,
    node: Arc<Mutex<Node>>,
    reconnect: Arc<tokio::sync::Notify>,
}

struct ControlHost {
    url: reqwest::Url,
    file: std::path::PathBuf,
    authority: String,
    verified: Option<SocketAddr>,
}

impl ControlHost {
    async fn resolve(&self, ipv4: bool, protected: bool) -> Option<SocketAddr> {
        // Persistent exit guards can block DNS even on startup. TLS still verifies the original name.
        if protected && self.verified.is_some() {
            return self.verified;
        }
        let host = self.url.host_str()?.trim_matches(['[', ']']);
        let port = self.url.port_or_known_default()?;
        let lookup = tokio::time::timeout(Duration::from_secs(2), lookup_host((host, port))).await;
        let mut addresses = lookup
            .ok()
            .and_then(Result::ok)
            .into_iter()
            .flatten()
            .peekable();
        let first = addresses.peek().copied();
        addresses
            .find(|a| a.is_ipv4() == ipv4)
            .or(first)
            .or(self.verified)
    }
}

#[derive(Default)]
struct Endpoints {
    local: Vec<String>,
    reflected: BTreeMap<SocketAddr, SocketAddr>,
}

async fn discover(
    shared: &Shared,
    socket: &Socket,
    address: SocketAddr,
    reports: &Mutex<Endpoints>,
) {
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut previous = BTreeSet::new();
    let mut refresh = 0;
    let supported = |ip: IpAddr| socket.dual_stack || address.is_ipv4() == ip.is_ipv4();
    loop {
        tick.tick().await;
        let at = Time::sample();
        let assistants = node::live_views(&shared.state.read())
            .filter(|live| live.online(at) && live.view.local.transports.contains(&Transport::Udp))
            .flat_map(|live| {
                live.view
                    .p2p_assistants
                    .iter()
                    .copied()
                    .filter(|addr| supported(addr.ip()))
                    .take(MAX_REFLECTED_ENDPOINTS)
            })
            .collect::<BTreeSet<_>>();
        if assistants == previous && at.tick < refresh {
            continue;
        }
        refresh = at.tick + 12_000;
        let local = {
            let node = shared.node.lock();
            let tun = &node.tun;
            let applied = tun.applied();
            tun.adapter
                .physical_interfaces()
                .into_iter()
                .flatten()
                .filter(|iface| {
                    !iface
                        .flags
                        .contains(getifaddrs::InterfaceFlags::POINTTOPOINT)
                })
                .filter_map(|iface| iface.address.ip_addr())
                .map(|ip| ip.to_canonical())
                .filter(|ip| {
                    supported(*ip)
                        && candidate_ip(*ip, false)
                        && (address.ip().is_unspecified() || address.ip() == *ip)
                        && !applied.addresses.contains(ip)
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(MAX_LOCAL_ENDPOINTS)
                .map(|ip| SocketAddr::new(ip, address.port()).to_string())
                .collect()
        };
        reports.lock().local = local;
        let reflected = stream::iter(assistants.iter().copied())
            .map(|addr| async move {
                let mapped = socket.probe(addr).await?;
                let ip = mapped.ip().to_canonical();
                (mapped.port() != 0 && candidate_ip(ip, true))
                    .then_some((addr, SocketAddr::new(ip, mapped.port())))
            })
            .buffer_unordered(8)
            .filter_map(std::future::ready)
            .collect()
            .await;
        reports.lock().reflected = reflected;
        previous = assistants;
    }
}

fn reconnect_delay(error: &anyhow::Error, failures: u32) -> (&'static str, Option<Duration>) {
    use rand::Rng;
    if failures == 0 && error.is::<client::ProbeTimeout>() {
        // Probing already paced this attempt. Keep jitter for correlated outages.
        let delay = rand::thread_rng().gen_range(0..=200);
        return ("control_unavailable", Some(Duration::from_millis(delay)));
    }
    let (message, minimum) = match error
        .downcast_ref::<tonic::Status>()
        .map(|s| (s.code(), s.message()))
    {
        Some((tonic::Code::PermissionDenied, "DEVICE_REVOKED")) => return ("device_revoked", None),
        Some((tonic::Code::PermissionDenied, "DEVICE_DISABLED")) => ("device_disabled", 10),
        Some((tonic::Code::ResourceExhausted, "RATE_LIMITED")) => ("control_unavailable", 5),
        _ => ("control_unavailable", 1),
    };
    let base = (1u64 << failures.min(5)).clamp(minimum, 30) * 1000;
    let delay = rand::thread_rng().gen_range(base.min(27_000)..=(base + base / 5).min(30_000));
    (message, Some(Duration::from_millis(delay)))
}

#[test]
fn reconnect_slows_down_disabled_and_rate_limited_devices() {
    let timeout = client::ProbeTimeout.into();
    assert!(reconnect_delay(&timeout, 0).1.unwrap().as_millis() <= 200);
    assert!(reconnect_delay(&timeout, 1).1.unwrap().as_secs() >= 2);
    let transient = anyhow::anyhow!("offline");
    for (failure, seconds) in [1, 2, 4, 8, 16, 27].into_iter().enumerate() {
        let delay = reconnect_delay(&transient, failure as u32).1.unwrap();
        assert!((seconds * 1000..=(seconds * 1200).min(30_000)).contains(&delay.as_millis()));
    }
    let disabled = tonic::Status::permission_denied("DEVICE_DISABLED").into();
    let (message, delay) = reconnect_delay(&disabled, 0);
    assert_eq!(message, "device_disabled");
    assert!(delay.unwrap().as_secs() >= 10);
    let limited = tonic::Status::resource_exhausted("RATE_LIMITED").into();
    assert!(reconnect_delay(&limited, 0).1.unwrap().as_secs() >= 5);
    let revoked = tonic::Status::permission_denied("DEVICE_REVOKED").into();
    assert_eq!(
        reconnect_delay(&revoked, u32::MAX),
        ("device_revoked", None)
    );
}

async fn control(
    shared: Shared,
    profile: &Profile,
    socket: Arc<Socket>,
    advertise: Option<SocketAddr>,
    host: &mut ControlHost,
    mut first_peer: Option<SocketAddr>,
    retry: &mut tokio::time::Instant,
) -> Result<Profile> {
    let home = host
        .file
        .parent()
        .context("Missing profile directory")?
        .to_owned();
    let mut failures = 0u32;
    let mut announced = None;
    let mut refresh = false;
    loop {
        let attempt = async {
            let address = socket.udp.local_addr()?;
            let protected = !shared.node.lock().tun.applied().protected.is_empty();
            let grpc = match first_peer.take() {
                Some(addr) => Some(addr),
                None => {
                    host.resolve(
                        address.is_ipv4() || socket.dual_stack,
                        protected && !refresh,
                    )
                    .await
                }
            }
            .context("Cannot resolve the control host")?;
            refresh = true;
            let uplink = routes::Uplink::new(grpc, &shared.node.lock().tun)?;

            let pin_v6 = address.is_ipv6() && (!socket.dual_stack || grpc.is_ipv6());
            uplink.pin(&socket.udp, pin_v6)?;
            {
                let mut node = shared.node.lock();
                if node.local.streams.update_uplink(uplink, pin_v6)? {
                    node.links.clear();
                    node.dials.clear();
                }
            }
            let endpoint = match (advertise, profile.intent.endpoint) {
                (Some(a), _) => Some(a),
                (None, Some(_)) => None,
                (None, None) if !address.ip().is_unspecified() => Some(address),
                (None, None) => {
                    let bind = match grpc {
                        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    };
                    let probe = UdpSocket::bind(SocketAddr::new(bind, 0)).await?;
                    #[cfg(windows)]
                    crate::client::configure_udp(&probe)?;
                    uplink.pin(&probe, grpc.is_ipv6())?;
                    probe.connect(grpc).await?;
                    Some(SocketAddr::new(probe.local_addr()?.ip(), address.port()))
                }
            };

            let rpc = routes::channel(profile, Some(uplink)).await?;
            refresh = false;
            if host.url.domain().is_some() && host.verified != Some(grpc) {
                let data = serde_json::to_vec(&(&host.authority, grpc))?;
                crate::store::write_file(&host.file, data)?;
                host.verified = Some(grpc);
            }
            let pending = endpoint.filter(|addr| Some(*addr) != announced);
            let stream = client::open_stream(rpc.clone(), pending).await?;
            announced = pending.or(announced);
            let discovery = (advertise.is_none() && profile.intent.endpoint.is_none())
                .then_some((&socket.udp, socket.destination(grpc)));
            let reports = Mutex::new(Endpoints::default());
            let (rotate, mut requested) = tokio::sync::watch::channel(false);
            #[cfg(target_os = "linux")]
            let router = shared
                .node
                .lock()
                .router
                .as_ref()
                .map(router::Router::subscribe);
            #[cfg(not(target_os = "linux"))]
            let router = None;
            let stream = client::stream_with_installation(
                stream,
                profile,
                &shared.state,
                discovery,
                router,
                |live, at, probe| {
                    probe.telemetry = Some(shared.node.lock().telemetry(live, at));
                    if !live.view.local.transports.contains(&Transport::Udp) {
                        return;
                    }
                    let reports = reports.lock();
                    probe.local_endpoints.clone_from(&reports.local);
                    let (reflected, symmetric) = stun::classify(
                        live.view
                            .p2p_assistants
                            .iter()
                            .filter_map(|addr| reports.reflected.get(addr).copied())
                            .take(MAX_REFLECTED_ENDPOINTS),
                    );
                    probe.reflected_endpoints = reflected.iter().map(ToString::to_string).collect();
                    probe.nat_symmetric = symmetric;
                    shared
                        .node
                        .lock()
                        .set_symmetric(&live.view.local.network, symmetric);
                },
                |nets, certificate| {
                    let mut node = shared.node.lock();
                    if let Some(pem) = certificate {
                        node.local.streams.configure(pem, &profile.keys.control)?;
                    }
                    rotate.send_replace(nets.by_id.values().any(|n| {
                        n.current
                            .as_ref()
                            .is_some_and(|v| v.rotate_requested && !v.resuming)
                    }));
                    node.reconcile(nets, Time::sample())?;
                    if nets.by_id.is_empty() || node::live_views(nets).next().is_some() {
                        failures = 0;
                    }
                    node.last_error = None;
                    Ok(node.tun.completion())
                },
            );
            let stream = async {
                tokio::select! {
                    result = stream => {
                        if result.as_ref().is_err_and(|err| err.is::<client::NewBinding>()) {
                            // A grace certificate must recover its binding before accepting views.
                            tokio::time::sleep_until(*retry).await;
                            return Ok(());
                        }
                        result
                    }
                    result = async {
                        tokio::time::sleep_until(*retry).await;
                        requested.wait_for(|due| *due).await.map(|_| ())
                    } => result.map_err(Into::into),
                    _ = discover(&shared, &socket, address, &reports) => unreachable!(),
                }
            };
            #[cfg(windows)]
            let stream = async {
                tokio::select! {
                    result = stream => result,
                    result = async {
                        loop {
                            sleep(Duration::from_secs(2)).await;
                            let current = routes::Uplink::new(grpc, &shared.node.lock().tun)?;
                            if current != uplink {
                                anyhow::bail!("Physical uplink changed");
                            }
                        }
                    } => result
                }
            };
            stream.await?;
            Ok::<_, anyhow::Error>(rpc)
        };
        let attempt = tokio::select! {
            result = attempt => result,
            _ = shared.reconnect.notified() => {
                announced = None;
                refresh = true;
                shared.state.write().disconnect(Time::sample());
                let mut node = shared.node.lock();
                node.links.clear();
                node.dials.clear();
                continue;
            }
        };
        let error = match attempt {
            Err(error) => error,
            Ok(rpc) => {
                let rotation = profile.rotate_with(&home, Some(rpc));
                let result = tokio::time::timeout(Duration::from_secs(30), rotation).await;
                *retry = tokio::time::Instant::now() + Duration::from_secs(60);
                if matches!(result, Ok(Ok(_))) {
                    return Profile::load(&home);
                }
                eprintln!("Device certificate rotation failed, retrying in one minute");
                continue;
            }
        };
        let (message, delay) = reconnect_delay(&error, failures);
        failures = failures.saturating_add(1);
        {
            let mut nets = shared.state.write();
            nets.disconnect(Time::sample());
            if delay.is_none() {
                for live in nets.by_id.values_mut().filter_map(|n| n.current.as_mut()) {
                    live.suspended = true;
                }
            }
            shared.node.lock().last_error = Some(message.into());
        }
        let Some(delay) = delay else {
            return std::future::pending().await;
        };
        if std::env::var_os("MESHTERN_TRACE").is_some() {
            eprintln!("Control connection ended: {error:#}")
        }
        tokio::select! {
            _ = sleep(delay) => {},
            _ = shared.reconnect.notified() => {
                announced = None;
                refresh = true;
            }
        }
    }
}

struct Instance {
    shared: Shared,
    workers: JoinSet<Result<()>>,
    #[cfg(feature = "center")]
    worker_names: BTreeMap<tokio::task::Id, &'static str>,
}

impl Instance {
    fn spawn(
        &mut self,
        _name: &'static str,
        task: impl Future<Output = Result<()>> + Send + 'static,
    ) {
        let _id = self.workers.spawn(task).id();
        #[cfg(feature = "center")]
        self.worker_names.insert(_id, _name);
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.workers.shutdown().await;
        self.shutdown_routes().await
    }

    async fn shutdown_routes(&self) -> Result<()> {
        let shutdown = self.shared.node.lock().tun.shutdown();
        shutdown.await
    }
}

#[cfg(any(feature = "center", unix))]
impl Instance {
    #[cfg(feature = "center")]
    fn uplink(&self) -> Option<routes::Uplink> {
        let node = self.shared.node.lock();
        node.local
            .streams
            .uplink()
            .filter(|_| node.connected || !node.tun.applied().protected.is_empty())
    }

    fn network_switched(&self, network: &str) -> Result<()> {
        let mut nets = self.shared.state.write();
        nets.by_id.retain(|id, _| id == network);
        if nets.by_id.is_empty() {
            self.shared.reconnect.notify_one();
        }
        let mut node = self.shared.node.lock();
        node.preferences = ExitPref::default();
        // Reconciliation normally preserves guards while awaiting a signed view.
        if nets.by_id.values().all(|network| network.current.is_none()) {
            node.tun.apply(Default::default())?;
        }
        node.reconcile(&nets, Time::sample())
    }

    fn sign_out_locked(&self) -> bool {
        let nets = self.shared.state.read();
        let managed = nets
            .by_id
            .values()
            .any(|n| n.current.as_ref().is_some_and(|v| v.view.sign_out_locked()));
        let unknown = nets.by_id.is_empty() || nets.by_id.values().any(|n| n.current.is_none());
        managed || (unknown && !self.shared.node.lock().tun.applied().protected.is_empty())
    }
}

async fn replace_binding(shared: &Shared, profile: &Profile, address: SocketAddr) -> Result<()> {
    let private = URL_SAFE_NO_PAD.decode(&profile.keys.data)?;
    let dual_stack = shared.node.lock().local.socket.dual_stack;
    let bind = |address| {
        streams::Streams::bind(
            address,
            dual_stack,
            &profile.remote.ca,
            &profile.keys.public,
        )
    };
    // Release the previous TCP listener before rebinding its advertised port.
    let temporary = bind(SocketAddr::new(address.ip(), 0)).await?;
    {
        let mut nets = shared.state.write();
        let mut node = shared.node.lock();
        nets.by_id.clear();
        node.update_peers(Default::default());
        node.relay.clear();
        node.permits.clear();
        let socket = node.local.socket.clone();
        node.local = Arc::new(Local {
            tenant: node.local.tenant.clone(),
            device: node.local.device.clone(),
            binding: profile.registration.binding,
            private,
            udp_hint: transport::udp_hint(&profile.keys.public),
            layer: UdpSessionLayer::new(socket.clone()),
            socket,
            state: shared.state.clone(),
            streams: temporary,
            #[cfg(all(feature = "lab", debug_assertions))]
            observer: Default::default(),
        });
    }
    loop {
        match bind(address).await {
            Ok(streams) => {
                let mut node = shared.node.lock();
                Arc::get_mut(&mut node.local)
                    .context("Binding in use")?
                    .streams = streams;
                return Ok(());
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                sleep(Duration::from_millis(250)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn start(
    home: &Path,
    open: impl FnOnce() -> Result<routes::Interface> + Send + 'static,
    mut listen: SocketAddr,
    advertise: Option<SocketAddr>,
    connected: bool,
    #[cfg(feature = "wireguard")] wg_listen: Option<SocketAddr>,
) -> Result<Instance> {
    let profile = Profile::load(home)?;
    let preference_file = home.join("exit.json");
    let preferences = match std::fs::read(&preference_file) {
        Ok(data) => serde_json::from_slice(&data)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ExitPref::default(),
        Err(e) => return Err(e.into()),
    };
    let tun = tokio::task::spawn_blocking(open).await??;
    let name = tun.adapter.name.clone();
    let vpn_service = tun.vpn_network.is_some();
    let file = home.join("control-address.json");
    let authority = crate::store::digest(format!("{}\n{}", profile.remote.grpc, profile.remote.ca));
    let verified = std::fs::read(&file)
        .ok()
        .and_then(|data| serde_json::from_slice::<(String, SocketAddr)>(&data).ok())
        .filter(|(key, _)| key == &authority)
        .map(|(_, addr)| addr);
    let host = ControlHost {
        url: reqwest::Url::parse(&profile.remote.grpc)?,
        file,
        authority,
        verified,
    };
    let auto = listen.ip() == Ipv4Addr::UNSPECIFIED
        && advertise.is_none()
        && profile.intent.endpoint.is_none();
    let first_peer = match auto {
        true => {
            host.resolve(true, !tun.applied().protected.is_empty())
                .await
        }
        false => None,
    };
    // DNS may recover after the listeners have started. Keep both families available until then.
    let dual_stack = auto && first_peer.is_none();
    if dual_stack || first_peer.is_some_and(|addr| addr.is_ipv6()) {
        listen.set_ip(Ipv6Addr::UNSPECIFIED.into());
    }
    let udp = match dual_stack {
        true => {
            let udp = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
            udp.set_only_v6(false)?;
            udp.set_nonblocking(true)?;
            udp.bind(&listen.into())?;
            UdpSocket::from_std(udp.into())?
        }
        false => UdpSocket::bind(listen).await?,
    };
    #[cfg(windows)]
    crate::client::configure_udp(&udp)?;
    // A shared relay receives bursts from many peers through this one socket.
    socket2::SockRef::from(&udp).set_recv_buffer_size(2 * 1024 * 1024)?;
    let address = udp.local_addr()?;
    let socket = Arc::new(Socket {
        udp,
        stun: Default::default(),
        dual_stack,
        admission: Default::default(),
        recv_failure: Default::default(),
    });
    let state = State::default();
    #[cfg(feature = "wireguard")]
    let gateway = match wg_listen {
        Some(addr) => Some(wireguard::WireGuardGateway::bind(home, addr, &state).await?),
        None => None,
    };
    let local = Arc::new(Local {
        tenant: profile
            .intent
            .tenant
            .clone()
            .context("Missing device tenant")?,
        device: profile
            .registration
            .device
            .clone()
            .context("Device missing")?,
        binding: profile.registration.binding,
        private: URL_SAFE_NO_PAD.decode(&profile.keys.data)?,
        udp_hint: transport::udp_hint(&profile.keys.public),
        streams: streams::Streams::bind(
            address,
            dual_stack,
            &profile.remote.ca,
            &profile.keys.public,
        )
        .await?,
        layer: UdpSessionLayer::new(socket.clone()),
        socket: socket.clone(),
        state: state.clone(),
        #[cfg(all(feature = "lab", debug_assertions))]
        observer: Default::default(),
    });
    let mut devices = tun.dev.subscribe();
    let (incoming, mut rx) = mpsc::channel(1024);
    let (resolver, upstream) = mpsc::channel(128);
    let dns = match dns::Server::bind(vpn_service).await {
        Ok(server) => server,
        Err(error)
            if error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                )
            }) =>
        {
            eprintln!("Local split DNS unavailable: {error}");
            None
        }
        Err(error) => return Err(error),
    };
    #[cfg(windows)]
    let (proxy_replies, mut replies) = mpsc::channel::<proxy::Reply>(1024);
    let node = Arc::new(Mutex::new(Node {
        #[cfg(windows)]
        proxy_replies,
        #[cfg(feature = "wireguard")]
        wireguard: gateway.as_ref().map(|g| g.ingress()),
        #[cfg(all(test, feature = "center", feature = "wireguard", unix))]
        tun_sink: None,
        session: 0,
        resolver,
        dns_available: vpn_service || dns.is_some(),
        requests: Default::default(),
        local,
        tun,
        incoming,
        peers: Default::default(),
        ambiguous: Default::default(),
        dials: Default::default(),
        symmetric: Default::default(),
        links: Default::default(),
        relay: Default::default(),
        selected_relays: Default::default(),
        server_version: None,
        meters: Default::default(),
        permits: Default::default(),
        flows: Default::default(),
        #[cfg(target_os = "linux")]
        router: (!vpn_service).then(router::Router::configured).flatten(),
        forwarding: Default::default(),
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        destinations: Default::default(),
        conflicts: Default::default(),
        reports: Default::default(),
        checked: 0,
        serial: 0,
        stats: Default::default(),
        preference_file,
        preferences,
        exit_status: "local",
        managed_down: false,
        last_attempt: 0,
        last_error: None,
        connected,
    }));
    let shared = Shared {
        state: state.clone(),
        node: node.clone(),
        reconnect: Default::default(),
    };
    let mut agent = Instance {
        shared: shared.clone(),
        workers: JoinSet::new(),
        #[cfg(feature = "center")]
        worker_names: BTreeMap::new(),
    };
    #[cfg(feature = "wireguard")]
    if let Some(gateway) = gateway {
        agent.spawn("wireguard", gateway.run(shared.clone()));
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if !vpn_service {
        agent.spawn(
            "gateway_monitor",
            gateway::monitor(shared.clone(), name.clone()),
        );
    }
    #[cfg(windows)]
    {
        let router = shared.clone();
        agent.spawn("proxy_replies", async move {
            while let Some((source, packet)) = replies.recv().await {
                let nets = router.state.read();
                let mut node = router.node.lock();
                // The session owns the only sender. A reused tuple must never receive old replies.
                if source.upgrade().is_some() {
                    node.outbound(&nets, packet, Time::sample());
                }
            }
            Ok(())
        });
    }
    agent.spawn("dns_forwarder", dns::forwarder(shared.clone(), upstream));
    if let Some(dns) = dns {
        agent.spawn("dns_listener", dns.serve(shared.clone()));
    }
    let controller = shared.clone();
    agent.spawn("controller", async move {
        let mut profile = profile;
        let mut host = host;
        let mut first_peer = first_peer;
        let mut retry = tokio::time::Instant::now();
        loop {
            let local = controller.node.lock().local.clone();
            let session = control(
                controller.clone(),
                &profile,
                socket.clone(),
                advertise,
                &mut host,
                first_peer.take(),
                &mut retry,
            );
            profile = tokio::select! {
                result = transport::serve(controller.clone(), local.clone()) => return result.context("udp_listener"),
                result = streams::serve(controller.clone(), local) => return result.context("stream_listener"),
                next = session => next?,
            };
            replace_binding(&controller, &profile, address).await?;
        }
    });
    eprintln!("MeshTern agent {name} UDP/TCP/WSS {address}");
    let resolver = shared;
    agent.spawn("tunnel", async move {
        let mut tick = interval(Duration::from_millis(200));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut dev = devices.borrow_and_update().clone();
        let mut lookups = JoinSet::new();
        let mut buf = [0; 4096];
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let nets = state.read();
                    let mut node = node.lock();
                    let at = Time::sample();
                    let enabled = node.connected && node::live_views(&nets)
                        .any(|live| live.online(at) && live.view.p2p_stun_enabled);
                    node.local.socket.stun.enabled.store(enabled, Ordering::Relaxed);
                    let health = node.tun.refresh();
                    if let Err(error) = node.tick(&nets, at, &resolver).and(health) {
                        if node.last_error.as_deref() != Some("network_installation_failed") {
                            eprintln!("Network installation failed: {error:#}");
                        }
                        node.last_error = Some("network_installation_failed".into());
                        continue;
                    }
                    if node.last_error.as_deref() == Some("network_installation_failed") {
                        node.last_error = None;
                    }
                }
                Some(msg) = rx.recv() => {
                    let nets = state.read();
                    let mut node = node.lock();
                    if node.incoming(&nets, msg, Time::sample()).is_none() {
                        node.stats.denied += 1;
                    }
                }
                changed = devices.changed(), if vpn_service => {
                    changed?;
                    dev = devices.borrow_and_update().clone();
                }
                Some(done) = lookups.join_next(), if !lookups.is_empty() => { done?; }
                size = async {
                    match &dev {
                        Some(device) => device.recv(&mut buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(packet) = Packet::parse(buf[..size.context("tun_read")?].to_vec()) else {
                        node.lock().stats.denied += 1;
                        continue;
                    };
                    if vpn_service && dns::is_vpn_query(&resolver, &packet) {
                        if lookups.len() < 128 {
                            lookups.spawn(dns::vpn_reply(resolver.clone(), packet));
                        }
                        continue;
                    }
                    let nets = state.read();
                    let mut node = node.lock();
                    if node.outbound(&nets, packet, Time::sample()).is_none() {
                        node.stats.denied += 1;
                    }
                }
            }
        }
    });
    Ok(agent)
}

pub async fn run(
    home: &Path,
    name: &str,
    listen: SocketAddr,
    advertise: Option<SocketAddr>,
    #[cfg(feature = "wireguard")] wg_listen: Option<SocketAddr>,
) -> Result<()> {
    let name = name.to_owned();
    let mut agent = start(
        home,
        move || routes::Interface::new(&name),
        listen,
        advertise,
        true,
        #[cfg(feature = "wireguard")]
        wg_listen,
    )
    .await?;
    let server = ipc::open(home).await?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let stopping = async {
        #[cfg(unix)]
        tokio::select! {
            result=tokio::signal::ctrl_c()=>result,
            _=terminate.recv()=>Ok(()),
        }
        #[cfg(windows)]
        tokio::signal::ctrl_c().await
    };
    let result = tokio::select! {
        r=stopping=>r.map_err(Into::into),
        r=server.serve(agent.shared.clone(), ipc::execute)=>r,
        r=agent.workers.join_next()=>r.context("No agent workers")?.context("Agent worker stopped")?,
    };
    agent.shutdown().await?;
    std::fs::remove_file(home.join("service.json"))?;
    result
}
