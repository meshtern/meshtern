pub mod desktop;
mod dns;
mod flows;
#[cfg(target_os = "linux")]
mod gateway;
mod ipc;
#[cfg(all(feature = "lab", debug_assertions))]
mod lab;
mod node;
mod packet;
mod relay;
mod routes;
mod transport;
#[cfg(windows)]
mod windows;

pub use ipc::{Action, call};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ExitPref {
    pub selected: Option<String>,
    pub range: Option<ipnet::IpNet>,
}

use crate::{
    client::{self, Profile, State},
    lease::Time,
    wire,
};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use easytier_core::socket::udp::UdpSessionLayer;
use node::Node;
use packet::Packet;
use parking_lot::Mutex;
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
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
}

async fn control(
    shared: Shared,
    profile: Profile,
    uplink: routes::Uplink,
    advertise: Option<SocketAddr>,
) {
    let mut announced = advertise.is_none();
    loop {
        let attempt = async {
            let mut rpc = routes::channel(&profile, uplink).await?;
            if !announced && let Some(addr) = advertise {
                rpc.announce(wire::Endpoint {
                    socket: addr.to_string(),
                })
                .await?;
                announced = true;
            }
            client::stream(rpc, &profile, &shared.state, None, |nets, _| {
                let mut node = shared.node.lock();
                node.reconcile(nets, Time::sample())?;
                node.last_error = None;
                Ok(())
            })
            .await
        }
        .await;
        shared.state.write().disconnect(Time::sample());
        shared.node.lock().last_error = Some("control_unavailable".into());
        if let Err(err) = attempt
            && std::env::var_os("MESHTERN_TRACE").is_some()
        {
            eprintln!("Control connection ended: {err:#}")
        }
        sleep(Duration::from_secs(1)).await;
    }
}

struct Instance {
    shared: Shared,
    workers: JoinSet<Result<()>>,
}

async fn start(
    home: &Path,
    name: &str,
    listen: SocketAddr,
    advertise: Option<SocketAddr>,
    connected: bool,
) -> Result<Instance> {
    let profile = Profile::load(home)?;
    let preference_file = home.join("exit.json");
    let preferences = match std::fs::read(&preference_file) {
        Ok(data) => serde_json::from_slice(&data)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ExitPref::default(),
        Err(e) => return Err(e.into()),
    };
    let url = reqwest::Url::parse(&profile.remote.grpc)?;
    let host = url
        .host_str()
        .context("Missing control host")?
        .trim_matches(['[', ']']);
    let addresses = lookup_host((
        host,
        url.port_or_known_default()
            .context("Missing control port")?,
    ))
    .await?
    .collect::<Vec<_>>();
    let grpc = addresses
        .iter()
        .find(|a| a.is_ipv4() == listen.is_ipv4())
        .or(addresses.first())
        .copied()
        .context("Cannot resolve the control host")?;
    let uplink = routes::Uplink::new(grpc)?;
    let udp = UdpSocket::bind(listen).await?;
    // A shared relay receives bursts from many peers through this one socket.
    socket2::SockRef::from(&udp).set_recv_buffer_size(2 * 1024 * 1024)?;
    uplink.pin(&udp, listen.is_ipv6())?;
    let address = udp.local_addr()?;
    let endpoint = match (advertise, profile.intent.endpoint) {
        (Some(a), _) => Some(a),
        (None, Some(_)) => None,
        (None, None) if !address.ip().is_unspecified() => Some(address),
        (None, None) => {
            let probe = UdpSocket::bind(SocketAddr::new(address.ip(), 0)).await?;
            uplink.pin(&probe, address.is_ipv6())?;
            probe.connect(grpc).await?;
            Some(SocketAddr::new(probe.local_addr()?.ip(), address.port()))
        }
    };
    let socket = Arc::new(Socket {
        udp,
        candidates: Default::default(),
    });
    let state = State::default();
    let local = Arc::new(Local {
        tenant: profile.intent.tenant.clone(),
        device: profile
            .registration
            .device
            .clone()
            .context("Device missing")?,
        binding: profile.registration.binding,
        private: URL_SAFE_NO_PAD.decode(&profile.keys.data)?,
        layer: UdpSessionLayer::new(socket.clone()),
        socket,
        state: state.clone(),
        #[cfg(all(feature = "lab", debug_assertions))]
        observer: Default::default(),
    });
    let tun = routes::Interface::new(name)?;
    let dev = tun.dev.clone();
    let (incoming, mut rx) = mpsc::channel(1024);
    let (resolver, upstream) = mpsc::channel(128);
    let node = Arc::new(Mutex::new(Node {
        resolver,
        requests: Default::default(),
        local: local.clone(),
        tun,
        incoming,
        peers: Default::default(),
        links: Default::default(),
        relay: Default::default(),
        meters: Default::default(),
        permits: Default::default(),
        flows: Default::default(),
        forwarding: Default::default(),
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
    };
    let mut workers = JoinSet::new();
    #[cfg(target_os = "linux")]
    workers.spawn(gateway::monitor(shared.clone(), name.into()));
    let dns = dns::Server::bind().await?;
    workers.spawn(dns.serve(shared.clone(), upstream));
    let controller = shared.clone();
    workers.spawn(async move {
        control(controller, profile, uplink, endpoint).await;
        Ok(())
    });
    eprintln!("MeshTern agent {name} UDP {address}");
    workers.spawn(async move {
    let mut tick = interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut buf = [0; 4096];
    loop {
        tokio::select! {
            _=tick.tick()=>{
                let nets=state.read();
                let mut node=node.lock();
                if let Err(e)=node.tick(&nets,Time::sample()){
                    if node.last_error.as_deref()!=Some("network_installation_failed"){eprintln!("Network installation failed: {e:#}");}
                    node.last_error=Some("network_installation_failed".into());
                }
            }
            session=local.layer.accept()=>{node.lock().accept(session?)}
            Some(msg)=rx.recv()=>{
                let nets=state.read();
                let mut node=node.lock();
                if node.incoming(&nets,msg,Time::sample()).is_none(){node.stats.denied+=1}
            }
            size=dev.recv(&mut buf)=>{
                let bytes=buf[..size?].to_vec();
                let nets=state.read();
                let mut node=node.lock();
                if Packet::parse(bytes).and_then(|p|node.outbound(&nets,p,Time::sample())).is_none(){node.stats.denied+=1}
            }
        }
    }
    });
    Ok(Instance { shared, workers })
}

pub async fn run(
    home: &Path,
    name: &str,
    listen: SocketAddr,
    advertise: Option<SocketAddr>,
) -> Result<()> {
    let mut agent = start(home, name, listen, advertise, true).await?;
    let (server, router) = ipc::open(home, ipc::agent(agent.shared.clone())).await?;
    let result = tokio::select! {
        r=tokio::signal::ctrl_c()=>r.map_err(Into::into),
        r=axum::serve(server, router).into_future()=>r.map_err(Into::into),
        r=agent.workers.join_next()=>r.context("No agent workers")?.context("Agent worker stopped")?,
    };
    agent.workers.shutdown().await;
    std::fs::remove_file(home.join("service.json"))?;
    result
}
