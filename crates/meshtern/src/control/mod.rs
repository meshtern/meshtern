mod discovery;
mod snapshot;
mod stream;
pub(crate) mod telemetry;

pub use crate::client::configure_tls;
pub use crate::domain::settings::parse_proxies;
pub use crate::infra::redis::Redis;
pub use crate::lease::Snapshot;

use crate::{
    changes::{DeliveryState, Progress},
    enroll,
    error::{DENIED, Fault, RATE_LIMITED, Result, UNAVAILABLE},
    identity::Issuer,
    infra::captcha::Captcha,
    limits::Limits,
    network,
    policy::{Compiled, Policy, View},
    store::{Store, advance, audit, digest, now},
    wire::{self, AgentFrame, CenterFrame, Scope, control_server::Control},
};
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

pub async fn listen(
    center: Center,
    root: std::path::PathBuf,
    socket: tokio::net::TcpListener,
) -> anyhow::Result<()> {
    use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
    let read = |name: &str| std::fs::read(root.join(name));
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(read("server.pem")?, read("server.key")?))
        .client_ca_root(Certificate::from_pem(read("ca.pem")?));
    let discovery = center.discovery.clone();
    let udp = tokio::net::UdpSocket::bind(socket.local_addr()?).await;
    let service = wire::control_server::ControlServer::new(center.clone())
        .max_encoding_message_size(16 * 1024 * 1024);
    let server = Server::builder()
        .tls_config(tls)?
        .add_service(service)
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(socket));
    let server = async {
        tokio::select! {
            result = server => result,
            _ = center.sample_telemetry() => unreachable!(),
            _ = center.maintain_audit() => unreachable!(),
            _ = center.mirror_presence(), if center.redis.is_some() => unreachable!(),
        }
    };
    tokio::pin!(server);
    let result = match udp {
        Ok(socket) => tokio::select! {
            result = &mut server => return Ok(result?),
            result = discovery.listen(socket) => result,
        },
        Err(err) => Err(err),
    };
    if let Err(err) = result {
        eprintln!("UDP endpoint discovery unavailable: {err}");
    }
    server.await?;
    Ok(())
}

#[derive(Default)]
struct Catalog {
    rev: u64,
    compiled: Compiled,
    networks: BTreeMap<String, Vec<String>>,
}

impl Catalog {
    fn memberships(&self, device: &str) -> &[String] {
        self.networks
            .get(device)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct Observation {
    session: u64,
    probe: Option<i64>,
    applied: u64,
    telemetry: Option<wire::PeerSample>,
}

type Observations = BTreeMap<(String, String, String), Observation>;

struct Session {
    epoch: u64,
    binding: u64,
    last_seen: i64,
}

impl Session {
    fn online(&self, at: i64) -> bool {
        self.last_seen > at - 3000
    }
}

type Sessions = BTreeMap<String, BTreeMap<String, Session>>;

#[derive(Clone)]
pub struct Center {
    pub store: Store,
    pub ca: Arc<Issuer>,
    pub trusted_proxies: Arc<[ipnet::IpNet]>,
    pub control_port: u16,
    pub public_grpc: Option<reqwest::Url>,
    pub public_url: Option<reqwest::Url>,
    pub(crate) settings: Arc<RwLock<Option<crate::domain::settings::Runtime>>>,
    pub(crate) limits: Arc<Limits>,
    pub(crate) redis: Option<Arc<Redis>>,
    pub(crate) captcha: Arc<Mutex<Captcha>>,
    sessions: Arc<Mutex<Sessions>>,
    policies: Arc<Mutex<BTreeMap<String, Arc<Catalog>>>>,
    probes: Arc<Mutex<Observations>>,
    history: Arc<Mutex<BTreeMap<String, telemetry::History>>>,
    discovery: Arc<discovery::Directory>,
}

#[derive(Default)]
struct Subscription {
    view: Option<View>,
    candidates: discovery::Candidates,
    reserved: u64,
    acknowledged: bool,
    use_reserved: bool,
    seq: u64,
    resumed: bool,
    renew: i64,
    sent_at: i64,
    operations: Vec<String>,
    rev: u64,
}

// A bound session without an active identity can still acknowledge withdrawals.
fn session_revision(db: &Connection, scope: &Scope) -> Result<Option<u64>> {
    Ok(db
        .prepare_cached(&format!(
            "SELECT CASE WHEN {} OR (a.active=1 AND a.role!='auditor' AND (a.expires IS NULL OR a.expires>?5))
        THEN t.rev END
        FROM device d JOIN tenant t ON t.id=d.tenant JOIN account a ON a.tenant=t.id AND a.id=d.owner
        WHERE t.id=?1 AND d.id=?2 AND d.binding=?3 AND d.session=?4
        AND d.status='active' AND t.status='active'",
            crate::satellites::INFRASTRUCTURE
        ))?
        .query_row(
            params![
                scope.tenant_id,
                scope.device_id,
                scope.binding_ver,
                scope.session_epoch,
                now()
            ],
            |r| r.get(0),
        )?)
}

fn certificate<T>(request: &Request<T>) -> std::result::Result<String, Status> {
    request
        .peer_certs()
        .and_then(|chain| chain.first().map(digest))
        .ok_or_else(|| Status::unauthenticated("Device certificate required"))
}

fn inactive_certificate(db: &Connection, fingerprint: &str) -> Fault {
    match db
        .query_row(
            "SELECT status FROM device WHERE fingerprint=?",
            [fingerprint],
            |row| row.get::<_, String>(0),
        )
        .optional()
    {
        Ok(Some(status)) if matches!(status.as_str(), "disabled" | "active") => DENIED,
        Ok(_) => Fault(DENIED.0, "DEVICE_REVOKED"),
        Err(_) => UNAVAILABLE,
    }
}

fn status(err: Fault) -> Status {
    if err.0 == RATE_LIMITED.0 {
        return Status::resource_exhausted(err.1);
    }
    if err.0 == UNAVAILABLE.0 {
        return Status::unavailable(err.1);
    }
    Status::permission_denied(err.1)
}

impl Center {
    pub fn new(store: Store, issuer: Issuer) -> Self {
        Self {
            store,
            ca: Arc::new(issuer),
            trusted_proxies: Default::default(),
            control_port: 28444,
            public_grpc: None,
            public_url: None,
            settings: Default::default(),
            limits: Default::default(),
            redis: None,
            captcha: Default::default(),
            sessions: Default::default(),
            policies: Default::default(),
            probes: Default::default(),
            history: Default::default(),
            discovery: Default::default(),
        }
    }

    pub fn with_redis(mut self, redis: Option<Arc<Redis>>) -> Self {
        self.redis = redis;
        self
    }

    async fn maintain_audit(&self) {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = self.prune_expired_audit() {
                eprintln!("Audit retention failed: {error}");
            }
        }
    }

    async fn mirror_presence(&self) {
        let Some(redis) = &self.redis else { return };
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let at = now();
            let mut devices = Vec::new();
            let mut reports = BTreeMap::new();
            {
                let sessions = self.sessions.lock();
                let probes = self.probes.lock();
                for (tenant, active) in sessions.iter() {
                    let mut online = 0;
                    for (device, session) in active {
                        if session.online(at) {
                            online += 1;
                            devices.push((
                                format!("meshtern:online:{tenant}:{device}"),
                                session.last_seen,
                            ));
                        }
                    }
                    reports.insert(tenant.clone(), (online, 0_u64, 0_u64));
                }
                for ((tenant, device, _), obs) in probes.iter() {
                    if let Some(sample) = obs.telemetry
                        && obs.probe.is_some_and(|last| last > at - 3000)
                        && sessions
                            .get(tenant)
                            .and_then(|items| items.get(device))
                            .is_some_and(|s| s.epoch == obs.session && s.online(at))
                        && let Some((_, p2p, relay)) = reports.get_mut(tenant)
                    {
                        *p2p += u64::from(sample.p2p_peers);
                        *relay += u64::from(sample.relay_peers);
                    }
                }
            }
            for (tenant, (online, p2p, relay)) in reports {
                let summary = serde_json::json!({
                    "ts_ms": at, "online_devices": online, "p2p_peers": p2p, "relay_peers": relay
                });
                let _ = redis
                    .set_ex(
                        &format!("meshtern:telemetry:{tenant}"),
                        &summary.to_string(),
                        5,
                    )
                    .await;
            }
            for (key, seen) in devices {
                let remaining = seen + 3000 - now();
                if remaining > 0
                    && redis
                        .set_ex(&key, &seen.to_string(), (remaining as u64).div_ceil(1000))
                        .await
                        .is_err()
                {
                    break;
                }
            }
        }
    }

    pub(crate) fn forget_tenant(&self, tenant: &str) {
        self.settings.write().take();
        self.discovery.forget(tenant);
        self.sessions.lock().remove(tenant);
        self.policies.lock().remove(tenant);
        self.probes.lock().retain(|(t, _, _), _| t != tenant);
        self.history.lock().remove(tenant);
    }

    pub fn last_probe(
        &self,
        tenant: &str,
        device: &str,
        network: &str,
        session: u64,
    ) -> Option<i64> {
        self.probes
            .lock()
            .get(&(tenant.into(), device.into(), network.into()))
            .filter(|o| o.session == session)
            .and_then(|o| o.probe)
    }

    pub fn progress(&self, tenant: &str, mut progress: Progress) -> Progress {
        let probes = self.probes.lock();
        let at = now();
        for target in &mut progress.targets {
            let latest = probes.get(&(
                tenant.into(),
                target.device_id.clone(),
                target.network_id.clone(),
            ));
            if let Some(o) = latest {
                target.last_applied_seq = target.last_applied_seq.max(o.applied);
            }
            if matches!(target.state, DeliveryState::Pending)
                && !latest.is_some_and(|o| {
                    o.session == target.session && o.probe.is_some_and(|last| last > at - 3000)
                })
            {
                target.state = DeliveryState::Offline;
            }
        }
        progress
    }

    pub(crate) fn online(&self, tenant: &str, at: i64) -> BTreeSet<String> {
        self.sessions
            .lock()
            .get(tenant)
            .into_iter()
            .flatten()
            .filter(|(_, session)| session.online(at))
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn satellite_changed(&self, scope: &Scope) {
        let mut policies = self.policies.lock();
        if policies
            .get(&scope.tenant_id)
            .is_some_and(|c| c.compiled.satellites.contains_key(&scope.device_id))
        {
            policies.remove(&scope.tenant_id);
            self.store.changed.send_modify(|n| *n += 1);
        }
    }

    fn catalog(&self, db: &Connection, s: &Scope, at: i64) -> Result<Arc<Catalog>> {
        let Some(rev) = session_revision(db, s)? else {
            db.query_row(
                "SELECT 1 FROM delivery WHERE tenant=? AND device=? AND applied IS NULL LIMIT 1",
                params![s.tenant_id, s.device_id],
                |_| Ok(()),
            )
            .optional()?
            .ok_or(DENIED)?;
            return Ok(Arc::default());
        };
        let mut policies = self.policies.lock();
        if let Some(c) = policies.get(&s.tenant_id)
            && c.rev == rev
            && c.compiled.transition.is_none_or(|next| next > at)
        {
            let sessions = self.sessions.lock();
            let tenant = sessions.get(&s.tenant_id);
            if c.compiled.satellites.iter().all(|(id, online)| {
                *online
                    == tenant
                        .and_then(|devices| devices.get(id))
                        .is_some_and(|session| session.online(at))
            }) {
                return Ok(c.clone());
            }
            self.store.changed.send_modify(|n| *n += 1);
        }
        let compiled = Policy::load(db, &s.tenant_id)?
            .compile_with_relays(at, Some(&self.online(&s.tenant_id, at)))?;
        let mut networks = BTreeMap::<String, Vec<String>>::new();
        for (d, n) in compiled.views.keys() {
            networks.entry(d.clone()).or_default().push(n.clone());
        }
        let catalog = Arc::new(Catalog {
            rev,
            compiled,
            networks,
        });
        policies.insert(s.tenant_id.clone(), catalog.clone());
        Ok(catalog)
    }

    fn open(&self, cert: &str) -> Result<(Scope, String)> {
        self.limits.sync.take(cert.to_owned())?;
        let (scope, csr, concurrent, mut sessions) = self.store.write(|db| {
            let (s, csr) = db
                .query_row(
                    "UPDATE device SET session=session+1 WHERE fingerprint=? AND status='active'
                RETURNING tenant,id,binding,session,csr",
                    [cert],
                    |r| {
                        Ok((
                            Scope {
                                tenant_id: r.get(0)?,
                                network_id: String::new(),
                                device_id: r.get(1)?,
                                binding_ver: r.get(2)?,
                                recovery_epoch: self.store.epoch,
                                session_epoch: r.get(3)?,
                            },
                            r.get(4)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(|| inactive_certificate(db, cert))?;
            session_revision(db, &s)?.ok_or(DENIED)?;
            let sessions = self.sessions.lock();
            let concurrent = sessions
                .get(&s.tenant_id)
                .and_then(|devices| devices.get(&s.device_id))
                .is_some_and(|session| session.binding == s.binding_ver);
            if concurrent {
                audit(
                    db,
                    &s.tenant_id,
                    &s.device_id,
                    "device.concurrent_login",
                    &s.device_id,
                )?;
            }
            Ok((s, csr, concurrent, sessions))
        })?;
        sessions.entry(scope.tenant_id.clone()).or_default().insert(
            scope.device_id.clone(),
            Session {
                epoch: scope.session_epoch,
                binding: scope.binding_ver,
                last_seen: now(),
            },
        );
        drop(sessions);
        self.satellite_changed(&scope);
        if concurrent {
            eprintln!(
                "Concurrent control login for device {} in tenant {}",
                scope.device_id, scope.tenant_id
            );
        }
        Ok((scope, csr))
    }

    fn close(&self, scope: &Scope) {
        self.discovery.disconnect(scope);
        let mut sessions = self.sessions.lock();
        let Some(devices) = sessions.get_mut(&scope.tenant_id) else {
            return;
        };
        if devices
            .get(&scope.device_id)
            .is_some_and(|session| session.epoch == scope.session_epoch)
        {
            devices.remove(&scope.device_id);
            drop(sessions);
            self.satellite_changed(scope);
        }
    }
}

#[tonic::async_trait]
impl Control for Center {
    type SyncStream = ReceiverStream<std::result::Result<CenterFrame, Status>>;

    async fn list_networks(
        &self,
        request: Request<wire::Empty>,
    ) -> std::result::Result<Response<wire::NetworkList>, Status> {
        let cert = certificate(&request)?;
        self.limits
            .list_networks
            .take(cert.clone())
            .map_err(status)?;
        self.store
            .read(|db| {
                let device = network::employee_device(db, &cert)?;
                let current_network_id = device.member.map(|m| m.network).unwrap_or_default();
                let networks = network::directory(db, &device.actor)?
                    .into_iter()
                    .map(|entry| wire::NetworkEntry {
                        id: entry.id,
                        name: entry.name,
                    })
                    .collect();
                Ok(Response::new(wire::NetworkList {
                    networks,
                    current_network_id,
                }))
            })
            .map_err(status)
    }

    async fn switch_network(
        &self,
        request: Request<wire::SwitchNetworkRequest>,
    ) -> std::result::Result<Response<wire::SwitchNetworkReply>, Status> {
        let cert = certificate(&request)?;
        self.limits
            .switch_network
            .take(cert.clone())
            .map_err(status)?;
        let network_id = request.into_inner().network_id;
        let switch = |db: &Connection, device: network::EmployeeDevice| {
            let online = self.online(&device.actor.tenant, now());
            network::switch(db, device, &network_id, &online)
        };
        let current = self
            .store
            .read(|db| {
                let device = network::employee_device(db, &cert)?;
                if device
                    .member
                    .as_ref()
                    .is_some_and(|m| m.network == network_id)
                {
                    return switch(db, device).map(Some);
                }
                Ok(None)
            })
            .map_err(status)?;
        let (network_name, address) = match current {
            Some(current) => current,
            None => self
                .store
                .change(|db| switch(db, network::employee_device(db, &cert)?))
                .map_err(status)?,
        };
        Ok(Response::new(wire::SwitchNetworkReply {
            network_id,
            network_name,
            address: address.to_string(),
        }))
    }

    async fn sync(
        &self,
        request: Request<Streaming<AgentFrame>>,
    ) -> std::result::Result<Response<Self::SyncStream>, Status> {
        let cert = certificate(&request)?;
        let (scope, csr) = self.open(&cert).map_err(status)?;
        let (tx, rx) = mpsc::channel(32);
        let center = self.clone();
        tokio::spawn(async move {
            let result = center
                .serve_device(
                    scope.clone(),
                    csr,
                    request.remote_addr(),
                    request.into_inner(),
                    &tx,
                )
                .await;
            center.close(&scope);
            if let Err(err) = result {
                let _ = tx.send(Err(status(err))).await;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn rotate(
        &self,
        request: Request<wire::Rotation>,
    ) -> std::result::Result<Response<wire::Registration>, Status> {
        let cert = certificate(&request)?;
        let proof = serde_json::from_slice(&request.get_ref().proof_json)
            .map_err(|_| Status::invalid_argument("Invalid proof"))?;
        let reg = enroll::rotate(&self.store, &self.ca, proof, &cert).map_err(status)?;
        Ok(Response::new(wire::Registration {
            registration_json: serde_json::to_vec(&reg)
                .map_err(|_| Status::internal("Encoding"))?,
        }))
    }

    async fn announce(
        &self,
        request: Request<wire::Endpoint>,
    ) -> std::result::Result<Response<wire::Accepted>, Status> {
        let cert = certificate(&request)?;
        let addr = request
            .get_ref()
            .socket
            .parse::<SocketAddr>()
            .map_err(|_| Status::invalid_argument("Invalid socket"))?;
        if enroll::invalid_endpoint(addr) {
            return Err(Status::invalid_argument("Invalid endpoint"));
        }
        let rev = self
            .store
            .change(|db| {
                let (tenant, rev, current) = enroll::authorize_device(db, &cert)
                    .optional()?
                    .ok_or_else(|| inactive_certificate(db, &cert))?;
                let endpoint = addr.to_string();
                if current.as_ref() == Some(&endpoint) {
                    return Ok(rev);
                }
                db.execute(
                    "UPDATE device SET endpoint=? WHERE fingerprint=?",
                    params![endpoint, cert],
                )?;
                advance(db, &tenant)
            })
            .map_err(status)?;
        Ok(Response::new(wire::Accepted { policy_rev: rev }))
    }
}
