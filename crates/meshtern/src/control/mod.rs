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
use anyhow::Context;
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, params};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

#[derive(Debug)]
struct ServerKey(RwLock<Arc<CertifiedKey>>);

impl rustls::server::ResolvesServerCert for ServerKey {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().clone())
    }
}

fn server_key(root: &Path) -> anyhow::Result<Arc<CertifiedKey>> {
    Ok(Arc::new(CertifiedKey::from_der(
        vec![CertificateDer::from_pem_file(root.join("server.pem"))?],
        PrivateKeyDer::from_pem_file(root.join("server.key"))?,
        rustls::crypto::CryptoProvider::get_default().context("TLS not configured")?,
    )?))
}

fn employee_device(db: &Connection, cert: &str) -> Result<network::EmployeeDevice> {
    let current: String = db
        .query_row(
            "SELECT fingerprint FROM device WHERE status='active'
        AND (fingerprint=?1 OR (prev_fingerprint=?1 AND prev_expires>?2))",
            params![cert, now()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(DENIED)?;
    network::employee_device(db, &current)
}

pub async fn listen(
    center: Center,
    root: std::path::PathBuf,
    socket: tokio::net::TcpListener,
) -> anyhow::Result<()> {
    use futures::StreamExt;
    use tonic::transport::Server;
    center.webhooks.start(&center.store);
    let mut reload = center.tls_reload.subscribe();
    let initial = center
        .store
        .read(|_| server_key(&root).map_err(|_| UNAVAILABLE))?;
    let key = Arc::new(ServerKey(RwLock::new(initial)));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(root.join("ca.pem"))?)?;
    let provider = rustls::crypto::CryptoProvider::get_default().context("TLS not configured")?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(key.clone());
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    // Tonic implements Connected for TlsStream<TcpStream>, including peer certificates.
    let address = socket.local_addr()?;
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(socket)
        .filter_map(|tcp| async { crate::client::listener_result(tcp).await.transpose() })
        .map(move |tcp| {
            let acceptor = acceptor.clone();
            async move {
                let tcp = tcp?;
                tcp.set_nodelay(true)?;
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await?
            }
        })
        .buffer_unordered(256);
    let discovery = center.discovery.clone();
    let udp = tokio::net::UdpSocket::bind(address).await;
    let service = wire::control_server::ControlServer::new(center.clone())
        .max_encoding_message_size(16 * 1024 * 1024);
    let server = Server::builder()
        .add_service(service)
        .serve_with_incoming(incoming);
    let server = async {
        tokio::select! {
            result = server => result,
            _ = center.sample_telemetry() => unreachable!(),
            _ = async {
                while reload.changed().await.is_ok() {
                    match center.store.read(|_| server_key(&root).map_err(|_| UNAVAILABLE)) {
                        Ok(next) => *key.0.write() = next,
                        Err(error) => eprintln!("gRPC certificate reload failed: {error}"),
                    }
                }
            } => unreachable!(),
            _ = center.maintain_certificates() => unreachable!(),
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
    router_input: Option<RouterObservation>,
}

struct RouterObservation {
    at: i64,
    rev: u64,
    summary: serde_json::Value,
    grants: BTreeMap<String, Vec<serde_json::Value>>,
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
    pub(crate) webhooks: Arc<crate::domain::webhooks::Queue>,
    pub(crate) auth_denied: Arc<Mutex<BTreeMap<String, std::sync::atomic::AtomicU64>>>,
    pub(crate) tls_reload: watch::Sender<u64>,
    pub ca: Arc<Issuer>,
    pub trusted_proxies: Arc<[ipnet::IpNet]>,
    pub control_port: u16,
    pub public_grpc: Option<reqwest::Url>,
    pub public_url: Option<reqwest::Url>,
    pub(crate) settings: Arc<RwLock<Option<crate::domain::settings::Runtime>>>,
    pub(crate) limits: Arc<Limits>,
    announce_limit: Arc<crate::limits::RateLimit<String>>,
    pub(crate) redis: Option<Arc<Redis>>,
    pub(crate) captcha: Arc<Mutex<Captcha>>,
    sessions: Arc<Mutex<Sessions>>,
    policies: Arc<Mutex<BTreeMap<String, Arc<Catalog>>>>,
    probes: Arc<Mutex<Observations>>,
    history: Arc<Mutex<BTreeMap<String, telemetry::History>>>,
    discovery: Arc<discovery::Directory>,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum RouterSupport {
    #[default]
    None,
    Presets,
    Ports,
}

impl RouterSupport {
    fn accepts(self, id: &str) -> bool {
        match self {
            Self::None => false,
            Self::Presets => crate::policy::Service::ROUTER_PRESETS.contains(&id),
            Self::Ports => crate::policy::Service::valid_router_id(id),
        }
    }
}

#[derive(Default)]
struct Subscription {
    view: Option<View>,
    router_input: RouterSupport,
    subnet_gateway: bool,
    unsupported: BTreeSet<String>,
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
        AND d.status='active' AND t.status='active'
        AND (d.prev_expires IS NULL OR d.prev_expires>?5)",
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
            "SELECT status FROM device WHERE fingerprint=?1 OR (prev_fingerprint=?1 AND prev_expires>?2)",
            params![fingerprint, now()],
            |row| row.get::<_, String>(0),
        )
        .optional()
    {
        Ok(Some(status)) if status == "disabled" => Fault(DENIED.0, "DEVICE_DISABLED"),
        Ok(Some(status)) if status == "active" => DENIED,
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
            webhooks: Arc::new(crate::domain::webhooks::Queue::new(&store)),
            auth_denied: Default::default(),
            store,
            ca: Arc::new(issuer),
            tls_reload: watch::channel(0).0,
            trusted_proxies: Default::default(),
            control_port: 28444,
            public_grpc: None,
            public_url: None,
            settings: Default::default(),
            limits: Default::default(),
            announce_limit: Arc::new(crate::limits::RateLimit::new(6, Duration::from_secs(10))),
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

    pub(crate) fn server_metadata(&self) -> Result<crate::identity::CertMeta> {
        let pem =
            std::fs::read_to_string(self.store.home.join("server.pem")).map_err(|_| UNAVAILABLE)?;
        crate::identity::cert_metadata(&pem).map_err(|_| UNAVAILABLE)
    }

    pub(crate) fn renew_server(
        &self,
        manual: Option<(&crate::auth::Actor, Vec<String>)>,
    ) -> Result<crate::identity::CertMeta> {
        self.store.write(|db| {
            let current = self.server_metadata()?;
            let (hosts, tenants, actor, action) = match manual {
                Some((a, hosts)) => {
                    if db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM tenant WHERE id!=? AND status!='deleted')",
                        [&a.tenant],
                        |r| r.get::<_, bool>(0),
                    )? {
                        return Err(crate::error::conflict("REISSUE_REQUIRES_SINGLE_TENANT"));
                    }
                    (
                        hosts,
                        vec![a.tenant.clone()],
                        a.id.as_str(),
                        "cert.server_reissued",
                    )
                }
                None => {
                    if current.days_remaining >= 30 {
                        return Ok(current);
                    }
                    let mut query = db.prepare(
                        "SELECT t.id, s.auto_rotate_certs FROM tenant t
                         JOIN settings s ON t.id=s.tenant WHERE t.status='active'",
                    )?;
                    let tenants = query
                        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    if !tenants.is_empty() && !tenants.iter().any(|(_, enabled)| *enabled) {
                        return Ok(current);
                    }
                    let ids = tenants.into_iter().map(|(id, _)| id).collect();
                    (vec![], ids, "system", "cert.server_auto_renewed")
                }
            };
            let hosts = match hosts.is_empty() {
                true => current.sans,
                false => hosts,
            };
            let meta = self
                .ca
                .reissue_server(&self.store.home, hosts)
                .map_err(|e| match e.to_string().as_str() {
                    "INVALID_HOSTS" => crate::error::invalid("INVALID_HOSTS"),
                    _ => UNAVAILABLE,
                })?;
            self.tls_reload.send_modify(|v| *v += 1);
            for tenant in tenants {
                crate::store::audit_event(
                    db,
                    &tenant,
                    actor,
                    action,
                    "server",
                    "ok",
                    &crate::store::audit_source_ip(),
                    &serde_json::json!({"sans":meta.sans}),
                )?;
            }
            Ok(meta)
        })
    }

    async fn maintain_certificates(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(12 * 3600));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = self.renew_server(None) {
                eprintln!("Server certificate renewal failed: {error}");
                let _ = self.store.read(|db| {
                    let mut query = db.prepare("SELECT id FROM tenant WHERE status='active'")?;
                    for tenant in query.query_map([], |r| r.get::<_, String>(0))? {
                        self.webhooks.emit(&tenant?, "cert.renew_failed", "server");
                    }
                    Ok(())
                });
            }
        }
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

    pub(crate) fn router_input(
        &self,
        tenant: &str,
        device: &str,
        network: &str,
        session: u64,
    ) -> Option<serde_json::Value> {
        self.probes
            .lock()
            .get(&(tenant.into(), device.into(), network.into()))
            .filter(|o| o.session == session)
            .and_then(|o| o.router_input.as_ref())
            .filter(|input| input.at > now() - 3000)
            .map(|input| input.summary.clone())
    }

    pub(crate) fn router_grants(
        &self,
        tenant: &str,
        targets: &[telemetry::Target],
        rev: u64,
        active: &[&String],
    ) -> BTreeMap<String, Vec<serde_json::Value>> {
        let mut grants = BTreeMap::new();
        let at = now();
        let probes = self.probes.lock();
        for target in targets {
            for network in &target.networks {
                if let Some(obs) = probes.get(&(tenant.into(), target.id.clone(), network.clone()))
                    && obs.session == target.session
                    && let Some(input) = &obs.router_input
                    && input.rev == rev
                    && input.at > at - 3000
                {
                    for (rule, services) in &input.grants {
                        if active.contains(&rule) {
                            grants.insert(rule.clone(), services.clone());
                        }
                    }
                }
            }
        }
        grants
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

    fn report_wireguard_key(&self, s: &Scope, key: &str) -> Result<()> {
        crate::identity::wireguard_key(key).ok_or(DENIED)?;
        self.store.change(|db| {
            db.execute("INSERT INTO satellite_meta(tenant,device,updated_at,wireguard_public_key)
                SELECT tenant,id,?1,?2 FROM device d WHERE tenant=?3 AND id=?4 AND binding=?5 AND session=?6
                AND status='active' AND EXISTS(SELECT 1 FROM json_each(d.tags) WHERE value='gateway')
                ON CONFLICT(tenant,device) DO UPDATE SET wireguard_public_key=excluded.wireguard_public_key,
                updated_at=excluded.updated_at WHERE wireguard_public_key IS NOT excluded.wireguard_public_key",
                params![now(),key,s.tenant_id,s.device_id,s.binding_ver,s.session_epoch])?;
            Ok(())
        })
    }

    fn open(&self, cert: &str) -> Result<(Scope, String)> {
        self.limits.sync.take(cert.to_owned())?;
        let (scope, csr, concurrent, mut sessions) = self.store.write(|db| {
            let (s, csr) = db
                .query_row(
                    "UPDATE device SET session=session+1,
                     rotate_requested=iif(fingerprint=?1,rotate_requested,1),
                     prev_fingerprint=iif(fingerprint=?1,NULL,prev_fingerprint),
                     prev_expires=iif(fingerprint=?1,NULL,prev_expires),
                     prev_csr=iif(fingerprint=?1,NULL,prev_csr),
                     prev_data_key=iif(fingerprint=?1,NULL,prev_data_key)
                     WHERE status='active' AND (fingerprint=?1 OR (prev_fingerprint=?1 AND prev_expires>?2))
                     RETURNING tenant,id,binding,session,coalesce(prev_csr,csr)",
                    params![cert,now()],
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
                let device = employee_device(db, &cert)?;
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
                let device = employee_device(db, &cert)?;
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
                .change(|db| switch(db, employee_device(db, &cert)?))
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

    async fn challenge(
        &self,
        request: Request<wire::Empty>,
    ) -> std::result::Result<Response<wire::ChallengeReply>, Status> {
        let cert = certificate(&request)?;
        self.limits.challenge.take(cert.clone()).map_err(status)?;
        self.store
            .read(|db| {
                enroll::authorize_device(db, &cert)
                    .optional()?
                    .ok_or_else(|| inactive_certificate(db, &cert))
            })
            .map_err(status)?;
        let challenge = enroll::challenge(&self.store, &self.ca).map_err(status)?;
        Ok(Response::new(wire::ChallengeReply {
            challenge_json: serde_json::to_vec(&challenge)
                .map_err(|_| Status::internal("Encoding"))?,
        }))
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
        self.announce_limit.take(cert.clone()).map_err(status)?;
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
                    "UPDATE device SET endpoint=?1 WHERE status='active'
                     AND (fingerprint=?2 OR (prev_fingerprint=?2 AND prev_expires>?3))",
                    params![endpoint, cert, now()],
                )?;
                advance(db, &tenant)
            })
            .map_err(status)?;
        Ok(Response::new(wire::Accepted { policy_rev: rev }))
    }
}
