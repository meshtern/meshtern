use crate::{
    enroll,
    error::{DENIED, Fault, Result, UNAVAILABLE, invalid},
    identity::Issuer,
    policy::{Compiled, Policy, View},
    store::{Store, advance, digest, now},
    wire::{
        self, AgentFrame, Applied, CenterFrame, Confirmation, Scope, ViewUpdate, Welcome,
        agent_frame::Event as AgentEvent, applied::Result as Outcome,
        center_frame::Event as CenterEvent, control_server::Control,
    },
};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, encode};
use parking_lot::Mutex;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

const PURPOSE: &str = "meshtern.control.v1.snapshot";
const SEQUENCE_BLOCK: u64 = 128;

#[allow(
    deprecated,
    reason = "Both TLS stacks in the cross-platform agent use the ring provider"
)]
pub fn configure_tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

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
    let service = wire::control_server::ControlServer::new(center)
        .max_encoding_message_size(16 * 1024 * 1024);
    Server::builder()
        .tls_config(tls)?
        .add_service(service)
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(socket))
        .await?;
    Ok(())
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Snapshot {
    pub scope: Scope,
    pub seq: u64,
    pub rev: u64,
    pub operations: Vec<String>,
    pub issued: i64,
    pub view: View,
    purpose: String,
    issuer: String,
}

impl Snapshot {
    fn issue(self, ca: &Issuer) -> Result<ViewUpdate> {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.issuer.clone());
        let signed_view = encode(&header, &self, &ca.signer)
            .map_err(|_| UNAVAILABLE)?
            .into_bytes();
        Ok(ViewUpdate {
            base_seq: 0,
            view_seq: self.seq,
            policy_rev: self.rev,
            full_snapshot: true,
            operation_ids: self.operations,
            signed_view,
        })
    }

    pub fn verify(update: &ViewUpdate, scope: &Scope, key: &str) -> anyhow::Result<Self> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        let token = decode::<Self>(
            std::str::from_utf8(&update.signed_view)?,
            &DecodingKey::from_ed_pem(key.as_bytes())?,
            &validation,
        )?;
        let s = token.claims;
        anyhow::ensure!(
            s.purpose == PURPOSE
                && s.issuer == digest(key)
                && token.header.kid.as_ref() == Some(&s.issuer)
                && &s.scope == scope
                && s.seq == update.view_seq
                && s.rev == update.policy_rev
                && update.full_snapshot
                && update.base_seq == 0
                && s.operations == update.operation_ids
                && s.view.local.device == scope.device_id
                && s.view.local.network == scope.network_id
                && s.view.local.binding == scope.binding_ver,
            "Snapshot does not match its signed audience or version"
        );
        Ok(s)
    }
}

struct Catalog {
    rev: u64,
    compiled: Compiled,
    networks: BTreeMap<String, Vec<String>>,
}

type Observations = BTreeMap<(String, String, String), (u64, i64)>;
#[derive(Clone)]
pub struct Center {
    pub store: Store,
    pub ca: Arc<Issuer>,
    policies: Arc<Mutex<BTreeMap<String, Arc<Catalog>>>>,
    probes: Arc<Mutex<Observations>>,
}

fn check(db: &Connection, scope: &Scope) -> Result<u64> {
    Ok(db
        .prepare_cached(
            "SELECT t.rev FROM device d JOIN tenant t ON t.id=d.tenant
        JOIN account a ON a.tenant=t.id AND a.id=d.owner WHERE t.id=? AND d.id=?
        AND d.binding=? AND d.session=? AND d.status='active' AND t.status='active' AND a.active=1
        AND (a.expires IS NULL OR a.expires>?)",
        )?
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

fn status(err: Fault) -> Status {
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
            policies: Default::default(),
            probes: Default::default(),
        }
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
            .filter(|(s, _)| *s == session)
            .map(|(_, at)| *at)
    }

    fn catalog(&self, db: &Connection, s: &Scope, at: i64) -> Result<Arc<Catalog>> {
        let rev = check(db, s)?;
        let mut policies = self.policies.lock();
        if let Some(c) = policies.get(&s.tenant_id)
            && c.rev == rev
            && c.compiled.transition.is_none_or(|next| next > at)
        {
            return Ok(c.clone());
        }
        let compiled = Policy::load(db, &s.tenant_id)?.compile(at)?;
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

    fn open(&self, cert: &str) -> Result<Scope> {
        self.store.write(|db| {
            let s = db.query_row(
                "UPDATE device SET session=session+1 WHERE fingerprint=? AND status='active'
                RETURNING tenant,id,binding,session",
                [cert],
                |r| {
                    Ok(Scope {
                        tenant_id: r.get(0)?,
                        network_id: String::new(),
                        device_id: r.get(1)?,
                        binding_ver: r.get(2)?,
                        recovery_epoch: self.store.epoch,
                        session_epoch: r.get(3)?,
                    })
                },
            )?;
            check(db, &s)?;
            Ok(s)
        })
    }

    fn snapshot(
        &self,
        scope: &Scope,
        catalog: &Catalog,
        view: &View,
        at: i64,
        sub: &mut Subscription,
        pending: bool,
    ) -> Result<ViewUpdate> {
        let s = scope;
        // Source-only changes can use the session's durable reservation. Executor
        // changes and pending deliveries must still bind receipts in SQLite.
        sub.use_reserved = !pending
            && sub.acknowledged
            && sub.seq < sub.reserved
            && sub
                .view
                .as_ref()
                .is_some_and(|old| old.incoming == view.incoming && old.transit == view.transit);
        let (seq, operations) = match sub.use_reserved {
            true => (sub.seq+1,Vec::new()),
            false => self.store.write(|db| {
            if check(db, s)? != catalog.rev {
                return Err(invalid("STALE_COMPILE"));
            }
            let reserved = db.query_row(
                "INSERT INTO cursor(tenant,network,device,seq) VALUES(?,?,?,?)
                ON CONFLICT(tenant,network,device) DO UPDATE SET seq=seq+excluded.seq RETURNING seq",
                params![s.tenant_id, s.network_id, s.device_id, SEQUENCE_BLOCK],
                |r| r.get::<_, u64>(0),
            )?;
            let seq = reserved - SEQUENCE_BLOCK + 1;
            let mut operations = db
                .prepare_cached(
                    "UPDATE delivery SET epoch=?,binding=?,session=?,seq=?,reason=NULL
                WHERE tenant=? AND device=? AND network=? AND applied IS NULL RETURNING operation",
                )?
                .query_map(
                    params![
                        s.recovery_epoch,
                        s.binding_ver,
                        s.session_epoch,
                        seq,
                        s.tenant_id,
                        s.device_id,
                        s.network_id
                    ],
                    |r| r.get(0),
                )?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            operations.sort();
            sub.reserved = reserved;
            Ok((seq, operations))
        })?,
        };
        Snapshot {
            scope: scope.clone(),
            seq,
            rev: catalog.rev,
            operations,
            issued: at,
            view: view.clone(),
            purpose: PURPOSE.into(),
            issuer: digest(&self.ca.verify_key),
        }
        .issue(&self.ca)
    }

    fn applied(&self, s: &Scope, ack: &Applied) -> Result<()> {
        self.store.write(|db|{
            check(db,s)?;
            if ack.result()!=Outcome::Applied {
                db.execute("UPDATE delivery SET reason=? WHERE tenant=? AND device=? AND network=?
                    AND session=? AND seq=? AND applied IS NULL",
                    params![ack.result().as_str_name(),s.tenant_id,s.device_id,s.network_id,s.session_epoch,ack.view_seq])?;
                return Ok(())
            }
            db.execute("UPDATE cursor SET applied=?1 WHERE tenant=?2 AND device=?3 AND network=?4 AND seq>=?1 AND applied<?1",
                params![ack.view_seq,s.tenant_id,s.device_id,s.network_id])?;
            if !ack.operation_id.is_empty(){
                db.execute("UPDATE delivery SET applied=?,reason=NULL WHERE tenant=? AND device=? AND network=?
                    AND operation=? AND epoch=? AND binding=? AND session=? AND seq=? AND applied IS NULL",
                    params![now(),s.tenant_id,s.device_id,s.network_id,ack.operation_id,s.recovery_epoch,
                        s.binding_ver,s.session_epoch,ack.view_seq])?;
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct Subscription {
    view: Option<View>,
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

type Output = mpsc::Sender<std::result::Result<CenterFrame, Status>>;

async fn send(tx: &Output, s: &Scope, event: CenterEvent) -> Result<()> {
    tx.send(Ok(CenterFrame {
        scope: Some(s.clone()),
        event: Some(event),
    }))
    .await
    .map_err(|_| DENIED)
}

impl Center {
    async fn serve_device(
        &self,
        s: Scope,
        mut input: Streaming<AgentFrame>,
        tx: &Output,
    ) -> Result<()> {
        let mut changed = self.store.changed.subscribe();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut subscriptions = BTreeMap::<String, Subscription>::new();
        let mut previous = None;
        let mut refresh = true;
        loop {
            let frame = match refresh {
                true => None,
                false => tokio::select! {
                    incoming=input.message()=>Some(incoming.map_err(|_|DENIED)?.ok_or(DENIED)?),
                    _=tick.tick()=>None,
                    _=changed.changed()=>None,
                    _=tx.closed()=>return Ok(()),
                },
            };
            refresh = false;
            let at = now();
            let catalog = self.store.read(|db| self.catalog(db, &s, at))?;
            let networks = catalog
                .networks
                .get(&s.device_id)
                .cloned()
                .unwrap_or_default();
            if previous.as_ref() != Some(&networks) {
                subscriptions.retain(|n, _| networks.contains(n));
                for n in &networks {
                    subscriptions.entry(n.clone()).or_default();
                }
                send(
                    tx,
                    &s,
                    CenterEvent::Welcome(Welcome {
                        networks: networks.clone(),
                    }),
                )
                .await?;
                previous = Some(networks);
            }
            let mut probe = None;
            if let Some(frame) = frame {
                let scope = frame.scope.ok_or(DENIED)?;
                let n = scope.network_id.clone();
                if scope
                    != (Scope {
                        network_id: n.clone(),
                        ..s.clone()
                    })
                {
                    return Err(DENIED);
                }
                let Some(sub) = subscriptions.get_mut(&n) else {
                    continue;
                };
                match frame.event.ok_or(DENIED)? {
                    AgentEvent::Resume(_) => {
                        sub.resumed = true;
                        sub.renew = 0;
                    }
                    AgentEvent::Applied(ack) => {
                        if ack.view_seq != sub.seq {
                            continue;
                        }
                        if !ack.operation_id.is_empty()
                            && !sub.operations.contains(&ack.operation_id)
                        {
                            continue;
                        }
                        if !sub.use_reserved {
                            self.applied(&scope, &ack)?;
                        }
                        if ack.result() == Outcome::Applied {
                            sub.operations.retain(|op| op != &ack.operation_id);
                            sub.acknowledged = sub.operations.is_empty();
                        }
                        if ack.result() == Outcome::ResyncRequired {
                            sub.renew = 0
                        }
                    }
                    AgentEvent::Probe(p) => {
                        if !sub.resumed || p.nonce.len() != 16 {
                            continue;
                        }
                        if p.last_applied_seq != sub.seq && at - sub.sent_at >= 2_000 {
                            sub.renew = 0
                        }
                        self.probes.lock().insert(
                            (s.tenant_id.clone(), s.device_id.clone(), n),
                            (s.session_epoch, at),
                        );
                        probe = Some((scope, p.nonce));
                    }
                }
            }

            for (network, sub) in subscriptions.iter_mut().filter(|(_, sub)| sub.resumed) {
                let scope = Scope {
                    network_id: network.clone(),
                    ..s.clone()
                };
                let view = &catalog.compiled.views[&(s.device_id.clone(), network.clone())];
                let pending = sub.rev != catalog.rev && self.store.read(|db| {
                    if check(db, &scope)? != catalog.rev {
                        return Ok(true);
                    }
                    Ok(db.prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM delivery WHERE tenant=? AND device=? AND network=? AND applied IS NULL)"
                    )?.query_row(params![s.tenant_id, s.device_id, network], |r| r.get::<_, bool>(0))?)
                })?;
                if !pending && sub.renew > at && sub.view.as_ref() == Some(view) {
                    sub.rev = catalog.rev;
                    continue;
                }
                let update = match self.snapshot(&scope, &catalog, view, at, sub, pending) {
                    Ok(u) => u,
                    Err(e) if e.1 == "STALE_COMPILE" => {
                        refresh = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };
                sub.rev = catalog.rev;
                sub.acknowledged = false;
                sub.seq = update.view_seq;
                sub.sent_at = at;
                sub.operations = update.operation_ids.clone();
                sub.view = Some(view.clone());
                let spread = scope
                    .device_id
                    .bytes()
                    .fold(0u64, |sum, b| sum.wrapping_mul(31).wrapping_add(b as u64))
                    % 20;
                sub.renew = at + view.renew_in_ms() * (100 - spread as i64) / 100;
                #[cfg(all(feature = "lab", debug_assertions))]
                if std::env::var("MESHTERN_LAB_HOLD_RENEWAL")
                    .is_ok_and(|value| value == "*" || value == view.local.address.to_string())
                {
                    sub.renew = i64::MAX;
                }
                send(tx, &scope, CenterEvent::Update(update)).await?;
            }
            if let Some((scope, nonce)) = probe
                && !refresh
            {
                let required_seq = subscriptions[&scope.network_id].seq;
                send(
                    tx,
                    &scope,
                    CenterEvent::Confirmation(Confirmation {
                        nonce,
                        required_seq,
                        server_time_ms: at,
                    }),
                )
                .await?;
            }
        }
    }
}

#[tonic::async_trait]
impl Control for Center {
    type SyncStream = ReceiverStream<std::result::Result<CenterFrame, Status>>;

    async fn sync(
        &self,
        request: Request<Streaming<AgentFrame>>,
    ) -> std::result::Result<Response<Self::SyncStream>, Status> {
        let scope = self.open(&certificate(&request)?).map_err(status)?;
        let (tx, rx) = mpsc::channel(32);
        let center = self.clone();
        tokio::spawn(async move {
            if let Err(err) = center.serve_device(scope, request.into_inner(), &tx).await {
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
        if addr.ip().is_unspecified() || addr.ip().is_multicast() || addr.port() == 0 {
            return Err(Status::invalid_argument("Invalid endpoint"));
        }
        let rev=self.store.change(|db|{
            let t:String=db.query_row("UPDATE device SET endpoint=? WHERE fingerprint=? AND status='active' RETURNING tenant",
                params![addr.to_string(),cert],|r|r.get(0))?;
            advance(db,&t)
        }).map_err(status)?;
        Ok(Response::new(wire::Accepted { policy_rev: rev }))
    }
}
