use crate::{
    identity::{Challenge, Intent, Keys, Proof},
    lease::{Live, Networks, Time},
    store::{directory, id, write_file},
    wire::{
        self, AgentFrame, Applied, Resume, Scope, agent_frame::Event, applied::Result as Outcome,
        center_frame::Event as Received, control_client::ControlClient,
    },
};
use anyhow::{Context, Result, ensure};
use parking_lot::RwLock;
use reqwest::Url;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Clone, Serialize, Deserialize)]
pub struct Membership {
    pub id: String,
    pub network: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Registration {
    #[serde(default)]
    pub tenant: String,
    pub request: String,
    pub status: String,
    pub device: Option<String>,
    pub certificate: Option<String>,
    pub binding: u64,
    pub epoch: u64,
    pub verify_key: String,
    pub memberships: Vec<Membership>,
}

#[allow(
    deprecated,
    reason = "Both TLS stacks in the cross-platform agent use the ring provider"
)]
pub fn configure_tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Remote {
    pub https: String,
    pub grpc: String,
    pub ca: String,
}

#[derive(Deserialize)]
pub struct Bootstrap {
    pub initialized: bool,
    pub suspended: bool,
    pub organization: Option<String>,
    pub captcha_required: bool,
    #[serde(default)]
    pub oidc_enabled: bool,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub public_grpc: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
}

#[derive(Deserialize)]
pub struct Captcha {
    pub id: String,
    pub svg: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Login<T> {
    Challenge {
        mfa_required: bool,
        mfa_token: String,
    },
    SignedIn(T),
}

#[derive(Debug)]
pub struct Rejection {
    pub status: reqwest::StatusCode,
    pub code: String,
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status, self.code)
    }
}

fn origin(input: &str) -> Result<Url> {
    let authority = input.strip_prefix("https://").context("INVALID_URL")?;
    let url = Url::parse(input).context("INVALID_URL")?;
    ensure!(
        !authority.trim_end_matches('/').contains(['/', '@', '\\'])
            && url.host().is_some()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "INVALID_URL"
    );
    Ok(url)
}

fn connection(input: &str) -> Result<(Url, Option<String>)> {
    if !input.starts_with("meshtern://") {
        return Ok((origin(input)?, None));
    }
    let link = Url::parse(input).context("INVALID_URL")?;
    ensure!(
        input.starts_with("meshtern://connect?") && link.fragment().is_none(),
        "INVALID_URL"
    );
    let mut server = None;
    let mut grpc = None;
    for (key, value) in link.query_pairs() {
        match key.as_ref() {
            "server" if server.is_none() => server = Some(origin(&value)?),
            "grpc" if grpc.is_none() => grpc = Some(value.into_owned()),
            _ => anyhow::bail!("INVALID_URL"),
        }
    }
    Ok((server.context("INVALID_URL")?, grpc))
}

fn root_certificate(pem: &str) -> Result<reqwest::Certificate> {
    let pem = pem.trim();
    ensure!(
        pem.starts_with("-----BEGIN CERTIFICATE-----")
            && pem.ends_with("-----END CERTIFICATE-----")
            && !pem[1..].contains("-----BEGIN "),
        "INVALID_CA"
    );
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).context("INVALID_CA")?;
    webpki::anchor_from_trusted_cert(&der).context("INVALID_CA")?;
    reqwest::Certificate::from_pem(pem.as_bytes()).context("INVALID_CA")
}

impl Remote {
    fn client(ca: Option<reqwest::Certificate>) -> Result<reqwest::Client> {
        let builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15));
        let builder = match ca {
            Some(root) => builder.add_root_certificate(root),
            None => builder,
        };
        Ok(builder.build()?)
    }

    pub fn http(&self) -> Result<reqwest::Client> {
        Self::client(Some(reqwest::Certificate::from_pem(self.ca.as_bytes())?))
    }

    pub async fn discover(
        server: &str,
        grpc_override: Option<&str>,
        ca_override: Option<&str>,
    ) -> Result<(Self, Bootstrap)> {
        let (server, linked_grpc) = connection(server.trim())?;
        let https = server.origin().ascii_serialization();
        let grpc = grpc_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(linked_grpc.as_deref().filter(|s| !s.is_empty()))
            .map(origin)
            .transpose()?;
        let ca = ca_override.filter(|pem| !pem.trim().is_empty());
        let response = Self::client(ca.map(root_certificate).transpose()?)?
            .get(format!("{https}/api/v1/bootstrap/status"))
            .send()
            .await?;
        let bootstrap: Bootstrap = Self::response(response).await?;
        let grpc = match (grpc, bootstrap.public_grpc.as_deref()) {
            (Some(url), _) => url.origin().ascii_serialization(),
            (None, Some(endpoint)) => origin(endpoint)?.origin().ascii_serialization(),
            (None, None) => format!("https://{}:28444", server.host_str().unwrap()),
        };
        let ca = match ca {
            Some(pem) => pem,
            None => {
                let pem = bootstrap.ca_pem.as_deref().context("CA_REQUIRED")?;
                root_certificate(pem)?;
                pem
            }
        };
        Ok((
            Self {
                https,
                grpc,
                ca: ca.to_owned(),
            },
            bootstrap,
        ))
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self
            .http()?
            .get(format!("{}/api/v1/{path}", self.https))
            .send()
            .await?;
        Self::response(response).await
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &str, input: impl Serialize) -> Result<T> {
        let response = self
            .http()?
            .post(format!("{}/api/v1/{path}", self.https))
            .json(&input)
            .send()
            .await?;
        Self::response(response).await
    }

    async fn response<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
        if let Err(error) = response.error_for_status_ref() {
            #[derive(Deserialize)]
            struct Fault {
                code: String,
            }
            let status = response.status();
            let body = response.text().await?;
            if let Ok(fault) = serde_json::from_str::<Fault>(&body) {
                return Err(error).context(Rejection {
                    status,
                    code: fault.code,
                });
            }
            return Err(error).context(format!("{status} {body}"));
        }
        ensure!(response.status().is_success(), "Unexpected HTTP redirect");
        Ok(response.json().await?)
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Profile {
    pub remote: Remote,
    pub intent: Intent,
    pub keys: Keys,
    pub registration: Registration,
}

impl Profile {
    pub fn load(home: &Path) -> Result<Self> {
        let profile: Self = serde_json::from_slice(&fs::read(home.join("device.json"))?)?;
        ensure!(
            profile.registration.status == "active",
            "Enrollment pending approval"
        );
        Ok(profile)
    }

    pub fn save(&self, home: &Path) -> Result<()> {
        write_file(&home.join("device.json"), serde_json::to_vec(self)?)
    }

    pub async fn enroll(
        home: &Path,
        remote: Remote,
        tenant: Option<String>,
        name: String,
        endpoint: Option<SocketAddr>,
        credential: String,
    ) -> Result<Registration> {
        directory(home)?;
        ensure!(
            !home.join("device.json").exists(),
            "Already registered. Rotate or use a new device directory"
        );
        let pending = home.join("pending.json");
        let (mut intent, keys) = match pending.is_file() {
            true => {
                let (mut intent, keys): (Intent, Keys) =
                    serde_json::from_slice(&fs::read(&pending)?)?;
                if intent.tenant.is_none() {
                    intent.tenant.clone_from(&tenant);
                }
                ensure!(
                    intent.tenant == tenant && intent.name == name && intent.endpoint == endpoint,
                    "Pending registration differs"
                );
                (intent, keys)
            }
            false => {
                let keys = Keys::generate()?;
                let intent = Intent {
                    tenant,
                    name,
                    request: id(),
                    os: std::env::consts::OS.into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    endpoint,
                    csr: keys.csr.clone(),
                    data_key: keys.public.clone(),
                    rotation: None,
                };
                write_file(&pending, serde_json::to_vec(&(&intent, &keys))?)?;
                (intent, keys)
            }
        };
        let challenge: Challenge = remote.post("challenge", ()).await?;
        let proof = Proof::create(intent.clone(), credential, challenge, &keys, None)?;
        let registration: Registration = remote.post("enroll", proof).await?;
        if registration.device.is_some() {
            intent
                .tenant
                .get_or_insert_with(|| registration.tenant.clone());
            Self {
                remote,
                intent,
                keys,
                registration: registration.clone(),
            }
            .save(home)?;
            fs::remove_file(pending)?;
        }
        Ok(registration)
    }

    pub fn endpoint(&self) -> Result<Endpoint> {
        let cert = self
            .registration
            .certificate
            .as_deref()
            .context("Missing device certificate")?;
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&self.remote.ca))
            .identity(Identity::from_pem(cert, &self.keys.control));
        Ok(Endpoint::from_shared(self.remote.grpc.clone())?
            .tls_config(tls)?
            .connect_timeout(Duration::from_secs(5))
            .tcp_nodelay(true))
    }

    pub async fn channel(&self) -> Result<ControlClient<Channel>> {
        Ok(ControlClient::new(self.endpoint()?.connect().await?)
            .max_decoding_message_size(16 * 1024 * 1024))
    }

    pub async fn list_networks(&self) -> Result<(Vec<(String, String)>, String)> {
        Self::list_networks_with(self.channel().await?).await
    }

    pub(crate) async fn list_networks_with(
        mut rpc: ControlClient<Channel>,
    ) -> Result<(Vec<(String, String)>, String)> {
        let reply = tokio::time::timeout(Duration::from_secs(5), rpc.list_networks(wire::Empty {}))
            .await??
            .into_inner();
        Ok((
            reply.networks.into_iter().map(|n| (n.id, n.name)).collect(),
            reply.current_network_id,
        ))
    }

    pub async fn switch_network(&self, network_id: &str) -> Result<(String, String, Ipv4Addr)> {
        Self::switch_network_with(self.channel().await?, network_id).await
    }

    pub(crate) async fn switch_network_with(
        mut rpc: ControlClient<Channel>,
        network_id: &str,
    ) -> Result<(String, String, Ipv4Addr)> {
        let request = wire::SwitchNetworkRequest {
            network_id: network_id.into(),
        };
        let reply = tokio::time::timeout(Duration::from_secs(10), rpc.switch_network(request))
            .await??
            .into_inner();
        Ok((reply.network_id, reply.network_name, reply.address.parse()?))
    }

    pub async fn rotate(&self, home: &Path) -> Result<Registration> {
        let keys = Keys::generate()?;
        let intent = Intent {
            data_key: keys.public.clone(),
            csr: keys.csr.clone(),
            request: id(),
            rotation: self.registration.device.clone(),
            ..self.intent.clone()
        };
        let challenge = self.remote.post("challenge", ()).await?;
        let proof = Proof::create(
            intent.clone(),
            String::new(),
            challenge,
            &keys,
            Some(&self.keys),
        )?;
        let mut rpc = self.channel().await?;
        let message = rpc
            .rotate(wire::Rotation {
                proof_json: serde_json::to_vec(&proof)?,
            })
            .await?
            .into_inner();
        let registration: Registration = serde_json::from_slice(&message.registration_json)?;
        Self {
            remote: self.remote.clone(),
            intent,
            keys,
            registration: registration.clone(),
        }
        .save(home)?;
        Ok(registration)
    }
}

pub type State = Arc<RwLock<Networks>>;

async fn send(tx: &mpsc::Sender<AgentFrame>, scope: &Scope, event: Event) -> Result<()> {
    tx.send(AgentFrame {
        scope: Some(scope.clone()),
        event: Some(event),
    })
    .await?;
    Ok(())
}

pub async fn sync(
    profile: &Profile,
    state: &State,
    install: impl Fn(&Networks) -> Result<()>,
) -> Result<()> {
    stream(
        profile.channel().await?,
        profile,
        state,
        None,
        |_, _, _| {},
        |nets, _| install(nets),
    )
    .await
}

pub async fn stream(
    mut rpc: ControlClient<Channel>,
    profile: &Profile,
    state: &State,
    discovery: Option<(&tokio::net::UdpSocket, SocketAddr)>,
    observe: impl Fn(&Live, Time, &mut wire::Probe),
    install: impl Fn(&Networks, Option<&str>) -> Result<()>,
) -> Result<()> {
    let (tx, rx) = mpsc::channel(64);
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), rpc.sync(ReceiverStream::new(rx)))
            .await
            .context("Control handshake timed out")??
            .into_inner();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let reg = &profile.registration;
    let mut session = None;
    let mut joined = Time::sample().tick;
    loop {
        let frame = tokio::select! {
            frame=stream.message()=>frame?.context("Control stream closed")?,
            _=tick.tick()=>{
                let probes = {
                    let mut guard = state.write();
                    let at = Time::sample();
                    // One healthy membership keeps the multiplexed control stream alive.
                    let empty = session.is_some() && guard.by_id.is_empty();
                    let online = guard.by_id.values().any(|net| {
                        Some(net.scope.session_epoch) == session
                            && net.current.as_ref().is_some_and(|view| view.online(at))
                    });
                    ensure!(empty || online || at.tick - joined < 3000, "All control probes timed out");
                    guard.by_id.values_mut()
                        .filter(|net| Some(net.scope.session_epoch) == session)
                        .map(|net| {
                            let mut probe = net.probe(at);
                            if let Some(live) = net.current.as_ref()
                                .filter(|live| !live.suspended && !live.resuming)
                            {
                                observe(live, at, &mut probe);
                            }
                            (net.scope.clone(), probe)
                        })
                        .collect::<Vec<_>>()
                };
                for (scope, probe) in probes {
                    send(&tx, &scope, Event::Probe(probe)).await?;
                }
                continue
            }
        };
        let scope = frame.scope.context("Missing scope")?;
        ensure!(
            Some(&scope.tenant_id) == profile.intent.tenant.as_ref()
                && reg.device.as_ref() == Some(&scope.device_id)
                && reg.binding == scope.binding_ver
                && reg.epoch == scope.recovery_epoch
                && session.is_none_or(|s| s == scope.session_epoch),
            "Invalid scope"
        );
        let event = frame.event.context("Missing event")?;
        if let Received::Welcome(w) = event {
            // The initial join sends a probe. Start periodic probes one interval later.
            if session.is_none() {
                tick.reset();
            }
            session = Some(scope.session_epoch);
            joined = Time::sample().tick;
            let joins = state.write().welcome(&scope, &w.networks)?;
            install(&state.read(), w.tunnel_certificate.as_deref())?;
            for withdrawal in w.withdrawals {
                ensure!(
                    !w.networks.contains(&withdrawal.network_id),
                    "Conflicting membership update"
                );
                let removed = Scope {
                    network_id: withdrawal.network_id,
                    ..scope.clone()
                };
                for operation_id in withdrawal.operation_ids {
                    let ack = Applied {
                        view_seq: withdrawal.view_seq,
                        operation_id,
                        result: Outcome::Applied.into(),
                        ..Default::default()
                    };
                    send(&tx, &removed, Event::Applied(ack)).await?;
                }
            }
            for s in joins {
                let probe = state
                    .write()
                    .by_id
                    .get_mut(&s.network_id)
                    .unwrap()
                    .probe(Time::sample());
                let last_applied_seq = probe.last_applied_seq;
                send(&tx, &s, Event::Probe(probe)).await?;
                let mut capabilities = vec!["signed-view-v1".into()];
                if discovery.is_some() {
                    capabilities.push("udp-discovery-v1".into());
                }
                send(
                    &tx,
                    &s,
                    Event::Resume(Resume {
                        last_applied_seq,
                        require_snapshot: true,
                        capabilities,
                    }),
                )
                .await?;
            }
            continue;
        }
        if let Received::UdpChallenge(token) = event {
            if let Some((socket, addr)) = discovery
                && token.len() == 32
                && state
                    .read()
                    .by_id
                    .get(&scope.network_id)
                    .is_some_and(|net| net.scope == scope)
            {
                // Send from the tunnel socket. The TCP source port is unrelated.
                let _ = socket.send_to(&token, addr).await;
            }
            continue;
        }
        let (result, update) = {
            let mut guard = state.write();
            let net = guard
                .by_id
                .get_mut(&scope.network_id)
                .context("Unknown membership")?;
            ensure!(scope == net.scope, "Stale scope");
            match event {
                Received::Confirmation(c) => {
                    net.confirm(&c, Time::sample());
                    continue;
                }
                Received::Update(u) => {
                    let result = net.install(&u, &reg.verify_key, Time::sample());
                    let mut outcome = result;
                    if result == Outcome::Applied
                        && let Err(err) = install(&guard, None)
                    {
                        eprintln!("Network installation failed: {err:#}");
                        guard
                            .by_id
                            .get_mut(&scope.network_id)
                            .unwrap()
                            .current
                            .as_mut()
                            .unwrap()
                            .suspended = true;
                        outcome = Outcome::Failed;
                    }
                    (outcome, u)
                }
                Received::Welcome(_) | Received::UdpChallenge(_) => unreachable!(),
            }
        };
        let mut operations = update.operation_ids;
        if result != Outcome::Applied || operations.is_empty() {
            operations = vec![String::new()];
        }
        for operation_id in operations {
            let ack = Applied {
                view_seq: update.view_seq,
                operation_id,
                result: result as i32,
                reason_code: result.as_str_name().into(),
            };
            send(&tx, &scope, Event::Applied(ack)).await?;
        }
    }
}
