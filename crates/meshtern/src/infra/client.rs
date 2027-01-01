use crate::{
    identity::{Challenge, Intent, Keys, Proof},
    lease::{Live, Networks, RouterServiceChanges, Time},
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
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Default)]
pub(crate) struct RouterReport {
    pub seq: u64,
    pub status: wire::RouterInput,
    pub gateway_failures: BTreeMap<String, &'static str>,
    pub forwarded: BTreeSet<String>,
    pub cleanup_pending: bool,
}

impl RouterReport {
    fn for_center(&self, router_v2: bool) -> wire::RouterInput {
        let mut input = self.status.clone();
        if router_v2 {
            return input;
        }
        let presets = crate::policy::Service::ROUTER_PRESETS;
        if input.policy_managed {
            input.services = presets.into_iter().map(String::from).collect();
            input.policy_managed = false;
        }
        input.services.retain(|id| presets.contains(&id.as_str()));
        input
            .grants
            .retain(|g| presets.contains(&g.service.as_str()));
        input
    }

    fn failure(&self, changes: &RouterServiceChanges) -> Option<&'static str> {
        if self.status.state == "failed"
            && (self.cleanup_pending && changes.is_empty()
                || changes.keys().any(|id| !self.forwarded.contains(id)))
        {
            return Some("ROUTER_FIREWALL_FAILED");
        }
        for generation in changes.keys() {
            if let Some(&reason) = self.gateway_failures.get(generation) {
                return Some(reason);
            }
        }
        self.status
            .grants
            .iter()
            .filter(|g| {
                changes
                    .get(&g.generation)
                    .is_some_and(|services| services.contains(&g.service))
            })
            .find_map(|grant| match grant.state.as_str() {
                _ if self.status.state == "disabled" => Some("ROUTER_DISABLED"),
                "blocked" => Some("ROUTER_SERVICE_DENIED"),
                "no_lan" => Some("ROUTER_LAN_UNAVAILABLE"),
                "manual" => Some("ROUTER_MANUAL_RULE"),
                "applied" => None,
                _ => Some("ROUTER_FIREWALL_FAILED"),
            })
    }
}

pub(crate) type RouterReports = BTreeMap<String, RouterReport>;
pub(crate) struct RouterUpdates {
    pub manages_input: bool,
    pub reports: tokio::sync::watch::Receiver<RouterReports>,
}

async fn router_receipt<'a>(
    reports: &'a mut tokio::sync::watch::Receiver<RouterReports>,
    network: &str,
    seq: Option<u64>,
) -> Option<tokio::sync::watch::Ref<'a, RouterReports>> {
    let applied = reports.wait_for(|reports| match seq {
        None => !reports.contains_key(network),
        Some(required) => reports
            .get(network)
            .is_some_and(|report| report.seq >= required),
    });
    tokio::time::timeout(Duration::from_secs(2), applied)
        .await
        .ok()?
        .ok()
}

#[cfg(any(feature = "engine", feature = "center"))]
pub(crate) async fn listener_result<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    use std::io::ErrorKind;
    let error = match result {
        Ok(item) => return Ok(Some(item)),
        Err(error) => error,
    };
    if matches!(
        error.kind(),
        ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
    ) {
        return Ok(None);
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(10040) {
        // WSAEMSGSIZE discards one oversized datagram.
        return Ok(None);
    }
    #[cfg(windows)]
    let exhausted = matches!(error.raw_os_error(), Some(10024 | 10055));
    #[cfg(not(windows))]
    let exhausted = matches!(error.raw_os_error(), Some(23 | 24 | 105)); // ENFILE, EMFILE, ENOBUFS
    if exhausted || error.kind() == ErrorKind::OutOfMemory {
        tokio::time::sleep(Duration::from_millis(50)).await;
        return Ok(None);
    }
    Err(error)
}

#[cfg(all(windows, any(feature = "engine", feature = "center")))]
pub(crate) fn configure_udp(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    use std::{os::windows::io::AsRawSocket, ptr};
    use windows_sys::Win32::Networking::WinSock::{
        SIO_UDP_CONNRESET, SOCKET_ERROR, WSAGetLastError, WSAIoctl,
    };
    let disabled = 0u32;
    let mut returned = 0;
    // Synchronous ioctl. Both DWORDs and the borrowed socket live through the call.
    unsafe {
        if WSAIoctl(
            socket.as_raw_socket() as _,
            SIO_UDP_CONNRESET,
            ptr::from_ref(&disabled).cast(),
            size_of::<u32>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            None,
        ) == SOCKET_ERROR
        {
            return Err(std::io::Error::from_raw_os_error(WSAGetLastError()));
        }
    }
    Ok(())
}

#[cfg(all(test, any(feature = "center", feature = "engine")))]
#[tokio::test]
async fn listener_retries_resets_and_backs_off_only_on_exhaustion() {
    use std::io::ErrorKind::*;
    for kind in [
        Interrupted,
        WouldBlock,
        ConnectionReset,
        ConnectionAborted,
        ConnectionRefused,
    ] {
        assert_eq!(listener_result::<()>(Err(kind.into())).await.unwrap(), None);
    }
    let start = std::time::Instant::now();
    assert_eq!(
        listener_result::<()>(Err(OutOfMemory.into()))
            .await
            .unwrap(),
        None
    );
    assert!(start.elapsed() >= Duration::from_millis(50));
    assert_eq!(
        listener_result::<()>(Err(PermissionDenied.into()))
            .await
            .unwrap_err()
            .kind(),
        PermissionDenied
    );
    assert_eq!(listener_result(Ok(42)).await.unwrap(), Some(42));
}

pub fn is_older_version(client: &str, server: &str) -> bool {
    fn numeric(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    fn identifiers(s: &str) -> bool {
        s.split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    }
    fn parse(version: &str) -> Option<([u64; 3], Option<&str>)> {
        let mut parts = version.split('+');
        let version = parts.next()?;
        if parts.next().is_some_and(|s| !identifiers(s)) || parts.next().is_some() {
            return None;
        }
        let mut parts = version.splitn(2, '-');
        let mut numbers = parts.next()?.split('.');
        let mut core = [0; 3];
        for value in &mut core {
            let s = numbers.next()?;
            if !numeric(s) || s.len() > 1 && s.starts_with('0') {
                return None;
            }
            *value = s.parse().ok()?;
        }
        let pre = parts.next();
        if numbers.next().is_some()
            || pre.is_some_and(|s| {
                !identifiers(s)
                    || s.split('.')
                        .any(|id| numeric(id) && id.len() > 1 && id.starts_with('0'))
            })
        {
            return None;
        }
        Some((core, pre))
    }
    let (Some((a, x)), Some((b, y))) = (parse(client), parse(server)) else {
        return false;
    };
    if a != b {
        return a < b;
    }
    let rank = |s: &str| (!numeric(s), if numeric(s) { s.len() } else { 0 });
    match (x, y) {
        (Some(_), None) => true,
        (Some(x), Some(y)) => x
            .split('.')
            .map(|s| (rank(s), s))
            .lt(y.split('.').map(|s| (rank(s), s))),
        _ => false,
    }
}

#[cfg(test)]
#[test]
fn semver_precedence_ignores_build_and_rejects_invalid_input() {
    for pair in [
        "0.0.1-rc.2",
        "0.0.1-rc.10",
        "0.0.1-rc.10.a",
        "0.0.1",
        "0.1.0",
        "1.0.0",
    ]
    .windows(2)
    {
        assert!(is_older_version(pair[0], pair[1]));
        assert!(!is_older_version(pair[1], pair[0]));
    }
    assert!(!is_older_version("1.0.0+1", "1.0.0+2"));
    for v in ["", "0.1", "1.0.0-rc.02", "1.0.0-", "01.0.0"] {
        assert!(!is_older_version(v, "2.0.0"));
        assert!(!is_older_version("0.0.0", v));
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Membership {
    pub id: String,
    pub network: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Registration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_grpc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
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
        Self::client(match self.ca.trim().is_empty() {
            true => None,
            false => Some(root_certificate(&self.ca)?),
        })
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
            .transpose()?
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default();
        let remote = Self {
            https,
            grpc,
            ca: ca_override
                .filter(|pem| !pem.trim().is_empty())
                .unwrap_or_default()
                .to_owned(),
        };
        let bootstrap = remote.get("bootstrap/status").await?;
        Ok((remote, bootstrap))
    }

    pub fn complete(&mut self, public_grpc: Option<&str>, ca_pem: Option<&str>) -> Result<()> {
        let grpc = match self.grpc.is_empty() {
            true => Some(match public_grpc {
                Some(endpoint) => origin(endpoint)?.origin().ascii_serialization(),
                None => format!("https://{}:28444", origin(&self.https)?.host_str().unwrap()),
            }),
            false => None,
        };
        if self.ca.trim().is_empty() {
            let pem = ca_pem
                .filter(|pem| !pem.trim().is_empty())
                .context("CA_REQUIRED")?;
            root_certificate(pem)?;
            self.ca = pem.to_owned();
        }
        if let Some(grpc) = grpc {
            self.grpc = grpc;
        }
        Ok(())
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

fn der_value<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&actual, rest) = input.split_first()?;
    if actual != tag {
        return None;
    }
    let (&len, mut rest) = rest.split_first()?;
    let size = match len {
        0..=127 => usize::from(len),
        0x81..=0x84 => {
            let (bytes, tail) = rest.split_at_checked(usize::from(len & 127))?;
            rest = tail;
            bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b))
        }
        _ => return None,
    };
    let (value, tail) = rest.split_at_checked(size)?;
    *input = tail;
    Some(value)
}

pub fn cert_not_after_ms(pem: &str) -> Option<i64> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).ok()?;
    let mut cert = der_value(&mut der.as_ref(), 0x30)?;
    let mut tbs = der_value(&mut cert, 0x30)?;
    if tbs.first() == Some(&0xa0) {
        der_value(&mut tbs, 0xa0)?;
    }
    for tag in [2, 0x30, 0x30] {
        der_value(&mut tbs, tag)?;
    }
    let mut validity = der_value(&mut tbs, 0x30)?;
    let before = *validity.first()?;
    if !matches!(before, 0x17 | 0x18) {
        return None;
    }
    der_value(&mut validity, before)?;
    let tag = *validity.first()?;
    let bytes = der_value(&mut validity, tag)?.strip_suffix(b"Z")?;
    if !validity.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let decimal = |part: &[u8]| part.iter().fold(0i32, |n, b| n * 10 + i32::from(b - b'0'));
    let year = match (tag, bytes.len()) {
        (0x17, 12) => {
            let y = decimal(&bytes[..2]);
            y + 1900 + i32::from(y < 50) * 100
        }
        (0x18, 14) => decimal(&bytes[..4]),
        _ => return None,
    };
    let tail = &bytes[bytes.len() - 10..];
    let pair = |i: usize| (tail[i] - b'0') * 10 + tail[i + 1] - b'0';
    let date = time::Date::from_calendar_date(year, pair(0).try_into().ok()?, pair(2)).ok()?;
    Some(
        date.with_hms(pair(4), pair(6), pair(8))
            .ok()?
            .assume_utc()
            .unix_timestamp()
            * 1000,
    )
}

#[derive(Debug)]
pub(crate) struct NewBinding;
impl std::fmt::Display for NewBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Device binding changed")
    }
}
impl std::error::Error for NewBinding {}

#[derive(Debug)]
pub(crate) struct ProbeTimeout;
impl std::fmt::Display for ProbeTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("All control probes timed out")
    }
}
impl std::error::Error for ProbeTimeout {}

impl Profile {
    pub fn needs_rotation(&self, now_ms: i64, threshold_days: i64) -> bool {
        self.registration
            .certificate
            .as_deref()
            .and_then(cert_not_after_ms)
            .is_some_and(|expiry| {
                expiry < now_ms.saturating_add(threshold_days.saturating_mul(86_400_000))
            })
    }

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

    pub(crate) fn enrollment_request(home: &Path, remote: &Remote) -> std::path::PathBuf {
        let pending = home.join("pending.json");
        let draft = home.join("enrolling.json");
        // Pinned installers recognize pending.json even after an interrupted request.
        if pending.is_file()
            || (!remote.grpc.is_empty() && !remote.ca.is_empty() && !draft.is_file())
        {
            return pending;
        }
        draft
    }

    pub async fn enroll(
        home: &Path,
        mut remote: Remote,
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
        let request = Self::enrollment_request(home, &remote);
        let (mut intent, keys) = match request.is_file() {
            true => {
                let (mut intent, keys): (Intent, Keys) =
                    serde_json::from_slice(&fs::read(&request)?)?;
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
                write_file(&request, serde_json::to_vec(&(&intent, &keys))?)?;
                (intent, keys)
            }
        };
        let challenge: Challenge = remote.post("challenge", ()).await?;
        let proof = Proof::create(intent.clone(), credential, challenge, &keys, None)?;
        let registration: Registration = remote.post("enroll", proof).await?;
        remote.complete(
            registration.public_grpc.as_deref(),
            registration.ca_pem.as_deref(),
        )?;
        if registration.device.is_none() {
            let pending = home.join("pending.json");
            if request != pending {
                fs::rename(request, pending)?;
            }
            return Ok(registration);
        }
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
        fs::remove_file(request)?;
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
        self.rotate_with(home, None).await
    }

    pub async fn rotate_with(
        &self,
        home: &Path,
        rpc: Option<ControlClient<Channel>>,
    ) -> Result<Registration> {
        let mut rpc = match rpc {
            Some(rpc) => rpc,
            None => self.channel().await?,
        };
        let keys = Keys::generate()?;
        let intent = Intent {
            data_key: keys.public.clone(),
            csr: keys.csr.clone(),
            request: id(),
            rotation: self.registration.device.clone(),
            ..self.intent.clone()
        };
        let challenge = match rpc.challenge(wire::Empty {}).await {
            Ok(reply) => serde_json::from_slice(&reply.into_inner().challenge_json)?,
            Err(error) if error.code() == tonic::Code::Unimplemented => {
                self.remote.post("challenge", ()).await?
            }
            Err(error) => return Err(error.into()),
        };
        let proof = Proof::create(
            intent.clone(),
            String::new(),
            challenge,
            &keys,
            Some(&self.keys),
        )?;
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
    rpc: ControlClient<Channel>,
    profile: &Profile,
    state: &State,
    discovery: Option<(&tokio::net::UdpSocket, SocketAddr)>,
    observe: impl Fn(&Live, Time, &mut wire::Probe),
    install: impl Fn(&Networks, Option<&str>) -> Result<()>,
) -> Result<()> {
    stream_with_installation(
        open_stream(rpc, None).await?,
        profile,
        state,
        discovery,
        None,
        observe,
        |nets, cert| Ok(std::future::ready(install(nets, cert))),
    )
    .await
}

pub(crate) struct ControlStream {
    tx: mpsc::Sender<AgentFrame>,
    frames: tonic::Streaming<wire::CenterFrame>,
}

pub(crate) async fn open_stream(
    mut rpc: ControlClient<Channel>,
    endpoint: Option<SocketAddr>,
) -> Result<ControlStream> {
    let (tx, rx) = mpsc::channel(64);
    let mut announcer = rpc.clone();
    let announce = async {
        if let Some(addr) = endpoint {
            announcer
                .announce(wire::Endpoint {
                    socket: addr.to_string(),
                })
                .await?;
        }
        Ok::<_, tonic::Status>(())
    };
    let (_, frames) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(announce, rpc.sync(ReceiverStream::new(rx)))
    })
    .await
    .context("Control handshake timed out")??;
    Ok(ControlStream {
        tx,
        frames: frames.into_inner(),
    })
}

pub(crate) async fn stream_with_installation<F: Future<Output = Result<()>> + Send + 'static>(
    stream: ControlStream,
    profile: &Profile,
    state: &State,
    discovery: Option<(&tokio::net::UdpSocket, SocketAddr)>,
    router: Option<RouterUpdates>,
    observe: impl Fn(&Live, Time, &mut wire::Probe),
    mut install: impl FnMut(&Networks, Option<&str>) -> Result<F>,
) -> Result<()> {
    let mut installations = tokio::task::JoinSet::new();
    let manages_input = router.as_ref().is_some_and(|r| r.manages_input);
    let router = router.map(|r| r.reports);
    let ControlStream { tx, mut frames } = stream;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let reg = &profile.registration;
    let mut session = None;
    let mut router_v2 = false;
    let mut joined = Time::sample().tick;
    loop {
        let frame = tokio::select! {
            Some(completed) = installations.join_next() => {
                completed??;
                continue;
            }
            frame=frames.message(), if installations.len() < 64 =>frame?.context("Control stream closed")?,
            _=tick.tick()=>{
                let probes = {
                    let mut guard = state.write();
                    let at = Time::sample();
                    // Keep probing the same stream after the 3 s online window expires.
                    let empty = session.is_some() && guard.by_id.is_empty();
                    let responsive = guard.by_id.values().any(|net| {
                        Some(net.scope.session_epoch) == session
                            && net.current.as_ref().is_some_and(|view| view.confirmed_within(at, 6000))
                    });
                    ensure!(empty || responsive || at.tick - joined < 3000, ProbeTimeout);
                    guard.by_id.values_mut()
                        .filter(|net| Some(net.scope.session_epoch) == session)
                        .map(|net| {
                            let mut probe = net.probe(at);
                            if let Some(live) = net.current.as_ref()
                                .filter(|live| !live.suspended && !live.resuming)
                            {
                                observe(live, at, &mut probe);
                                if manages_input && let Some(rx) = &router
                                    && let Some(report) = rx.borrow().get(&net.scope.network_id)
                                    && report.seq == live.seq
                                {
                                    probe.router_input = Some(report.for_center(router_v2));
                                }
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
                && reg.epoch == scope.recovery_epoch
                && session.is_none_or(|s| s == scope.session_epoch),
            "Invalid scope"
        );
        let event = frame.event.context("Missing event")?;
        if reg.binding < scope.binding_ver
            && session.is_none()
            && matches!(event, Received::Welcome(_))
        {
            return Err(NewBinding.into());
        }
        ensure!(reg.binding == scope.binding_ver, "Invalid binding");
        if let Received::Welcome(w) = event {
            // The initial join sends a probe. Start periodic probes one interval later.
            if session.is_none() {
                tick.reset();
            }
            session = Some(scope.session_epoch);
            router_v2 = w.router_input_v2;
            joined = Time::sample().tick;
            let joins = {
                let mut nets = state.write();
                let joins = nets.welcome(&scope, &w.networks)?;
                nets.server_version = (!w.server_version.is_empty()).then_some(w.server_version);
                joins
            };
            let completion = install(&state.read(), w.tunnel_certificate.as_deref())?;
            completion.await?;
            for withdrawal in w.withdrawals {
                ensure!(
                    !w.networks.contains(&withdrawal.network_id),
                    "Conflicting membership update"
                );
                let removed = Scope {
                    network_id: withdrawal.network_id,
                    ..scope.clone()
                };
                let cleanup_failed = match &router {
                    Some(rx) if !router_v2 || !withdrawal.router_operations.is_empty() => {
                        router_receipt(&mut rx.clone(), &removed.network_id, None)
                            .await
                            .is_none()
                    }
                    _ => false,
                };
                for operation_id in withdrawal.operation_ids {
                    let failed = (cleanup_failed
                        && (!router_v2 || withdrawal.router_operations.contains(&operation_id)))
                    .then_some("ROUTER_FIREWALL_FAILED");
                    let ack = Applied {
                        view_seq: withdrawal.view_seq,
                        operation_id,
                        result: failed.map_or(Outcome::Applied, |_| Outcome::Failed).into(),
                        reason_code: failed.unwrap_or_default().into(),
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
                if manages_input {
                    capabilities.push("router-input-v1".into());
                    capabilities.push("router-input-v2".into());
                }
                if router.is_some() {
                    capabilities.push("subnet-gateway-v1".into());
                }
                if discovery.is_some() {
                    capabilities.push("udp-discovery-v1".into());
                }
                #[cfg(feature = "wireguard")]
                let wireguard_public_key = state.read().wireguard_public_key.clone();
                send(
                    &tx,
                    &s,
                    Event::Resume(Resume {
                        last_applied_seq,
                        require_snapshot: true,
                        #[cfg(feature = "wireguard")]
                        wireguard_public_key,
                        #[cfg(not(feature = "wireguard"))]
                        wireguard_public_key: String::new(),
                        client_version: env!("CARGO_PKG_VERSION").into(),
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
        let (mut result, update, completion, router_changes) = {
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
                    let router_changes = net
                        .current
                        .as_ref()
                        .map(|v| v.router_changes.clone())
                        .unwrap_or_default();
                    let completion = (result == Outcome::Applied).then(|| install(&guard, None));
                    (result, u, completion, router_changes)
                }
                Received::Welcome(_) | Received::UdpChallenge(_) => unreachable!(),
            }
        };
        let tx = tx.clone();
        let state = state.clone();
        let reports = router.clone();
        // Keep probes and later views moving while the OS applies this revision.
        installations.spawn(async move {
            if let Some(completion) = completion {
                let installed = match completion {
                    Ok(wait) => wait.await,
                    Err(error) => Err(error),
                };
                if let Err(error) = installed {
                    eprintln!("Network installation failed: {error:#}");
                    if let Some(net) = state.write().by_id.get_mut(&scope.network_id)
                        && net.scope == scope
                        && let Some(live) = &mut net.current
                        && live.seq == update.view_seq
                    {
                        live.suspended = true;
                    }
                    result = Outcome::Failed;
                }
            }
            let mut failures = BTreeMap::new();
            if result == Outcome::Applied
                && !router_changes.is_empty()
                && let Some(mut rx) = reports
            {
                let states =
                    router_receipt(&mut rx, &scope.network_id, Some(update.view_seq)).await;
                let report = states.as_ref().and_then(|v| v.get(&scope.network_id));
                for (operation, changes) in router_changes {
                    let failure = match report {
                        Some(report) => report.failure(&changes),
                        None => Some("ROUTER_FIREWALL_FAILED"),
                    };
                    if let Some(reason) = failure {
                        failures.insert(operation, reason);
                    }
                }
            }
            let mut operations = update.operation_ids;
            if result != Outcome::Applied || operations.is_empty() {
                operations = vec![String::new()];
            }
            for operation_id in operations {
                let failure = failures.get(&operation_id).copied();
                let ack = Applied {
                    view_seq: update.view_seq,
                    operation_id,
                    result: failure.map_or(result, |_| Outcome::Failed).into(),
                    reason_code: failure.unwrap_or(result.as_str_name()).into(),
                };
                send(&tx, &scope, Event::Applied(ack)).await?;
            }
            Ok::<_, anyhow::Error>(())
        });
    }
}
