use super::{
    Action, Instance,
    employee::{Choosing, Enrollment, NetworkCache, Selection, Session, Sso},
    ipc,
};
use crate::{
    client::{Bootstrap, Captcha, Login, Rejection, Remote},
    store::{directory, now, write_file},
};
use anyhow::{Context, Result};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

pub struct Config {
    pub home: PathBuf,
    pub ipc: PathBuf,
    pub remote: Option<Remote>,
    pub name: String,
    pub tun: String,
    pub listen: SocketAddr,
    pub advertise: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Agent(Action),
    Account(Account),
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Account {
    ConfigureServer {
        server: String,
        grpc: Option<String>,
        ca: Option<String>,
    },
    FetchCaptcha {
        #[serde(default)]
        if_required: bool,
    },
    SignIn {
        tenant: Option<String>,
        login: String,
        password: String,
        code: Option<String>,
        captcha_id: Option<String>,
        captcha_answer: Option<String>,
    },
    LoginMfa {
        code: String,
    },
    StartSso {
        tenant: Option<String>,
    },
    FinishSso {
        code: String,
        mfa: Option<String>,
    },
    Join {
        network: String,
    },
    SwitchNetwork {
        network: String,
    },
    AutoConnect {
        enabled: bool,
    },
    SignOut,
}

struct Desktop {
    config: Config,
    sso: Option<Sso>,
    mfa: Option<String>,
    choosing: Option<Choosing>,
    selected: Option<Selection>,
    networks: NetworkCache,
    agent: Option<Instance>,
}

impl Config {
    fn record_failure(&self, worker: &'static str, error: Option<&anyhow::Error>) {
        let join = error.and_then(|e| e.downcast_ref::<tokio::task::JoinError>());
        let io = error.and_then(|e| e.downcast_ref::<std::io::Error>());
        let code = match join {
            Some(e) if e.is_panic() => "panic",
            Some(_) => "cancelled",
            None if io.is_some() => "io",
            None if error.is_some() => "error",
            None => "returned",
        };
        // Only fixed stage labels and OS classifications may leave the private service.
        let stage = error
            .and_then(|e| e.downcast_ref::<&'static str>().copied())
            .filter(|s| matches!(*s, "udp_listener" | "stream_listener" | "tun_read"));
        let record = json!({
            "at_ms": now(), "worker": worker, "stage": stage, "code": code,
            "io_kind": io.map(|e| format!("{:?}", e.kind())),
            "os_code": io.and_then(std::io::Error::raw_os_error),
        });
        if write_file(&self.ipc.join("last-failure.json"), record.to_string()).is_err() {
            eprintln!("Cannot save desktop failure record");
        }
    }

    fn configured_remote(&self) -> Option<&Remote> {
        self.remote
            .as_ref()
            .filter(|remote| !remote.https.trim().is_empty())
    }

    fn save_remote(&self, remote: &Remote) -> Result<()> {
        write_file(&self.home.join("remote.json"), serde_json::to_vec(remote)?)?;
        Ok(())
    }
}

impl Desktop {
    fn remote(&self) -> Result<&Remote> {
        self.config
            .configured_remote()
            .context("Configure server first")
    }

    async fn captcha(remote: &Remote, invalid: bool) -> ipc::LocalResult {
        let image: Captcha = remote
            .get("captcha")
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        Ok(json!({"state":"captcha","id":image.id,"svg":image.svg,"invalid":invalid}))
    }

    async fn authenticate(&mut self, session: Session) -> Result<()> {
        let mut remote = self.remote()?.clone();
        remote.complete(session.public_grpc.as_deref(), session.ca_pem.as_deref())?;
        self.config.save_remote(&remote)?;
        self.config.remote = Some(remote);
        self.choosing = Some(Choosing::authenticate(self.remote()?, session).await?);
        self.sso = None;
        self.mfa = None;
        Ok(())
    }

    async fn forget_session(&mut self) {
        self.sso = None;
        self.mfa = None;
        if let (Some(user), Some(remote)) = (self.choosing.take(), &self.config.remote) {
            user.logout(remote).await;
        }
    }

    async fn join(&mut self, id: String) -> Result<Option<String>> {
        let signed = self.choosing.as_ref().context("Sign in first")?;
        let selected = match signed
            .join(
                &self.config.home,
                self.remote()?,
                &self.config.name,
                self.config.advertise,
                id,
            )
            .await?
        {
            Enrollment::Pending(request) => return Ok(Some(request)),
            Enrollment::Active(selected) => selected,
        };
        self.agent = Some(self.start(&selected, true).await?);
        self.networks.entries.clone_from(&signed.directory.networks);
        self.selected = Some(selected);
        self.save()?;
        self.forget_session().await;
        Ok(None)
    }

    async fn start(&self, selected: &Selection, connected: bool) -> Result<Instance> {
        let config = &self.config;
        let home = selected.prepare(&config.home, self.remote()?, None)?;
        let name = config.tun.clone();
        super::start(
            &home,
            move || super::routes::Interface::new(&name),
            config.listen,
            config.advertise,
            connected,
            #[cfg(feature = "wireguard")]
            None,
        )
        .await
    }

    fn save(&self) -> Result<()> {
        write_file(
            &self.config.home.join("active.json"),
            serde_json::to_vec(&self.selected)?,
        )
    }

    async fn command(&mut self, action: Action) -> ipc::LocalResult {
        if self
            .choosing
            .as_ref()
            .is_some_and(|user| user.session.expires <= now())
        {
            self.choosing = None;
        }
        if let Some(user) = &self.choosing {
            if !matches!(action, Action::Status) {
                return Err(StatusCode::CONFLICT);
            }
            return Ok(
                json!({"state":"choose","organization":user.directory.organization,
                "login":user.session.actor.login,"networks":user.directory.networks}),
            );
        }
        let Some(selected) = &self.selected else {
            if !matches!(action, Action::Status) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            return Ok(self.signed_out());
        };
        if self.agent.is_none() && matches!(action, Action::Connect) {
            self.agent = Some(self.start(selected, true).await.map_err(|error| {
                self.config.record_failure("restart", Some(&error));
                StatusCode::SERVICE_UNAVAILABLE
            })?);
        }
        let agent = self.agent.as_mut().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if let Some(done) = agent.workers.try_join_next_with_id() {
            let (id, result) = match done {
                Ok(completed) => completed,
                Err(error) => (error.id(), Err(error.into())),
            };
            self.config
                .record_failure(agent.worker_names[&id], result.err().as_ref());
            let _ = agent.shutdown().await;
            self.agent = None;
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let diagnostic = matches!(action, Action::Diagnose { .. });
        let mut response = ipc::execute(agent.shared.clone(), action).await?;
        if !diagnostic {
            response["state"] = json!("active");
            response["organization"] = json!(selected.organization);
            response["login"] = json!(selected.login);
            response["owner"] = json!(selected.owner);
            self.networks.update_status(
                selected,
                &self.config.home,
                self.config
                    .configured_remote()
                    .ok_or(StatusCode::PRECONDITION_FAILED)?,
                agent.uplink(),
                &mut response,
            );
            response["auto_connect"] = json!(selected.auto_connect);
            response["sign_out_locked"] = json!(agent.sign_out_locked());
        }
        Ok(response)
    }

    fn signed_out(&self) -> Value {
        let remote = self.config.remote.as_ref();
        json!({"state":"signed_out","server":remote.map(|r| &r.https),
            "grpc":remote.map(|r| &r.grpc).filter(|grpc| !grpc.is_empty()),
            "configured":self.config.configured_remote().is_some()})
    }

    async fn account(&mut self, action: Account) -> Result<Option<Value>, StatusCode> {
        if self.choosing.is_some() && !matches!(action, Account::Join { .. } | Account::SignOut) {
            return Err(StatusCode::CONFLICT);
        }
        if self.selected.is_some()
            && !matches!(
                action,
                Account::SignOut | Account::AutoConnect { .. } | Account::SwitchNetwork { .. }
            )
        {
            return Err(StatusCode::CONFLICT);
        }
        let remote = self
            .config
            .configured_remote()
            .ok_or(StatusCode::PRECONDITION_FAILED);
        match action {
            Account::ConfigureServer { server, grpc, ca } => {
                let (remote, bootstrap) = Remote::discover(&server, grpc.as_deref(), ca.as_deref())
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                if !bootstrap.initialized || bootstrap.suspended || bootstrap.organization.is_none()
                {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                self.config
                    .save_remote(&remote)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                self.forget_session().await;
                self.config.remote = Some(remote);
                let mut status = self.signed_out();
                status["organization"] = json!(bootstrap.organization);
                status["captcha_required"] = json!(bootstrap.captcha_required);
                return Ok(Some(status));
            }
            Account::FetchCaptcha { if_required } => {
                if if_required {
                    let bootstrap: Bootstrap = remote?
                        .get("bootstrap/status")
                        .await
                        .map_err(|_| StatusCode::BAD_GATEWAY)?;
                    if !bootstrap.captcha_required {
                        return Ok(None);
                    }
                }
                return Self::captcha(remote?, false).await.map(Some);
            }
            Account::SignIn {
                tenant,
                login,
                password,
                code,
                captcha_id,
                captcha_answer,
            } => {
                self.sso = None;
                self.mfa = None;
                let credentials = json!({
                    "tenant":tenant,"login":login,"password":password,"code":code,
                    "captcha_id":captcha_id,"captcha_answer":captcha_answer
                });
                let session = match remote?.post("login", credentials).await {
                    Ok(Login::SignedIn(session)) => session,
                    Ok(Login::Challenge {
                        mfa_required: true,
                        mfa_token,
                    }) => {
                        self.mfa = Some(mfa_token);
                        return Ok(Some(json!({"state":"mfa"})));
                    }
                    Ok(Login::Challenge { .. }) => return Err(StatusCode::BAD_GATEWAY),
                    Err(error) => {
                        match error.downcast_ref::<Rejection>().map(|e| e.code.as_str()) {
                            Some("CAPTCHA_REQUIRED") => {
                                return Self::captcha(remote?, false).await.map(Some);
                            }
                            Some("INVALID_CAPTCHA") => {
                                return Self::captcha(remote?, true).await.map(Some);
                            }
                            Some("RATE_LIMITED") => return Err(StatusCode::TOO_MANY_REQUESTS),
                            Some("SSO_REQUIRED") => {
                                return Ok(Some(json!({"state":"sso_required"})));
                            }
                            Some(_) => return Err(StatusCode::UNAUTHORIZED),
                            None => return Err(StatusCode::BAD_GATEWAY),
                        }
                    }
                };
                self.authenticate(session)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
            }
            Account::LoginMfa { code } => {
                let token = self.mfa.take().ok_or(StatusCode::CONFLICT)?;
                let session = remote?
                    .post("login/mfa", json!({"mfa_token":token,"code":code}))
                    .await
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;
                self.authenticate(session)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
            }
            Account::StartSso { tenant } => {
                self.mfa = None;
                let (sso, url) = Sso::start(remote?, tenant)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                self.sso = Some(sso);
                return Ok(Some(json!({"state":"sso","url":url})));
            }
            Account::FinishSso { code, mfa } => {
                let sso = self.sso.take().ok_or(StatusCode::CONFLICT)?;
                let session = sso
                    .complete(remote?, code, mfa)
                    .await
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;
                self.authenticate(session)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
            }
            Account::Join { network } => {
                let pending = self.join(network).await.map_err(|error| {
                    eprintln!("Enrollment failed: {error:#}");
                    StatusCode::UNPROCESSABLE_ENTITY
                })?;
                if let Some(request) = pending {
                    return Ok(Some(json!({"state":"pending","request":request})));
                }
            }
            Account::SwitchNetwork { network } => {
                let selected = self.selected.as_mut().ok_or(StatusCode::UNAUTHORIZED)?;
                let agent = self.agent.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if agent.sign_out_locked() {
                    return Err(StatusCode::FORBIDDEN);
                }
                selected
                    .switch_network(&self.config.home, remote?, &network, agent.uplink())
                    .await
                    .map_err(|error| match error.to_string().as_str() {
                        "RATE_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
                        "APPROVAL_REQUIRED" => StatusCode::PRECONDITION_REQUIRED,
                        "ACTION_DENIED" | "MANAGED_EXIT" => StatusCode::FORBIDDEN,
                        _ => StatusCode::BAD_GATEWAY,
                    })?;
                let applied = agent.network_switched(&selected.network.id);
                self.save().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                applied.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            }
            Account::AutoConnect { enabled } => {
                let selected = self.selected.as_mut().ok_or(StatusCode::UNAUTHORIZED)?;
                selected.auto_connect = enabled;
                self.save().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
            Account::SignOut => {
                if self.selected.is_some() {
                    let agent = self.agent.as_mut().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                    if agent.sign_out_locked() {
                        return Err(StatusCode::FORBIDDEN);
                    }
                    agent.workers.shutdown().await;
                    let completion = {
                        let mut node = agent.shared.node.lock();
                        node.tun
                            .apply(Default::default())
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                        node.tun.completion()
                    };
                    completion
                        .await
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    agent
                        .shutdown_routes()
                        .await
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                }
                self.selected = None;
                self.networks = NetworkCache::default();
                let cleared = self.save();
                self.agent = None;
                self.forget_session().await;
                cleared.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
        }
        Ok(None)
    }
}

async fn invoke(service: Arc<Mutex<Desktop>>, request: Request) -> ipc::LocalResult {
    let mut desktop = service.lock().await;
    match request {
        Request::Agent(action) => desktop.command(action).await,
        Request::Account(action) => {
            if let Some(response) = desktop.account(action).await? {
                return Ok(response);
            }
            desktop.command(Action::Status).await
        }
    }
}

pub async fn serve(
    mut config: Config,
    ready: impl FnOnce() -> Result<()>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    directory(&config.home)?;
    directory(&config.ipc)?;
    let remote = config.home.join("remote.json");
    if remote.try_exists()? {
        config.remote = Some(serde_json::from_slice(&fs::read(remote)?)?);
    }
    let active = config.home.join("active.json");
    let mut desktop = Desktop {
        config,
        choosing: None,
        sso: None,
        mfa: None,
        selected: None,
        networks: NetworkCache::default(),
        agent: None,
    };
    if desktop.config.configured_remote().is_some() && active.is_file() {
        let selected: Option<Selection> = serde_json::from_slice(&fs::read(active)?)?;
        if let Some(selection) = selected {
            match desktop.start(&selection, selection.auto_connect).await {
                Ok(agent) => desktop.agent = Some(agent),
                Err(error) => desktop.config.record_failure("startup", Some(&error)),
            }
            desktop.selected = Some(selection);
        }
    }
    let path = desktop.config.ipc.clone();
    let service = Arc::new(Mutex::new(desktop));
    let server = ipc::open(&path).await?;
    ready()?;
    tokio::select! {
        r=server.serve(service.clone(), invoke)=>r?,
        _=stop=>{},
    }
    fs::remove_file(path.join("service.json"))?;
    if let Some(mut agent) = service.lock().await.agent.take() {
        agent.shutdown().await?;
    }
    Ok(())
}
