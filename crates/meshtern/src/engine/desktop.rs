use super::{
    Action, Instance,
    employee::{Choosing, Enrollment, Selection, Session},
    ipc,
};
use crate::{
    client::Remote,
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
    pub remote: Remote,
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
    SignIn {
        tenant: Option<String>,
        login: String,
        password: String,
        code: Option<String>,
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
    AutoConnect {
        enabled: bool,
    },
    SignOut,
}

struct Desktop {
    config: Config,
    sso: Option<(String, String)>,
    choosing: Option<Choosing>,
    selected: Option<Selection>,
    agent: Option<Instance>,
}

impl Desktop {
    async fn authenticate(&mut self, session: Session) -> Result<()> {
        self.choosing = Some(Choosing::authenticate(&self.config.remote, session).await?);
        self.sso = None;
        Ok(())
    }

    async fn forget_session(&mut self) {
        self.sso = None;
        if let Some(user) = self.choosing.take() {
            user.logout(&self.config.remote).await;
        }
    }

    async fn join(&mut self, id: String) -> Result<Option<String>> {
        let signed = self.choosing.as_ref().context("Sign in first")?;
        let selected = match signed
            .join(
                &self.config.home,
                &self.config.remote,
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
        self.selected = Some(selected);
        self.save()?;
        self.forget_session().await;
        Ok(None)
    }

    async fn start(&self, selected: &Selection, connected: bool) -> Result<Instance> {
        let config = &self.config;
        super::start(
            &selected.folder(&config.home, &config.remote),
            || super::routes::Interface::new(&config.tun),
            config.listen,
            config.advertise,
            connected,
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
            return Ok(json!({"state":"signed_out"}));
        };
        if self.agent.is_none() && matches!(action, Action::Connect) {
            self.agent = Some(self.start(selected, true).await.map_err(|error| {
                eprintln!("Cannot restart agent: {error:#}");
                StatusCode::SERVICE_UNAVAILABLE
            })?);
        }
        let agent = self.agent.as_mut().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if agent.workers.try_join_next().is_some() {
            agent.workers.shutdown().await;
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
            response["network_name"] = json!(selected.network.name);
            response["auto_connect"] = json!(selected.auto_connect);
            response["sign_out_locked"] = json!(agent.sign_out_locked());
        }
        Ok(response)
    }

    async fn account(&mut self, action: Account) -> Result<Option<Value>, StatusCode> {
        let remote = &self.config.remote;
        if self.choosing.is_some() && !matches!(action, Account::Join { .. } | Account::SignOut) {
            return Err(StatusCode::CONFLICT);
        }
        if self.selected.is_some()
            && !matches!(action, Account::SignOut | Account::AutoConnect { .. })
        {
            return Err(StatusCode::CONFLICT);
        }
        match action {
            Account::SignIn {
                tenant,
                login,
                password,
                code,
            } => {
                let session = remote
                    .post(
                        "login",
                        json!({"tenant":tenant,"login":login,"password":password,"code":code}),
                    )
                    .await
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;
                self.authenticate(session)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
            }
            Account::StartSso { tenant } => {
                #[derive(Deserialize)]
                struct Redirect {
                    url: String,
                    tenant: String,
                }
                let redirect: Redirect = remote
                    .post("oidc/start", json!({"tenant":tenant}))
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                let url =
                    reqwest::Url::parse(&redirect.url).map_err(|_| StatusCode::BAD_GATEWAY)?;
                let state = url
                    .query_pairs()
                    .find(|(k, _)| k == "state")
                    .map(|(_, v)| v.into_owned())
                    .ok_or(StatusCode::BAD_GATEWAY)?;
                self.sso = Some((redirect.tenant, state));
                return Ok(Some(json!({"state":"sso","url":redirect.url.as_str()})));
            }
            Account::FinishSso { code, mfa } => {
                let (tenant, state) = self.sso.take().ok_or(StatusCode::CONFLICT)?;
                let session = remote
                    .post(
                        "oidc/complete",
                        json!({"tenant":tenant,"state":state,"code":code,"mfa":mfa}),
                    )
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
                    agent
                        .shared
                        .node
                        .lock()
                        .tun
                        .apply(Default::default())
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                }
                self.selected = None;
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
    config: Config,
    ready: impl FnOnce() -> Result<()>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    directory(&config.ipc)?;
    let active = config.home.join("active.json");
    let mut desktop = Desktop {
        config,
        choosing: None,
        sso: None,
        selected: None,
        agent: None,
    };
    if active.is_file() {
        let selected: Option<Selection> = serde_json::from_slice(&fs::read(active)?)?;
        if let Some(selection) = selected {
            match desktop.start(&selection, selection.auto_connect).await {
                Ok(agent) => desktop.agent = Some(agent),
                Err(error) => eprintln!("Cannot resume desktop agent: {error:#}"),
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
        agent.workers.shutdown().await;
    }
    Ok(())
}
