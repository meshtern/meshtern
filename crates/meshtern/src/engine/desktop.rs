use super::{Action, Instance, ipc};
use crate::{
    auth::Session,
    client::{Profile, Remote},
    store::{digest, directory, now, write_file},
};
use anyhow::{Context, Result, ensure};
use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use serde::{Deserialize, Serialize};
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
        tenant: String,
        login: String,
        password: String,
        code: Option<String>,
    },
    StartSso {
        tenant: String,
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

#[derive(Serialize, Deserialize, Clone)]
struct Network {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct Directory {
    organization: String,
    networks: Vec<Network>,
}

struct Choosing {
    session: Session,
    directory: Directory,
}

#[derive(Serialize, Deserialize)]
struct Selection {
    tenant: String,
    organization: String,
    owner: String,
    login: String,
    network: Network,
    auto_connect: bool,
}

impl Selection {
    fn folder(&self, config: &Config) -> PathBuf {
        let key = digest(
            serde_json::to_vec(&(
                &config.remote.https,
                &config.remote.ca,
                &self.tenant,
                &self.owner,
                &self.network.id,
            ))
            .expect("profile identifier"),
        );
        config.home.join("profiles").join(key)
    }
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
        let remote = &self.config.remote;
        let directory = remote
            .http()?
            .get(format!(
                "{}/api/v1/tenants/{}/me",
                remote.https, session.actor.tenant
            ))
            .bearer_auth(&session.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        self.choosing = Some(Choosing { session, directory });
        self.sso = None;
        Ok(())
    }

    async fn forget_session(&mut self) {
        self.sso = None;
        if let Some(user) = self.choosing.take() {
            let remote = &self.config.remote;
            if let Ok(client) = remote.http() {
                let _ = client
                    .post(format!("{}/api/v1/logout", remote.https))
                    .bearer_auth(&user.session.token)
                    .send()
                    .await;
            }
        }
    }

    async fn join(&mut self, id: String) -> Result<Option<String>> {
        let signed = self.choosing.as_ref().context("Sign in first")?;
        let actor = &signed.session.actor;
        ensure!(signed.session.expires > now(), "Session expired");
        let network = signed
            .directory
            .networks
            .iter()
            .find(|n| n.id == id)
            .context("Network outside account scope")?;
        let selected = Selection {
            tenant: actor.tenant.clone(),
            owner: actor.id.clone(),
            login: actor.login.clone(),
            organization: signed.directory.organization.clone(),
            network: network.clone(),
            auto_connect: true,
        };
        let home = selected.folder(&self.config);
        if !home.join("device.json").is_file() {
            let remote = &self.config.remote;
            let pending = home.join("registration.token");
            let key = match pending.is_file() {
                true => fs::read_to_string(&pending)?,
                false => {
                    #[derive(Deserialize)]
                    struct Issued {
                        key: String,
                    }
                    let issued: Issued = remote
                        .http()?
                        .post(format!(
                            "{}/api/v1/tenants/{}/enrollment-keys",
                            remote.https, actor.tenant
                        ))
                        .bearer_auth(&signed.session.token)
                        .json(
                            &json!({"owner":actor.id,"networks":[id],"kind":"employee","uses":1,
                            "expires":signed.session.expires}),
                        )
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    directory(&home)?;
                    write_file(&pending, &issued.key)?;
                    issued.key
                }
            };
            let registration = Profile::enroll(
                &home,
                remote.clone(),
                actor.tenant.clone(),
                self.config.name.clone(),
                self.config.advertise,
                key,
            )
            .await;
            if let Err(error) = &registration
                && let Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN) =
                    error
                        .downcast_ref::<reqwest::Error>()
                        .and_then(reqwest::Error::status)
            {
                fs::remove_file(home.join("pending.json"))?;
                fs::remove_file(&pending)?;
            }
            let registration = registration?;
            if registration.device.is_none() {
                return Ok(Some(registration.request));
            }
            fs::remove_file(pending)?;
        }
        self.start(&selected, true).await?;
        self.selected = Some(selected);
        self.save()?;
        self.forget_session().await;
        Ok(None)
    }

    async fn start(&mut self, selected: &Selection, connected: bool) -> Result<()> {
        let config = &self.config;
        let profile = Profile::load(&selected.folder(config))?;
        self.agent = Some(
            super::start(
                profile,
                &config.tun,
                config.listen,
                config.advertise,
                connected,
            )
            .await?,
        );
        Ok(())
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
            return Ok(Json(
                json!({"state":"choose","organization":user.directory.organization,
                "login":user.session.actor.login,"networks":user.directory.networks}),
            ));
        }
        let Some(selected) = &self.selected else {
            if !matches!(action, Action::Status) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            return Ok(Json(json!({"state":"signed_out"})));
        };
        let agent = self.agent.as_mut().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if agent.workers.try_join_next().is_some() {
            self.agent = None;
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let diagnostic = matches!(action, Action::Diagnose { .. });
        let mut response = ipc::execute(&agent.shared, action).await?;
        if !diagnostic {
            response["state"] = json!("active");
            response["organization"] = json!(selected.organization);
            response["login"] = json!(selected.login);
            response["owner"] = json!(selected.owner);
            response["network_name"] = json!(selected.network.name);
            response["auto_connect"] = json!(selected.auto_connect);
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
                self.sso = Some((tenant, state));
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
                self.selected = None;
                let cleared = self.save();
                if let Some(mut agent) = self.agent.take() {
                    agent.workers.shutdown().await;
                }
                self.forget_session().await;
                cleared.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
        }
        Ok(None)
    }
}

async fn invoke(
    State(service): State<Arc<Mutex<Desktop>>>,
    Json(request): Json<Request>,
) -> ipc::LocalResult {
    let mut desktop = service.lock().await;
    match request {
        Request::Agent(action) => desktop.command(action).await,
        Request::Account(action) => {
            if let Some(response) = desktop.account(action).await? {
                return Ok(Json(response));
            }
            desktop.command(Action::Status).await
        }
    }
}

pub async fn serve(config: Config, stop: impl Future<Output = ()>) -> Result<()> {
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
            desktop.start(&selection, selection.auto_connect).await?;
            desktop.selected = Some(selection);
        }
    }
    let service = Arc::new(Mutex::new(desktop));
    let router = Router::new()
        .route("/local/v1", post(invoke))
        .with_state(service.clone());
    let path = service.lock().await.config.ipc.clone();
    let (socket, router) = ipc::open(&path, router).await?;
    tokio::select! {
        r=axum::serve(socket,router).into_future()=>r?,
        _=stop=>{},
    }
    fs::remove_file(path.join("service.json"))?;
    if let Some(mut agent) = service.lock().await.agent.take() {
        agent.workers.shutdown().await;
    }
    Ok(())
}
