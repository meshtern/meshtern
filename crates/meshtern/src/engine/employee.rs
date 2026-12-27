use crate::{
    client::{Profile, Remote},
    store::{digest, directory, now, write_file},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
pub struct Actor {
    pub tenant: String,
    pub id: String,
    pub login: String,
}

#[derive(Deserialize)]
pub struct Session {
    pub token: String,
    pub actor: Actor,
    pub expires: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Network {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
pub struct Directory {
    pub organization: String,
    pub networks: Vec<Network>,
    recovery_epoch: u64,
    invalidated: Vec<String>,
    max_enrollment_key_ttl_secs: Option<u32>,
}

pub struct Choosing {
    pub session: Session,
    pub directory: Directory,
}

pub struct Sso {
    tenant: String,
    state: String,
}

impl Sso {
    pub async fn start(remote: &Remote, tenant: Option<String>) -> Result<(Self, String)> {
        #[derive(Deserialize)]
        struct Redirect {
            tenant: String,
            url: String,
        }
        let redirect: Redirect = remote.post("oidc/start", json!({"tenant":tenant})).await?;
        let url = reqwest::Url::parse(&redirect.url)?;
        ensure!(url.scheme() == "https", "Invalid SSO URL");
        let state = url
            .query_pairs()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .context("Missing SSO state")?;
        Ok((
            Self {
                tenant: redirect.tenant,
                state,
            },
            redirect.url,
        ))
    }

    pub async fn complete(
        self,
        remote: &Remote,
        code: String,
        mfa: Option<String>,
    ) -> Result<Session> {
        remote
            .post(
                "oidc/complete",
                json!({
                    "tenant":self.tenant, "state":self.state, "code":code, "mfa":mfa
                }),
            )
            .await
    }
}

#[derive(Serialize, Deserialize)]
pub struct Selection {
    pub tenant: String,
    pub organization: String,
    pub owner: String,
    pub login: String,
    pub network: Network,
    pub auto_connect: bool,
}

impl Selection {
    pub fn folder(&self, root: &Path, remote: &Remote) -> PathBuf {
        let key = digest(
            serde_json::to_vec(&(
                &remote.https,
                &remote.ca,
                &self.tenant,
                &self.owner,
                &self.network.id,
            ))
            .expect("profile identifier"),
        );
        root.join("profiles").join(key)
    }
}

pub enum Enrollment {
    Pending(String),
    Active(Selection),
}

impl Choosing {
    pub async fn authenticate(remote: &Remote, session: Session) -> Result<Self> {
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
        Ok(Self { session, directory })
    }

    pub async fn logout(self, remote: &Remote) {
        if let Ok(client) = remote.http() {
            let _ = client
                .post(format!("{}/api/v1/logout", remote.https))
                .bearer_auth(&self.session.token)
                .send()
                .await;
        }
    }

    pub async fn join(
        &self,
        root: &Path,
        remote: &Remote,
        name: &str,
        advertise: Option<SocketAddr>,
        id: String,
    ) -> Result<Enrollment> {
        let actor = &self.session.actor;
        ensure!(self.session.expires > now(), "Session expired");
        let network = self
            .directory
            .networks
            .iter()
            .find(|n| n.id == id)
            .context("Network outside account scope")?;
        let selected = Selection {
            tenant: actor.tenant.clone(),
            owner: actor.id.clone(),
            login: actor.login.clone(),
            organization: self.directory.organization.clone(),
            network: network.clone(),
            auto_connect: true,
        };
        let home = selected.folder(root, remote);
        let device = home.join("device.json");
        if device.is_file() {
            let mut profile = Profile::load(&home)?;
            let existing = &profile.registration;
            let retired = existing.epoch != self.directory.recovery_epoch
                || existing
                    .device
                    .as_ref()
                    .is_some_and(|id| self.directory.invalidated.contains(id));
            if !retired {
                if profile.remote != *remote {
                    profile.remote.clone_from(remote);
                    profile.save(&home)?;
                }
                return Ok(Enrollment::Active(selected));
            }
            fs::rename(
                &device,
                home.join(format!("retired-{}.json", existing.request)),
            )?;
        }
        let pending = home.join("registration.token");
        let key = match pending.is_file() {
            true => fs::read_to_string(&pending)?.trim().to_owned(),
            false => {
                #[derive(Deserialize)]
                struct Issued {
                    key: String,
                }
                let expires = self
                    .directory
                    .max_enrollment_key_ttl_secs
                    .map_or(self.session.expires, |ttl| {
                        self.session.expires.min(now() + i64::from(ttl) * 1000)
                    });
                let issued: Issued = remote
                    .http()?
                    .post(format!(
                        "{}/api/v1/tenants/{}/enrollment-keys",
                        remote.https, actor.tenant
                    ))
                    .bearer_auth(&self.session.token)
                    .json(
                        &json!({"owner":actor.id,"networks":[id],"kind":"employee","uses":1,
                            "expires":expires}),
                    )
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                directory(&home)?;
                write_file(&pending, format!("{}\n", issued.key))?;
                issued.key
            }
        };
        let registration = Profile::enroll(
            &home,
            remote.clone(),
            Some(actor.tenant.clone()),
            name.to_owned(),
            advertise,
            key,
        )
        .await;
        if let Err(error) = &registration
            && let Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN) = error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
        {
            fs::remove_file(home.join("pending.json"))?;
            fs::remove_file(&pending)?;
        }
        let registration = registration?;
        if registration.device.is_none() {
            return Ok(Enrollment::Pending(registration.request));
        }
        fs::remove_file(pending)?;
        Ok(Enrollment::Active(selected))
    }
}
