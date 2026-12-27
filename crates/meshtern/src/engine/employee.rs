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
        let mut der = Vec::new();
        for cert in rustls_pemfile::certs(&mut remote.ca.trim().as_bytes()).flatten() {
            der.extend_from_slice(&cert);
        }
        let ca_fingerprint = match der.is_empty() {
            true => digest(remote.ca.trim().replace("\r\n", "\n")),
            false => digest(der),
        };
        let key = digest(
            serde_json::to_vec(&(ca_fingerprint, &self.tenant, &self.owner, &self.network.id))
                .expect("profile identifier"),
        );
        root.join("profiles").join(key)
    }

    fn legacy_folder(&self, root: &Path, remote: &Remote) -> PathBuf {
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

    fn legacy_profile(
        &self,
        root: &Path,
        remote: &Remote,
        home: &Path,
    ) -> Result<Option<(PathBuf, Profile)>> {
        let legacy = self.legacy_folder(root, remote);
        if legacy.join("device.json").is_file() {
            let profile = Profile::load(&legacy)?;
            return Ok(Some((legacy, profile)));
        }
        // The first launch after upgrading may already use a new URL or PEM encoding.
        let profiles = root.join("profiles");
        if !profiles.is_dir() {
            return Ok(None);
        }
        for entry in fs::read_dir(profiles)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            let Ok(profile) = Profile::load(&path) else {
                continue;
            };
            if path == self.legacy_folder(root, &profile.remote)
                && home == self.folder(root, &profile.remote)
            {
                return Ok(Some((path, profile)));
            }
        }
        Ok(None)
    }

    pub fn prepare(
        &self,
        root: &Path,
        remote: &Remote,
        directory: Option<&Directory>,
    ) -> Result<PathBuf> {
        let home = self.folder(root, remote);
        let device = home.join("device.json");
        let mut profile = match device.is_file() {
            true => Profile::load(&home)?,
            false => {
                let Some((legacy, profile)) = self.legacy_profile(root, remote, &home)? else {
                    return Ok(home);
                };
                match home.exists() {
                    true => fs::rename(legacy.join("device.json"), &device)?,
                    false => fs::rename(legacy, &home)?,
                }
                profile
            }
        };
        let existing = &profile.registration;
        if let Some(directory) = directory
            && (existing.epoch != directory.recovery_epoch
                || existing
                    .device
                    .as_ref()
                    .is_some_and(|id| directory.invalidated.contains(id)))
        {
            fs::rename(
                device,
                home.join(format!("retired-{}.json", existing.request)),
            )?;
            return Ok(home);
        }
        if profile.remote != *remote {
            profile.remote.clone_from(remote);
            profile.save(&home)?;
        }
        Ok(home)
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
        let home = selected.prepare(root, remote, Some(&self.directory))?;
        if home.join("device.json").is_file() {
            return Ok(Enrollment::Active(selected));
        }
        let pending = home.join("registration.token");
        let key = match pending.is_file() {
            true => fs::read_to_string(&pending)?.trim().to_owned(),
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
                    .bearer_auth(&self.session.token)
                    .json(&json!({"owner":actor.id,"networks":[id],"kind":"employee","uses":1}))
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
