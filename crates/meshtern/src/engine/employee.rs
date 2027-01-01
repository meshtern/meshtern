use super::{
    ExitPref,
    routes::{self, Uplink},
};
use crate::{
    client::{Profile, Remote},
    store::{digest, directory, now, write_file},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::task::JoinSet;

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
    #[serde(default)]
    pub public_grpc: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Network {
    pub id: String,
    pub name: String,
}

#[derive(Default)]
pub struct NetworkCache {
    pub entries: Vec<Network>,
    refresh: JoinSet<Result<Vec<Network>>>,
    next: Option<Instant>,
}

impl NetworkCache {
    pub fn update_status(
        &mut self,
        selection: &Selection,
        root: &Path,
        remote: &Remote,
        uplink: Option<Uplink>,
        status: &mut Value,
    ) {
        if let Some(result) = self.refresh.try_join_next() {
            self.entries = match result {
                Ok(Ok(entries)) => entries,
                _ => Vec::new(),
            };
        }
        // A signed view can arrive even when the switch reply was lost.
        let id = match status["networks"].as_array().map(Vec::as_slice) {
            Some([live]) => live["id"].as_str(),
            _ => None,
        }
        .unwrap_or(&selection.network.id);
        let name = self
            .entries
            .iter()
            .chain([&selection.network])
            .find(|entry| entry.id == id)
            .map_or("", |entry| &entry.name);
        status["network_id"] = json!(id);
        status["network_name"] = json!(name);
        status["available_networks"] = json!(self.entries);
        if status["control_online"] != true
            || !self.refresh.is_empty()
            || self.next.is_some_and(|at| at > Instant::now())
        {
            return;
        }
        self.next = Some(Instant::now() + Duration::from_secs(30));
        let home = selection.folder(root, remote);
        self.refresh.spawn(async move {
            let profile = Profile::load(&home)?;
            let rpc = routes::channel(&profile, uplink).await?;
            let (networks, _) = Profile::list_networks_with(rpc).await?;
            Ok(networks
                .into_iter()
                .map(|(id, name)| Network { id, name })
                .collect())
        });
    }
}

#[cfg(test)]
#[tokio::test]
async fn failed_refresh_keeps_the_signed_membership_but_no_stale_choices() {
    let selection = Selection {
        tenant: "tenant".into(),
        organization: "organization".into(),
        owner: "owner".into(),
        login: "member".into(),
        network: Network {
            id: "old".into(),
            name: "Old".into(),
        },
        profile_network: None,
        auto_connect: true,
    };
    let remote = Remote {
        https: String::new(),
        grpc: String::new(),
        ca: String::new(),
    };
    let mut cache = NetworkCache::default();
    cache.entries.push(selection.network.clone());
    cache
        .refresh
        .spawn(async { anyhow::bail!("directory unavailable") });
    tokio::task::yield_now().await;
    let mut status = json!({"networks":[{"id":"new"}],"control_online":false});
    cache.update_status(&selection, Path::new("."), &remote, None, &mut status);
    assert_eq!(status["network_id"], "new");
    assert_eq!(status["network_name"], "");
    assert_eq!(status["available_networks"], json!([]));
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
    // The credential directory remains keyed by the original enrollment network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_network: Option<String>,
    pub auto_connect: bool,
}

impl Selection {
    pub async fn switch_network(
        &mut self,
        root: &Path,
        remote: &Remote,
        network: &str,
        uplink: Option<Uplink>,
    ) -> Result<Ipv4Addr> {
        let home = self.folder(root, remote);
        let profile = Profile::load(&home)?;
        let rpc = routes::channel(&profile, uplink).await?;
        let (id, name, address) =
            Profile::switch_network_with(rpc, network)
                .await
                .map_err(|error| match error.downcast_ref::<tonic::Status>() {
                    Some(status) if status.code() == tonic::Code::ResourceExhausted => {
                        anyhow::anyhow!("RATE_LIMITED")
                    }
                    Some(status) if status.code() == tonic::Code::PermissionDenied => {
                        match status.message() {
                            "APPROVAL_REQUIRED" => anyhow::anyhow!("APPROVAL_REQUIRED"),
                            "MANAGED_EXIT" => anyhow::anyhow!("MANAGED_EXIT"),
                            _ => anyhow::anyhow!("ACTION_DENIED"),
                        }
                    }
                    _ => error,
                })?;
        write_file(
            &home.join("exit.json"),
            serde_json::to_vec(&ExitPref::default())?,
        )?;
        self.profile_network
            .get_or_insert_with(|| self.network.id.clone());
        self.network = Network { id, name };
        Ok(address)
    }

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
            serde_json::to_vec(&(
                ca_fingerprint,
                &self.tenant,
                &self.owner,
                self.profile_network.as_ref().unwrap_or(&self.network.id),
            ))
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
            profile_network: None,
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
            fs::remove_file(Profile::enrollment_request(&home, remote))?;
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
