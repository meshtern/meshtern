use anyhow::{Context, Result, bail, ensure};
use meshtern::{
    client::{self, Captcha, Login, Profile, Rejection, Remote},
    engine::{
        Action,
        employee::{Choosing, Enrollment, NetworkCache, Selection, Session, Sso},
        mobile::{PhysicalNetwork, Tunnel},
    },
    store::{directory, now, write_file},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    net::Ipv4Addr,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

struct SignIn {
    remote: Remote,
    organization: String,
    oidc_enabled: bool,
    captcha_required: bool,
    captcha_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ProfileInfo {
    remote: Remote,
    selection: Selection,
    address: Ipv4Addr,
}

enum State {
    SignedOut,
    Password(SignIn),
    Mfa(SignIn, String),
    Sso(SignIn, Sso),
    Choose {
        remote: Remote,
        user: Box<Choosing>,
        pending: Option<String>,
    },
    Active(Box<ProfileInfo>),
}

pub struct Bridge {
    root: PathBuf,
    state: State,
    tunnel: Option<Tunnel>,
    networks: NetworkCache,
}

fn login_error(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<Rejection>().map(|e| e.code.as_str()) {
        Some("INVALID_CAPTCHA" | "CAPTCHA_REQUIRED") => anyhow::anyhow!("CAPTCHA_REQUIRED"),
        Some("SSO_REQUIRED") => anyhow::anyhow!("SSO_REQUIRED"),
        Some("MFA_REQUIRED") => anyhow::anyhow!("MFA_REQUIRED"),
        Some("RATE_LIMITED") => anyhow::anyhow!("RATE_LIMITED"),
        Some(_) => anyhow::anyhow!("SIGN_IN_FAILED"),
        None => error,
    }
}

impl Bridge {
    pub fn open(root: &Path) -> Result<Self> {
        client::configure_tls();
        directory(root)?;
        let state = match fs::read(root.join("active.json")) {
            Ok(data) => State::Active(serde_json::from_slice(&data)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => State::SignedOut,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            root: root.to_owned(),
            state,
            tunnel: None,
            networks: NetworkCache::default(),
        })
    }

    pub async fn bootstrap_status(
        &mut self,
        server: &str,
        grpc: &str,
        ca: String,
    ) -> Result<Value> {
        ensure!(
            matches!(self.state, State::SignedOut | State::Password(_)),
            "INVALID_STATE"
        );
        self.state = State::SignedOut;
        let (remote, bootstrap) = Remote::discover(server, Some(grpc), Some(&ca))
            .await
            .map_err(login_error)?;
        ensure!(
            bootstrap.initialized && !bootstrap.suspended,
            "ORG_UNAVAILABLE"
        );
        self.state = State::Password(SignIn {
            remote,
            organization: bootstrap.organization.context("ORG_UNAVAILABLE")?,
            oidc_enabled: bootstrap.oidc_enabled,
            captcha_required: bootstrap.captcha_required,
            captcha_id: None,
        });
        self.status_json().await
    }

    pub async fn fetch_captcha(&mut self) -> Result<Value> {
        let State::Password(sign_in) = &mut self.state else {
            bail!("INVALID_STATE")
        };
        let image: Captcha = sign_in.remote.get("captcha").await.map_err(login_error)?;
        sign_in.captcha_id = Some(image.id);
        sign_in.captcha_required = true;
        Ok(json!({"svg":image.svg}))
    }

    pub async fn login(
        &mut self,
        login: String,
        password: String,
        answer: Option<String>,
    ) -> Result<Value> {
        let State::Password(sign_in) = &mut self.state else {
            bail!("INVALID_STATE")
        };
        let credentials = json!({
            "login":login, "password":password,
            "captcha_id":sign_in.captcha_id.take(), "captcha_answer":answer
        });
        match sign_in.remote.post("login", credentials).await {
            Ok(Login::Challenge {
                mfa_required: true,
                mfa_token,
            }) => self.challenge(mfa_token)?,
            Ok(Login::Challenge { .. }) => bail!("SIGN_IN_FAILED"),
            Ok(Login::SignedIn(session)) => self.authenticate(session).await?,
            Err(error) => {
                match error.downcast_ref::<Rejection>().map(|e| e.code.as_str()) {
                    Some("CAPTCHA_REQUIRED" | "INVALID_CAPTCHA") => sign_in.captcha_required = true,
                    Some("SSO_REQUIRED") => sign_in.oidc_enabled = true,
                    _ => {}
                }
                return Err(login_error(error));
            }
        }
        self.status_json().await
    }

    fn challenge(&mut self, token: String) -> Result<()> {
        let State::Password(sign_in) = std::mem::replace(&mut self.state, State::SignedOut) else {
            bail!("INVALID_STATE")
        };
        self.state = State::Mfa(sign_in, token);
        Ok(())
    }

    pub async fn login_mfa(&mut self, code: String) -> Result<Value> {
        let (sign_in, token) = match std::mem::replace(&mut self.state, State::SignedOut) {
            State::Mfa(sign_in, token) => (sign_in, token),
            prior => {
                self.state = prior;
                bail!("INVALID_STATE");
            }
        };
        // The center consumes each challenge before checking the code.
        let remote = sign_in.remote.clone();
        self.state = State::Password(sign_in);
        let session = remote
            .post("login/mfa", json!({"mfa_token":token, "code":code}))
            .await
            .map_err(login_error)?;
        self.authenticate(session).await?;
        self.status_json().await
    }

    pub async fn start_sso(&mut self) -> Result<Value> {
        let State::Password(sign_in) = &self.state else {
            bail!("INVALID_STATE")
        };
        ensure!(sign_in.oidc_enabled, "INVALID_STATE");
        let (sso, url) = Sso::start(&sign_in.remote, None)
            .await
            .map_err(login_error)?;
        let State::Password(sign_in) = std::mem::replace(&mut self.state, State::SignedOut) else {
            unreachable!()
        };
        self.state = State::Sso(sign_in, sso);
        let mut status = self.status_json().await?;
        status["url"] = json!(url);
        Ok(status)
    }

    fn take_sso(&mut self) -> Result<Sso> {
        match std::mem::replace(&mut self.state, State::SignedOut) {
            State::Sso(sign_in, sso) => {
                self.state = State::Password(sign_in);
                Ok(sso)
            }
            prior => {
                self.state = prior;
                bail!("INVALID_STATE")
            }
        }
    }

    pub async fn cancel_sso(&mut self) -> Result<Value> {
        self.take_sso()?;
        self.status_json().await
    }

    pub async fn finish_sso(&mut self, code: String, mfa: Option<String>) -> Result<Value> {
        let sso = self.take_sso()?;
        let State::Password(sign_in) = &self.state else {
            unreachable!()
        };
        let session = sso
            .complete(&sign_in.remote, code, mfa)
            .await
            .map_err(login_error)?;
        self.authenticate(session).await?;
        self.status_json().await
    }

    async fn authenticate(&mut self, session: Session) -> Result<()> {
        let State::Password(sign_in) = &mut self.state else {
            bail!("INVALID_STATE")
        };
        sign_in
            .remote
            .complete(session.public_grpc.as_deref(), session.ca_pem.as_deref())?;
        let user = Choosing::authenticate(&sign_in.remote, session).await?;
        self.state = State::Choose {
            remote: sign_in.remote.clone(),
            user: Box::new(user),
            pending: None,
        };
        Ok(())
    }

    pub async fn enroll(&mut self, network: String, name: &str) -> Result<Value> {
        let State::Choose {
            remote,
            user,
            pending,
        } = &mut self.state
        else {
            bail!("INVALID_STATE")
        };
        let selection = match user
            .join(&self.root, remote, name, None, network.clone())
            .await?
        {
            Enrollment::Pending(_) => {
                *pending = Some(network);
                return self.status_json().await;
            }
            Enrollment::Active(selection) => selection,
        };
        let profile = Profile::load(&selection.folder(&self.root, remote))?;
        let address = profile
            .registration
            .memberships
            .iter()
            .find(|member| member.network == network)
            .context("NO_MEMBERSHIP")?
            .address;
        let info = Box::new(ProfileInfo {
            remote: profile.remote,
            selection,
            address,
        });
        write_file(&self.root.join("active.json"), serde_json::to_vec(&info)?)?;
        self.networks.entries.clone_from(&user.directory.networks);
        if let State::Choose { remote, user, .. } =
            std::mem::replace(&mut self.state, State::Active(info))
        {
            user.logout(&remote).await;
        }
        self.status_json().await
    }

    pub async fn switch_network(&mut self, network: &str) -> Result<Value> {
        let State::Active(info) = &mut self.state else {
            bail!("INVALID_STATE")
        };
        ensure!(
            !self.tunnel.as_ref().is_some_and(Tunnel::sign_out_locked),
            "MANAGED_EXIT"
        );
        info.address = info
            .selection
            .switch_network(&self.root, &info.remote, network, None)
            .await?;
        let applied = self
            .tunnel
            .as_ref()
            .map(|tunnel| tunnel.network_switched(&info.selection.network.id));
        write_file(&self.root.join("active.json"), serde_json::to_vec(info)?)?;
        applied.transpose()?;
        self.status_json().await
    }

    pub async fn prepare_tunnel(&mut self, network: PhysicalNetwork) -> Result<Value> {
        let State::Active(info) = &self.state else {
            bail!("INVALID_STATE")
        };
        ensure!(self.tunnel.is_none(), "INVALID_STATE");
        let home = info.selection.prepare(&self.root, &info.remote, None)?;
        self.tunnel = Some(Tunnel::prepare(&home, network).await?);
        self.status_json().await
    }

    /// # Safety
    /// The owned descriptor must be a raw IP TUN detached from VpnService.
    pub unsafe fn start_tunnel(&mut self, tun_fd: OwnedFd) -> Result<()> {
        let tunnel = self.tunnel.as_ref().context("INVALID_STATE")?;
        unsafe { tunnel.attach(tun_fd) }
    }

    pub async fn stop_tunnel(&mut self) -> Result<Value> {
        if let Some(tunnel) = self.tunnel.take() {
            tunnel.stop().await;
        }
        self.status_json().await
    }

    pub fn reconnect_network(&self, network: PhysicalNetwork) -> Result<Value> {
        let tunnel = self.tunnel.as_ref().context("INVALID_STATE")?;
        tunnel.reconnect(network);
        Ok(json!({}))
    }

    pub async fn status_json(&mut self) -> Result<Value> {
        if let State::Choose { user, .. } = &self.state
            && user.session.expires <= now()
        {
            self.state = State::SignedOut;
        }
        let status = match &self.state {
            State::SignedOut => json!({"state":"signed_out"}),
            State::Password(sign_in) => json!({
                "state":"password", "organization":sign_in.organization, "server":sign_in.remote.https,
                "captcha_required":sign_in.captcha_required, "oidc_enabled":sign_in.oidc_enabled
            }),
            State::Sso(sign_in, _) => json!({
                "state":"sso", "organization":sign_in.organization
            }),
            State::Mfa(sign_in, _) => json!({
                "state":"mfa_required", "organization":sign_in.organization
            }),
            State::Choose { user, pending, .. } => json!({
                "state":"choose", "organization":user.directory.organization,
                "networks":user.directory.networks, "pending":pending
            }),
            State::Active(info) => {
                let mut status = match &mut self.tunnel {
                    Some(tunnel) => tunnel.execute(Action::Status).await?,
                    None => {
                        json!({"running":false,"connected":false,"control_online":false,"services":[]})
                    }
                };
                status["state"] = json!("active");
                status["organization"] = json!(info.selection.organization);
                self.networks.update_status(
                    &info.selection,
                    &self.root,
                    &info.remote,
                    None,
                    &mut status,
                );
                status["login"] = json!(info.selection.login);
                status["address"] = status["networks"][0]["address"]
                    .as_str()
                    .map_or_else(|| json!(info.address), |value| json!(value));
                status
            }
        };
        Ok(status)
    }

    pub async fn select_exit(&mut self, resource: Option<String>) -> Result<Value> {
        self.tunnel
            .as_mut()
            .context("INVALID_STATE")?
            .execute(Action::Exit { resource })
            .await?;
        self.status_json().await
    }

    pub async fn diagnose_json(&mut self) -> Result<Value> {
        self.tunnel
            .as_mut()
            .context("INVALID_STATE")?
            .execute(Action::Diagnose { resource: None })
            .await
    }

    pub async fn sign_out(&mut self) -> Result<Value> {
        ensure!(
            !self.tunnel.as_ref().is_some_and(Tunnel::sign_out_locked),
            "MANAGED_EXIT"
        );
        if matches!(self.state, State::Active(_)) {
            self.stop_tunnel().await?;
            fs::remove_file(self.root.join("active.json"))?;
            self.networks = NetworkCache::default();
        }
        if let State::Choose { remote, user, .. } =
            std::mem::replace(&mut self.state, State::SignedOut)
        {
            user.logout(&remote).await;
        }
        self.status_json().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshtern::engine::employee::Network;

    fn remote() -> Remote {
        Remote {
            https: "https://vpn.test".into(),
            grpc: "https://vpn.test:28444".into(),
            ca: "private-ca".into(),
        }
    }

    #[tokio::test]
    async fn rejects_invalid_discovery_inputs_before_sign_in() {
        let home = tempfile::tempdir().unwrap();
        let mut bridge = Bridge::open(home.path()).unwrap();
        for url in [
            "http://vpn.test",
            "https://user@vpn.test",
            "https://vpn.test/api",
            "https://vpn.test/?key=a",
        ] {
            assert_eq!(
                bridge
                    .bootstrap_status(url, "", String::new())
                    .await
                    .unwrap_err()
                    .to_string(),
                "INVALID_URL"
            );
        }
        let link = "meshtern://connect?server=https%3A%2F%2F%5B%3A%3A1%5D%3A3001";
        assert_eq!(
            bridge
                .bootstrap_status(link, "", "bad pem".into())
                .await
                .unwrap_err()
                .to_string(),
            "INVALID_CA"
        );
        assert_eq!(bridge.status_json().await.unwrap()["state"], "signed_out");
    }

    #[tokio::test]
    async fn rejects_out_of_order_actions_and_hides_mfa_challenge() {
        let home = tempfile::tempdir().unwrap();
        let mut bridge = Bridge::open(home.path()).unwrap();
        assert!(bridge.login_mfa("123456".into()).await.is_err());
        assert!(bridge.start_sso().await.is_err());
        assert!(bridge.finish_sso("code".into(), None).await.is_err());
        assert!(bridge.cancel_sso().await.is_err());
        assert!(bridge.enroll("net".into(), "Phone").await.is_err());
        assert!(bridge.switch_network("net").await.is_err());
        assert!(
            bridge
                .prepare_tunnel(PhysicalNetwork::default())
                .await
                .is_err()
        );
        assert!(bridge.select_exit(None).await.is_err());
        assert!(
            bridge
                .reconnect_network(PhysicalNetwork::default())
                .is_err()
        );
        bridge.state = State::Password(SignIn {
            remote: remote(),
            organization: "Tern".into(),
            oidc_enabled: false,
            captcha_required: true,
            captcha_id: Some("secret".into()),
        });
        assert_eq!(
            bridge.status_json().await.unwrap(),
            json!({"state":"password","organization":"Tern","server":"https://vpn.test","captcha_required":true,"oidc_enabled":false})
        );
        let response: Login<Session> = serde_json::from_value(
            json!({"mfa_required":true,"mfa_token":"one-shot","organization":"Tern"}),
        )
        .unwrap();
        let Login::Challenge { mfa_token, .. } = response else {
            panic!()
        };
        bridge.challenge(mfa_token).unwrap();
        assert_eq!(
            bridge.status_json().await.unwrap(),
            json!({"state":"mfa_required","organization":"Tern"})
        );
        assert!(
            bridge
                .login("me".into(), "password".into(), None)
                .await
                .is_err()
        );
        assert_eq!(
            bridge.sign_out().await.unwrap(),
            json!({"state":"signed_out"})
        );
        assert_eq!(home.path().read_dir().unwrap().count(), 0);
    }

    #[tokio::test]
    async fn restores_only_an_enrolled_profile_and_forgets_it_on_sign_out() {
        let home = tempfile::tempdir().unwrap();
        let active = ProfileInfo {
            remote: remote(),
            selection: Selection {
                tenant: "org".into(),
                organization: "Tern".into(),
                owner: "owner".into(),
                login: "employee".into(),
                profile_network: None,
                network: Network {
                    id: "net".into(),
                    name: "Office".into(),
                },
                auto_connect: false,
            },
            address: "100.64.1.2".parse().unwrap(),
        };
        write_file(
            &home.path().join("active.json"),
            serde_json::to_vec(&active).unwrap(),
        )
        .unwrap();
        let mut bridge = Bridge::open(home.path()).unwrap();
        let status = bridge.stop_tunnel().await.unwrap();
        assert_eq!(status["state"], "active");
        assert_eq!(status["network_id"], "net");
        assert_eq!(status["available_networks"], json!([]));
        assert_eq!(status["address"], "100.64.1.2");
        assert_eq!(status["connected"], false);
        assert!(!status.to_string().contains("private-ca"));
        bridge.sign_out().await.unwrap();
        let mut restored = Bridge::open(home.path()).unwrap();
        assert_eq!(
            restored.status_json().await.unwrap(),
            json!({"state":"signed_out"})
        );
    }
}
