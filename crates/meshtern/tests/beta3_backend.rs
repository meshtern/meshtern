mod common;
#[path = "common/rpc.rs"]
mod rpc;
#[path = "common/totp.rs"]
mod totp;

use anyhow::{Context, Result};
use common::Lab;
use meshtern::{
    auth::{self, Session},
    client::{Profile, Remote},
    identity::Keys,
    store::{Store, digest, id, now},
};
use reqwest::{Client, RequestBuilder};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

struct Console {
    http: Client,
    remote: Remote,
    root: String,
    base: String,
    admin: String,
}

impl Console {
    async fn start(lab: &Lab) -> Result<Self> {
        let remote = lab.start().await?;
        let root = format!("{}/api/v1", remote.https);
        Ok(Self {
            http: remote.http()?,
            remote,
            base: format!("{root}/tenants/{}", lab.admin.tenant),
            root,
            admin: lab
                .store
                .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
                .token,
        })
    }

    fn get(&self, path: &str) -> RequestBuilder {
        self.http
            .get(format!("{}/{path}", self.base))
            .bearer_auth(&self.admin)
    }

    fn update(&self, input: Value) -> RequestBuilder {
        self.http
            .put(format!("{}/settings", self.base))
            .bearer_auth(&self.admin)
            .json(&input)
    }

    fn login(&self, credentials: &Value) -> RequestBuilder {
        self.http
            .post(format!("{}/login", self.root))
            .json(credentials)
    }

    fn status(&self) -> RequestBuilder {
        self.http.get(format!("{}/bootstrap/status", self.root))
    }
}

async fn response(request: RequestBuilder) -> Result<Value> {
    let reply = request.send().await?;
    if let Err(err) = reply.error_for_status_ref() {
        return Err(err).context(reply.text().await?);
    }
    Ok(reply.json().await?)
}

async fn error(request: RequestBuilder, status: u16, code: &str) -> Result<()> {
    let result = request.send().await?;
    assert_eq!(result.status(), status);
    assert_eq!(result.json::<Value>().await?["code"], code);
    Ok(())
}

#[tokio::test]
async fn discovery_completes_after_authentication() -> Result<()> {
    // Give only this child process the test deployment's system trust root.
    if let Ok(server) = std::env::var("MESHTERN_TEST_DISCOVERY_URL") {
        meshtern::client::configure_tls();
        let (remote, bootstrap) = Remote::discover(&server, None, None).await?;
        assert_eq!(remote.https, server);
        assert!(remote.grpc.is_empty() && remote.ca.is_empty());
        let ca = std::fs::read_to_string(std::env::var("SSL_CERT_FILE")?)?;
        let grpc = std::env::var("MESHTERN_TEST_GRPC")?;
        let home = tempfile::tempdir()?;
        let active = Profile::enroll(
            home.path(),
            remote.clone(),
            None,
            "OpenWrt".into(),
            None,
            std::env::var("MESHTERN_TEST_KEY")?,
        )
        .await?;
        assert_eq!(active.status, "active");
        assert_eq!(active.public_grpc.as_ref(), Some(&grpc));
        assert_eq!(active.ca_pem.as_ref(), Some(&ca));
        let profile = Profile::load(home.path())?;
        assert_eq!(profile.remote.ca, ca);
        assert_eq!(profile.remote.grpc, grpc);
        profile.channel().await?;
        let pending_home = tempfile::tempdir()?;
        let pending = Profile::enroll(
            pending_home.path(),
            remote,
            None,
            "Pending".into(),
            None,
            std::env::var("MESHTERN_TEST_PENDING")?,
        )
        .await?;
        assert_eq!(pending.status, "pending");
        assert_eq!(pending.public_grpc.as_ref(), Some(&grpc));
        assert_eq!(pending.ca_pem.as_ref(), Some(&ca));
        assert!(pending_home.path().join("pending.json").is_file());
        assert!(!pending_home.path().join("device.json").exists());
        let retry = Profile::enroll(
            pending_home.path(),
            profile.remote.clone(),
            None,
            "Pending".into(),
            None,
            std::env::var("MESHTERN_TEST_PENDING")?,
        )
        .await?;
        assert_eq!(retry.request, pending.request);
        #[cfg(feature = "engine")]
        desktop_url_only(&profile.remote).await?;
        assert_eq!(
            bootstrap.public_url.as_deref(),
            Some("https://console.example")
        );
        return Ok(());
    }
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let server = &api.remote.https;
    let ca = &api.remote.ca;
    let (mut default, _) = Remote::discover(server, Some(""), Some(ca)).await?;
    assert!(default.grpc.is_empty());
    default.complete(None, None)?;
    assert_eq!(default.grpc, "https://localhost:28444");
    response(api.update(json!({
        "public_grpc":api.remote.grpc,"public_url":"https://console.example"
    })))
    .await?;
    let status = response(api.status()).await?;
    assert!(status.get("public_grpc").is_none() && status.get("ca_pem").is_none());
    let password = id();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"member","role":"member","password":password
        }))?,
    )?;
    let login = response(api.login(&json!({"login":"member","password":password}))).await?;
    assert_eq!(login["public_grpc"], api.remote.grpc);
    assert_eq!(login["ca_pem"], *ca);
    let pending = response(
        api.http
            .post(format!("{}/enrollment-keys", api.base))
            .bearer_auth(&api.admin)
            .json(&json!({
                "owner":lab.admin.id,"networks":[lab.network],"kind":"setup","uses":1,
                "manual":true,"expires":now()+60_000
            })),
    )
    .await?;
    assert!(!status.to_string().contains("PRIVATE KEY"));
    let link = format!(
        "meshtern://connect?server={}&grpc=https%3A%2F%2Fother.example",
        server.replace(':', "%3A").replace('/', "%2F")
    );
    let (linked, _) = Remote::discover(&link, None, Some(ca)).await?;
    assert_eq!(linked.https, *server);
    assert_eq!(linked.grpc, "https://other.example");
    let (mut explicit, _) = Remote::discover(&link, Some(&api.remote.grpc), Some(ca)).await?;
    explicit.complete(Some("https://ignored.example"), Some("ignored"))?;
    assert!(explicit == api.remote);
    let result = tokio::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "discovery_completes_after_authentication"])
        .env("MESHTERN_TEST_DISCOVERY_URL", server)
        .env("MESHTERN_TEST_GRPC", &api.remote.grpc)
        .env("MESHTERN_TEST_KEY", lab.key(1, "setup")?)
        .env("MESHTERN_TEST_PENDING", pending["key"].as_str().unwrap())
        .env("MESHTERN_TEST_PASSWORD", password)
        .env("SSL_CERT_FILE", lab._dir.path().join("ca.pem"))
        .status()
        .await?;
    assert!(result.success());
    #[cfg(feature = "engine")]
    {
        let home = tempfile::tempdir()?;
        let result = tokio::process::Command::new(env!("CARGO_BIN_EXE_meshtern-agent"))
            .arg("--home")
            .arg(home.path())
            .args(["enroll", "--server", server, "--name", "OpenWrt"])
            .env_remove("MESHTERN_CA")
            .env_remove("MESHTERN_GRPC")
            .env("MESHTERN_ENROLLMENT_KEY", lab.key(1, "setup")?)
            .env("SSL_CERT_FILE", lab._dir.path().join("ca.pem"))
            .output()
            .await?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(Profile::load(home.path())?.remote == api.remote);
    }
    Ok(())
}

#[tokio::test]
async fn discovery_rejects_untrusted_input() {
    let mut remote = Remote {
        https: "https://vpn.test".into(),
        grpc: String::new(),
        ca: String::new(),
    };
    assert_eq!(
        remote
            .complete(Some("http://invalid"), None)
            .unwrap_err()
            .to_string(),
        "INVALID_URL"
    );
    assert_eq!(
        remote.complete(None, None).unwrap_err().to_string(),
        "CA_REQUIRED"
    );
    assert_eq!(
        remote.complete(None, Some("bad")).unwrap_err().to_string(),
        "INVALID_CA"
    );
    for url in [
        "http://vpn.test",
        "https://user:pwd@vpn.test",
        "https://vpn.test/path",
        "https://vpn.test?x",
        "https://vpn.test/#fragment",
        "meshtern://connect?server=http://vpn.test",
        "meshtern://connect?server=https://vpn.test&grpc=http://control.test",
    ] {
        assert_eq!(
            Remote::discover(url, None, None)
                .await
                .err()
                .unwrap()
                .to_string(),
            "INVALID_URL"
        );
    }
    for pem in [
        "not pem",
        "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----",
    ] {
        assert_eq!(
            Remote::discover("https://vpn.test", None, Some(pem))
                .await
                .err()
                .unwrap()
                .to_string(),
            "INVALID_CA"
        );
    }
}

#[tokio::test]
async fn password_then_totp_consumes_even_failed_challenges_and_honors_admin_mfa() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    error(
        api.update(json!({"require_admin_mfa":true})),
        409,
        "ADMIN_MFA_NOT_CONFIGURED",
    )
    .await?;
    let password = id();
    let secret = rand::random::<[u8; 20]>();
    let account = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"alice","role":"admin","password":password,
            "totp":data_encoding::BASE32_NOPAD.encode(&secret)
        }))?,
    )?;
    response(api.update(json!({
        "captcha_mode":"off","session_ttl_hours":2,"login_rate_per_min":5,"public_grpc":api.remote.grpc,
        "trusted_proxies":"127.0.0.1/32"
    })))
    .await?;
    let login = |body: &Value| api.login(body).header("x-forwarded-for", "192.0.2.7");
    for name in ["alice", "unknown"] {
        error(
            login(&json!({"login":name,"password":"incorrect"})),
            401,
            "SESSION_EXPIRED",
        )
        .await?;
    }
    let credentials = json!({"login":"alice","password":password});
    let challenge = response(login(&credentials)).await?;
    assert_eq!(challenge["mfa_required"], true);
    assert_eq!(challenge["organization"], "Acme");
    assert!(challenge.get("token").is_none());
    assert!(challenge.get("public_grpc").is_none() && challenge.get("ca_pem").is_none());
    let token = challenge["mfa_token"].as_str().unwrap();
    let finish = |token: &str, code: &str| {
        api.http
            .post(format!("{}/login/mfa", api.root))
            .header("x-forwarded-for", "192.0.2.7")
            .json(&json!({"mfa_token":token,"code":code}))
    };
    lab.store.read(|db| {
        let (key, owner, expires): (String, String, i64) = db.query_row(
            "SELECT id,account,expires FROM mfa_challenge WHERE tenant=?",
            [&account.tenant],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(key, digest(token));
        assert_eq!(owner, account.id);
        assert!((290_000..=300_000).contains(&(expires - now())));
        Ok(())
    })?;
    error(finish(token, "invalid"), 401, "SESSION_EXPIRED").await?;
    lab.store.read(|db| {
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM mfa_challenge", [], |row| row
                .get::<_, u32>(0))?,
            0
        );
        Ok(())
    })?;
    let expired = response(login(&credentials)).await?;
    lab.store.write(|db| {
        db.execute("UPDATE mfa_challenge SET expires=0", [])?;
        Ok(())
    })?;
    error(
        finish(expired["mfa_token"].as_str().unwrap(), "invalid"),
        401,
        "SESSION_EXPIRED",
    )
    .await?;
    let challenge = response(login(
        &json!({"login":"alice","password":password,"code":""}),
    ))
    .await?;
    let next = challenge["mfa_token"].as_str().unwrap();
    lab.store.read(|db| {
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM mfa_challenge", [], |row| row
                .get::<_, u32>(0))?,
            1
        );
        Ok(())
    })?;
    let code = totp::code(&secret)?;
    error(finish(token, &code), 401, "SESSION_EXPIRED").await?;
    let at = now();
    let signed_in = response(finish(next, &code)).await?;
    assert_eq!(signed_in["public_grpc"], api.remote.grpc);
    assert_eq!(signed_in["ca_pem"], api.remote.ca);
    let session: Session = serde_json::from_value(signed_in)?;
    assert_eq!(session.actor.id, account.id);
    assert!((at + 7_200_000..=now() + 7_200_000).contains(&session.expires));
    error(finish(next, &code), 401, "SESSION_EXPIRED").await?;
    error(login(&credentials), 429, "RATE_LIMITED").await?;
    error(login(&credentials), 429, "RATE_LIMITED").await?;
    error(
        api.login(&json!({"login":"alice","password":"incorrect"}))
            .header("x-forwarded-for", "192.0.2.2"),
        401,
        "SESSION_EXPIRED",
    )
    .await?;
    let audit = response(api.get("audit?source_ip=192.0.2.7")).await?;
    let events: Vec<_> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!([row["action"], row["result"]]))
        .collect();
    assert_eq!(
        json!(events),
        json!([
            ["login.lockout", "denied"],
            ["login", "ok"],
            ["mfa", "ok"],
            ["mfa.challenge", "ok"],
            ["mfa.challenge", "ok"],
            ["mfa", "failed"],
            ["mfa.challenge", "ok"],
            ["login", "failed"],
            ["login", "failed"]
        ])
    );
    response(api.update(json!({"require_admin_mfa":true}))).await?;
    error(api.get("me"), 401, "SESSION_EXPIRED").await?;
    let me = response(
        api.http
            .get(format!("{}/me", api.base))
            .bearer_auth(&session.token),
    )
    .await?;
    assert_eq!(me["actor"]["id"], account.id);
    let no_factor = api
        .http
        .post(format!("{}/accounts", api.base))
        .bearer_auth(&session.token)
        .json(&json!({"login":"new-admin","role":"admin","password":id()}));
    error(no_factor, 400, "ADMIN_MFA_REQUIRED").await?;
    assert!(
        lab.store
            .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))
            .is_err()
    );
    Ok(())
}

async fn challenge(api: &Console) -> Result<(String, String)> {
    let image = response(api.http.get(format!("{}/captcha", api.root))).await?;
    assert_eq!(image["expires_in"], 180);
    let id = image["id"].as_str().unwrap();
    uuid::Uuid::parse_str(id)?;
    Ok((
        id.to_owned(),
        captcha_answer(image["svg"].as_str().unwrap())?,
    ))
}

fn captcha_answer(svg: &str) -> Result<String> {
    assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"));
    let text = svg
        .split_once("</text>")
        .unwrap()
        .0
        .rsplit_once('>')
        .unwrap()
        .1;
    let (left, right) = text
        .strip_suffix(" = ?")
        .unwrap()
        .split_once(" + ")
        .unwrap();
    Ok((left.parse::<u32>()? + right.parse::<u32>()?).to_string())
}

#[tokio::test]
async fn cli_login_requires_a_private_captcha_image_and_accepts_a_direct_otp() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    response(api.update(json!({"captcha_mode":"always"}))).await?;
    let password = id();
    let secret = rand::random::<[u8; 20]>();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"employee","role":"member","password":password,
            "totp":data_encoding::BASE32_NOPAD.encode(&secret)
        }))?,
    )?;
    let home = tempfile::tempdir()?;
    let login = || {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_meshtern"));
        command
            .arg("--home")
            .arg(home.path())
            .args(["login", "--server", &api.remote.https, "--ca"])
            .arg(lab._dir.path().join("ca.pem"))
            .arg("employee")
            .env("MESHTERN_PASSWORD", &password)
            .env_remove("MESHTERN_OTP")
            .stdin(std::process::Stdio::null());
        command
    };
    let missing = login().output().await?;
    assert!(!missing.status.success());
    let message = String::from_utf8(missing.stderr)?;
    assert!(message.contains("CAPTCHA_REQUIRED"), "{message}");
    assert!(!message.contains(&password));
    let challenge_id = message
        .split_once("--captcha-id ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    let image = home.path().read_dir()?.next().unwrap()?.path();
    assert!(message.contains(image.to_str().unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(image.metadata()?.permissions().mode() & 0o777, 0o600);
    }
    let answer = captcha_answer(&std::fs::read_to_string(image)?)?;
    let mfa = login()
        .args(["--captcha-id", challenge_id, "--captcha-answer", &answer])
        .output()
        .await?;
    assert!(!mfa.status.success());
    assert!(String::from_utf8(mfa.stderr)?.contains("MFA_REQUIRED"));
    assert!(!home.path().join("session.token").exists());
    let (captcha_id, answer) = challenge(&api).await?;
    let signed_in = login()
        .args([
            "--captcha-id",
            &captcha_id,
            "--captcha-answer",
            &answer,
            "--code",
            &totp::code(&secret)?,
        ])
        .output()
        .await?;
    assert!(
        signed_in.status.success(),
        "{}",
        String::from_utf8_lossy(&signed_in.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&signed_in.stdout)?["login"],
        "employee"
    );
    let token = std::fs::read_to_string(home.path().join("session.token"))?;
    let me = response(
        api.http
            .get(format!("{}/me", api.base))
            .bearer_auth(token.trim()),
    )
    .await?;
    assert_eq!(me["actor"]["login"], "employee");
    Ok(())
}

#[cfg(feature = "engine")]
#[tokio::test]
async fn desktop_restart_syncs_the_selected_profile_before_opening_the_tunnel() -> Result<()> {
    use meshtern::engine::{
        desktop,
        employee::{Network, Selection},
    };

    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let previous = Remote {
        https: remote.https.replace("localhost", "127.0.0.1"),
        grpc: "https://localhost:1".into(),
        ca: remote.ca.replace('\n', "\r\n"),
    };
    let home = tempfile::tempdir()?;
    let selected = Selection {
        tenant: lab.admin.tenant.clone(),
        owner: lab.admin.id.clone(),
        login: lab.admin.login.clone(),
        organization: "Acme".into(),
        profile_network: None,
        network: Network {
            id: lab.network.clone(),
            name: "office".into(),
        },
        auto_connect: true,
    };
    let path = selected.folder(home.path(), &previous);
    std::fs::create_dir_all(&path)?;
    let initial = lab.profile(&previous, &lab.key(1, "setup")?, "Workstation")?;
    initial.save(&path)?;
    std::fs::write(
        home.path().join("active.json"),
        serde_json::to_vec(&selected)?,
    )?;
    std::fs::write(
        home.path().join("remote.json"),
        serde_json::to_vec(&remote)?,
    )?;
    let config = desktop::Config {
        home: home.path().to_owned(),
        ipc: home.path().join("ipc"),
        remote: Some(previous),
        name: "Workstation".into(),
        // Stop at interface creation, even when the test has TUN privileges.
        tun: "invalid/name".into(),
        listen: "127.0.0.1:0".parse()?,
        advertise: None,
    };
    desktop::serve(
        config,
        || {
            let restored = Profile::load(&path)?;
            assert_eq!(restored.registration.device, initial.registration.device);
            assert!(restored.remote == remote);
            Ok(())
        },
        async {},
    )
    .await?;
    Profile::load(&path)?.channel().await?;
    Ok(())
}

#[cfg(feature = "engine")]
async fn start_desktop() -> Result<(
    tempfile::TempDir,
    impl Fn(Value) -> RequestBuilder,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<()>>,
)> {
    use meshtern::engine::desktop;
    use tokio::sync::oneshot;

    let home = tempfile::tempdir()?;
    let config = desktop::Config {
        home: home.path().to_owned(),
        ipc: home.path().join("ipc"),
        remote: None,
        name: "Workstation".into(),
        tun: "MeshTern".into(),
        listen: "127.0.0.1:0".parse()?,
        advertise: None,
    };
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(desktop::serve(
        config,
        move || {
            ready.send(()).unwrap();
            Ok(())
        },
        async {
            let _ = stopped.await;
        },
    ));
    started.await?;
    let ipc: Value = serde_json::from_slice(&std::fs::read(home.path().join("ipc/service.json"))?)?;
    let client = Client::builder().no_proxy().build()?;
    let command = move |input: Value| {
        client
            .post(format!("http://127.0.0.1:{}/local/v1", ipc["port"]))
            .bearer_auth(ipc["token"].as_str().unwrap())
            .json(&input)
    };
    Ok((home, command, stop, task))
}

#[cfg(feature = "engine")]
async fn desktop_url_only(expected: &Remote) -> Result<()> {
    let (home, command, stop, task) = start_desktop().await?;
    let configure = response(command(
        json!({"action":"configure_server","server":expected.https}),
    ))
    .await?;
    assert_eq!(configure["configured"], true);
    assert!(configure["grpc"].is_null());
    let result = response(command(json!({"action":"sign_in","login":"member",
        "password":std::env::var("MESHTERN_TEST_PASSWORD")?})))
    .await?;
    assert_eq!(result["state"], "choose");
    let saved = std::fs::read(home.path().join("remote.json"))?;
    assert!(&serde_json::from_slice::<Remote>(&saved)? == expected);
    stop.send(()).unwrap();
    task.await??;
    Ok(())
}

#[cfg(feature = "engine")]
#[tokio::test]
async fn desktop_sign_in_refreshes_captcha_and_keeps_mfa_token_inside_service() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let password = id();
    let secret = rand::random::<[u8; 20]>();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"employee","role":"member","password":password,
            "totp":data_encoding::BASE32_NOPAD.encode(&secret)
        }))?,
    )?;
    let (home, command, stop, task) = start_desktop().await?;
    let configure = || {
        command(
            json!({"action":"configure_server","server":api.remote.https,
        "grpc":api.remote.grpc,"ca":api.remote.ca}),
        )
    };
    assert_eq!(
        response(command(json!({"action":"status"}))).await?,
        json!({"state":"signed_out","server":null,"grpc":null,"configured":false})
    );
    assert_eq!(
        command(json!({"action":"fetch_captcha"}))
            .send()
            .await?
            .status(),
        412
    );
    let configured = response(configure()).await?;
    assert_eq!(configured["configured"], true);
    assert_eq!(configured["organization"], "Acme");
    assert_eq!(configured["captcha_required"], false);
    let saved = home.path().join("remote.json");
    assert!(serde_json::from_slice::<Remote>(&std::fs::read(&saved)?)? == api.remote);
    assert_eq!(
        command(json!({"action":"configure_server","server":"http://invalid"}))
            .send()
            .await?
            .status(),
        502
    );
    assert!(serde_json::from_slice::<Remote>(&std::fs::read(saved)?)? == api.remote);
    let initial = || command(json!({"action":"fetch_captcha","if_required":true}));
    assert_eq!(response(initial()).await?["state"], "signed_out");
    response(api.update(json!({"captcha_mode":"always"}))).await?;
    let image = response(initial()).await?;
    assert_eq!(image["state"], "captcha");
    let credentials = json!({"action":"sign_in","login":"employee","password":password});
    let required = response(command(credentials.clone())).await?;
    assert_eq!(required["state"], "captcha");
    assert_ne!(required["id"], image["id"]);
    let mut sign_in = credentials;
    sign_in["captcha_id"] = required["id"].clone();
    sign_in["captcha_answer"] = json!("invalid");
    let invalid = response(command(sign_in.clone())).await?;
    assert_eq!(invalid["invalid"], true);
    let fresh = response(command(json!({"action":"fetch_captcha"}))).await?;
    assert_ne!(fresh["id"], invalid["id"]);
    sign_in["captcha_id"] = fresh["id"].clone();
    sign_in["captcha_answer"] = json!(captcha_answer(fresh["svg"].as_str().unwrap())?);
    assert_eq!(response(command(sign_in)).await?, json!({"state":"mfa"}));
    assert_eq!(
        response(command(json!({"action":"status"}))).await?,
        json!({"state":"signed_out","configured":true,"server":api.remote.https,"grpc":api.remote.grpc})
    );
    let mfa = json!({"action":"login_mfa","code":totp::code(&secret)?});
    let choose = response(command(mfa)).await?;
    assert_eq!(choose["state"], "choose");
    assert_eq!(choose["login"], "employee");
    assert_eq!(configure().send().await?.status(), 409);
    assert!(choose.get("token").is_none());
    response(command(json!({"action":"sign_out"}))).await?;
    assert_eq!(
        command(json!({"action":"login_mfa","code":"123456"}))
            .send()
            .await?
            .status(),
        409
    );
    stop.send(()).unwrap();
    task.await??;
    Ok(())
}

#[tokio::test]
async fn offline_captcha_is_one_use_and_tracks_failures_by_ip_and_login() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let password = id();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"member","role":"member","password":password
        }))?,
    )?;
    let status = |ip: &str| api.status().header("x-forwarded-for", ip);
    let initial = response(status("192.0.2.1")).await?;
    assert_eq!(initial["captcha_url"], "/api/v1/captcha");
    assert_eq!(initial["captcha_mode"], "on_failure");
    assert_eq!(initial["captcha_required"], false);
    let credentials = json!({"login":"member","password":password});
    for _ in 0..3 {
        let wrong = api
            .login(&json!({"login":"member","password":"bad"}))
            .header("x-forwarded-for", "192.0.2.1");
        error(wrong, 401, "SESSION_EXPIRED").await?;
    }
    assert_eq!(
        response(status("192.0.2.2")).await?["captcha_required"],
        true
    );
    response(api.update(json!({"trusted_proxies":"127.0.0.1/32"}))).await?;
    assert_eq!(
        response(status("192.0.2.2")).await?["captcha_required"],
        false
    );
    error(
        api.login(&credentials)
            .header("x-forwarded-for", "192.0.2.2"),
        401,
        "CAPTCHA_REQUIRED",
    )
    .await?;
    let (id, answer) = challenge(&api).await?;
    let solved =
        json!({"login":"member","password":password,"captcha_id":id,"captcha_answer":answer});
    assert!(response(api.login(&solved)).await?["token"].is_string());
    assert_eq!(response(api.status()).await?["captcha_required"], false);
    response(api.update(json!({"captcha_mode":"always"}))).await?;
    assert_eq!(response(api.status()).await?["captcha_required"], true);
    error(api.login(&solved), 401, "INVALID_CAPTCHA").await?;
    let required = api.login(&credentials).send().await?;
    assert_eq!(required.status(), 401);
    let required = required.json::<Value>().await?;
    assert_eq!(required["code"], "CAPTCHA_REQUIRED");
    assert_eq!(required["captcha_required"], true);
    assert_eq!(required["captcha_url"], initial["captcha_url"]);
    assert!(required.get("captcha_answer").is_none());
    let (key, answer) = challenge(&api).await?;
    let mut attempt =
        json!({"login":"owner","password":"invalid","captcha_id":key,"captcha_answer":"0"});
    error(api.login(&attempt), 401, "INVALID_CAPTCHA").await?;
    attempt["captcha_answer"] = json!(answer);
    error(api.login(&attempt), 401, "INVALID_CAPTCHA").await?;
    let (key, answer) = challenge(&api).await?;
    let valid =
        json!({"login":"member","password":password,"captcha_id":key,"captcha_answer":answer});
    assert!(response(api.login(&valid)).await?["token"].is_string());
    response(api.update(json!({"captcha_mode":"off"}))).await?;
    assert_eq!(response(api.status()).await?["captcha_required"], false);
    Ok(())
}

#[tokio::test]
async fn runtime_settings_apply_immediately_persist_and_validate_atomically() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let initial = response(api.get("settings")).await?;
    assert_eq!(initial["organization"], "Acme");
    assert_eq!(initial["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(initial["oidc_configured"], false);
    assert_eq!(initial["oidc_enabled"], true);
    assert_eq!(response(api.status()).await?["oidc_enabled"], false);
    assert_eq!(initial["default_transports"], json!(["udp", "tcp"]));
    assert_eq!(initial["default_language"], "zh-CN");
    assert_eq!(initial["default_timezone"], "UTC");
    assert_eq!(initial["max_enrollment_key_ttl_secs"], 604800);
    assert_eq!(initial["login_rate_per_min"], 20);
    assert_eq!(initial["default_approval"], "manual");
    assert_eq!(initial["session_ttl_hours"], 24);
    assert_eq!(initial["min_password_len"], 12);
    assert_eq!(initial["max_lease_secs"], 86400);
    assert_eq!(initial["captcha_threshold"], 3);
    for (bad, code) in [
        (
            json!({"organization":"Rejected","public_url":"http://center.example"}),
            "INVALID_SERVER_URL",
        ),
        (
            json!({"public_grpc":"https://a:b@bad.example"}),
            "INVALID_SERVER_URL",
        ),
        (
            json!({"trusted_proxies":"192.0.2.1/43"}),
            "INVALID_TRUSTED_PROXIES",
        ),
        (json!({"captcha_mode":"sometimes"}), "INVALID_SETTINGS"),
        (json!({"captcha_threshold":0}), "INVALID_SETTINGS"),
        (json!({"min_password_len":2}), "INVALID_SETTINGS"),
        (json!({"session_ttl_hours":0}), "INVALID_SETTINGS"),
        (json!({"default_transports":[]}), "INVALID_SETTINGS"),
        (json!({"max_lease_secs":0}), "INVALID_SETTINGS"),
        (json!({"default_approval":"open"}), "INVALID_SETTINGS"),
        (json!({"default_language":"invalid"}), "INVALID_SETTINGS"),
        (
            json!({"default_timezone":"Asia/Unknown"}),
            "INVALID_SETTINGS",
        ),
        (
            json!({"max_enrollment_key_ttl_secs":299}),
            "INVALID_SETTINGS",
        ),
        (
            json!({"max_enrollment_key_ttl_secs":2592001}),
            "INVALID_SETTINGS",
        ),
        (json!({"login_rate_per_min":4}), "INVALID_SETTINGS"),
        (json!({"login_rate_per_min":301}), "INVALID_SETTINGS"),
    ] {
        error(api.update(bad), 400, code).await?;
    }
    assert_eq!(response(api.get("settings")).await?, initial);
    let issuer = "https://provider.example";
    api.http.put(format!("{}/provider",api.base)).bearer_auth(&api.admin)
        .json(&json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
            "redirect_uri":format!("{}/",api.remote.https),"token_endpoint":format!("{issuer}/token"),
            "client_id":"lab","jwks_uri":format!("{issuer}/keys")}))
        .send().await?.error_for_status()?;
    let oidc = || {
        api.http
            .post(format!("{}/oidc/start", api.root))
            .json(&json!({}))
    };
    assert_eq!(response(api.status()).await?["oidc"], true);
    assert_eq!(response(api.status()).await?["oidc_enabled"], true);
    assert!(
        response(oidc()).await?["url"]
            .as_str()
            .unwrap()
            .starts_with(issuer)
    );
    let updates = json!({
        "organization":"Acme Asia","public_url":"https://console.example","public_grpc":"https://control.example:28444",
        "trusted_proxies":"127.0.0.1/32,2001:db8::/32","min_password_len":20,"oidc_enabled":false,
        "session_ttl_hours":3,"max_lease_secs":120,"default_approval":"auto","default_language":"en-US",
        "default_timezone":"Asia/Shanghai","max_enrollment_key_ttl_secs":7200,"login_rate_per_min":30
    });
    let updated = response(api.update(updates.clone())).await?;
    for (key, value) in updates.as_object().unwrap() {
        assert_eq!(updated[key], *value);
    }
    assert_eq!(updated["oidc_configured"], true);
    assert!(updated["updated_at"].as_i64().unwrap() > 0);
    let status = response(api.status()).await?;
    assert_eq!(status["oidc"], false);
    assert_eq!(status["oidc_enabled"], false);
    assert_eq!(status["organization"], "Acme Asia");
    error(oidc(), 403, "DENIED").await?;
    let inventory = response(api.get("inventory")).await?;
    assert_eq!(inventory["settings"], updated);
    assert_eq!(inventory["endpoints"]["public_url"], updates["public_url"]);
    assert_eq!(
        inventory["endpoints"]["public_grpc"],
        updates["public_grpc"]
    );
    let create = |password: &str| {
        api.http
            .post(format!("{}/accounts", api.base))
            .bearer_auth(&api.admin)
            .json(&json!({"login":"member","role":"member","password":password}))
    };
    error(create("too-short-1234"), 400, "PASSWORD_LENGTH").await?;
    let password = id();
    response(create(&password)).await?;
    let session: Session = api
        .remote
        .post("login", json!({"login":"member","password":password}))
        .await?;
    assert_eq!(session.organization, "Acme Asia");
    let deploy = |body: Value| {
        api.http
            .post(format!("{}/satellites/deploy-plan", api.base))
            .bearer_auth(&api.admin)
            .json(&body)
    };
    let plan = response(deploy(json!({"name":"edge","network":lab.network,"capabilities":{"gateway":true},"create_key":true}))).await?;
    assert_eq!(plan["transports"], json!(["udp", "tcp"]));
    for endpoint in ["public_url", "public_grpc"] {
        assert!(
            plan["cli_command"]
                .as_str()
                .unwrap()
                .contains(updated[endpoint].as_str().unwrap())
        );
    }
    let persisted =
        response(api.update(json!({"default_transports":["tcp","wss"],"oidc_enabled":true})))
            .await?;
    assert_eq!(response(api.status()).await?["oidc"], true);
    assert!(response(oidc()).await?["url"].is_string());
    let regular = lab.profile(&api.remote, &lab.key(1, "setup")?, "regular")?;
    let edge = lab.profile(
        &api.remote,
        plan["enrollment_key"].as_str().unwrap(),
        "edge",
    )?;
    let inventory = response(api.get("inventory")).await?;
    assert_eq!(
        inventory["devices"][1]["id"],
        regular.registration.device.unwrap()
    );
    assert_eq!(inventory["devices"][1]["transports"], json!(["tcp", "wss"]));
    assert_eq!(
        inventory["satellites"][0]["id"],
        edge.registration.device.unwrap()
    );
    assert_eq!(
        inventory["satellites"][0]["transports"],
        json!(["udp", "tcp"])
    );
    let reloaded = Console::start(&lab).await?;
    assert_eq!(response(reloaded.get("settings")).await?, persisted);
    Ok(())
}

#[tokio::test]
async fn key_and_login_limits_apply_per_tenant_without_a_restart() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let other = Lab::organization(lab.store.clone(), lab._dir.clone(), "Other", "10.1.0.0/24")?;
    let api = Console::start(&lab).await?;
    response(api.update(json!({
        "captcha_mode":"always","login_rate_per_min":5,"max_enrollment_key_ttl_secs":300
    })))
    .await?;
    let issue = |ttl| {
        api.http
            .post(format!("{}/enrollment-keys", api.base))
            .bearer_auth(&api.admin)
            .json(&json!({
                "owner":lab.admin.id,"networks":[lab.network],"kind":"one_time","uses":1,
                "expires": now() + ttl
            }))
    };
    error(issue(-1i64), 400, "INVALID_CREDENTIAL_SCOPE").await?;
    error(issue(600_000), 400, "INVALID_TTL").await?;
    assert!(response(issue(300_000)).await?["key"].is_string());
    let deploy = |ttl: Option<u64>| {
        api.http.post(format!("{}/satellites/deploy-plan", api.base))
        .bearer_auth(&api.admin).json(&json!({
            "name":"edge","network":lab.network,"capabilities":{"gateway":true},"create_key":true,"ttl_secs":ttl
        }))
    };
    error(deploy(Some(600)), 400, "INVALID_TTL").await?;
    let plan = response(deploy(None)).await?;
    assert!(plan["enrollment_key"].is_string());
    assert!((290_000..=300_000).contains(&(plan["expires_at"].as_i64().unwrap() - now())));

    let login = |tenant: &str, name: &str| {
        api.login(&json!({"tenant":tenant,"login":name,"password":"test"}))
    };
    for _ in 0..5 {
        error(login(&lab.admin.tenant, "owner"), 401, "CAPTCHA_REQUIRED").await?;
    }
    error(login(&lab.admin.tenant, "another"), 429, "RATE_LIMITED").await?;
    let (captcha, answer) = challenge(&api).await?;
    error(
        api.login(
            &json!({"tenant":lab.admin.tenant,"login":"owner","password":"test",
        "captcha_id":captcha,"captcha_answer":answer}),
        ),
        401,
        "SESSION_EXPIRED",
    )
    .await?;
    response(api.update(json!({"captcha_mode":"off"}))).await?;
    for _ in 0..4 {
        error(login(&lab.admin.tenant, "owner"), 401, "SESSION_EXPIRED").await?;
    }
    for _ in 0..3 {
        error(login(&lab.admin.tenant, "another"), 429, "RATE_LIMITED").await?;
    }
    error(login(&other.admin.tenant, "owner"), 401, "SESSION_EXPIRED").await?;
    response(api.update(json!({"login_rate_per_min":6}))).await?;
    error(login(&lab.admin.tenant, "owner"), 401, "SESSION_EXPIRED").await?;
    error(login(&lab.admin.tenant, "owner"), 429, "RATE_LIMITED").await?;
    assert_eq!(
        response(api.get("audit?action=login.lockout"))
            .await?
            .as_array()
            .unwrap()
            .len(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn tenant_members_can_download_the_ca_and_only_admins_can_export_a_consistent_database()
-> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let member = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"member","role":"member","password":id()
        }))?,
    )?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, member, "local", None))?
        .token;
    let get = |path: &str| {
        api.http
            .get(format!("{}/{path}", api.base))
            .bearer_auth(&token)
    };
    let backup = |token: &str| {
        api.http
            .post(format!("{}/settings/backup", api.base))
            .bearer_auth(token)
    };
    let ca = get("settings/ca.pem").send().await?.error_for_status()?;
    assert_eq!(ca.headers()["content-type"], "application/x-pem-file");
    assert_eq!(
        ca.headers()["content-disposition"],
        "attachment; filename=\"meshtern-ca.pem\""
    );
    assert_eq!(ca.text().await?, api.remote.ca);
    error(get("settings"), 403, "DENIED").await?;
    error(get("settings/certificates"), 403, "DENIED").await?;
    error(
        api.http
            .post(format!("{}/settings/certificates/server/reissue", api.base))
            .bearer_auth(&token)
            .json(&json!({})),
        403,
        "DENIED",
    )
    .await?;
    error(
        api.http
            .post(format!("{}/devices/unknown/rotate", api.base))
            .bearer_auth(&token),
        403,
        "DENIED",
    )
    .await?;
    error(get("telemetry"), 403, "DENIED").await?;
    error(backup(&token), 403, "DENIED").await?;
    error(
        api.http
            .put(format!("{}/settings", api.base))
            .bearer_auth(&token)
            .json(&json!({"organization":"Denied"})),
        403,
        "DENIED",
    )
    .await?;
    response(api.update(json!({"organization":"Snapshot"}))).await?;
    let export = backup(&api.admin).send().await?.error_for_status()?;
    assert_eq!(export.headers()["content-type"], "application/octet-stream");
    assert_eq!(
        export.headers()["content-disposition"],
        "attachment; filename=\"meshtern-backup.db\""
    );
    let bytes = export.bytes().await?;
    assert!(bytes.starts_with(b"SQLite format 3\0"));
    let path = lab._dir.path().join("export.db");
    std::fs::write(&path, bytes)?;
    let db = Connection::open(&path)?;
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?,
        "ok"
    );
    assert_eq!(
        db.query_row("SELECT name FROM tenant", [], |r| r.get::<_, String>(0))?,
        "Snapshot"
    );
    lab.store.read(|db| {
        for kind in ["settings.updated", "settings.backup_exported"] {
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM audit WHERE tenant=? AND actor=? AND action=?",
                    params![lab.admin.tenant, lab.admin.id, kind],
                    |r| r.get::<_, u32>(0)
                )?,
                1
            );
        }
        Ok(())
    })?;
    response(api.update(json!({"organization":"Acme"}))).await?;
    let _other = Lab::organization(lab.store.clone(), lab._dir.clone(), "Other", "10.1.0.0/24")?;
    error(backup(&api.admin), 409, "BACKUP_REQUIRES_SINGLE_TENANT").await?;
    error(
        api.http
            .post(format!("{}/settings/certificates/server/reissue", api.base))
            .bearer_auth(&api.admin)
            .json(&json!({})),
        409,
        "REISSUE_REQUIRES_SINGLE_TENANT",
    )
    .await?;
    Ok(())
}

#[test]
fn upgrading_v6_preserves_settings_and_adds_v8_defaults_once() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    lab.store.write(|db| {
        db.execute_batch(
            "UPDATE settings SET captcha_mode='always',session_ttl_hours=2;
             ALTER TABLE settings DROP COLUMN default_timezone;
             ALTER TABLE settings DROP COLUMN max_enrollment_key_ttl_secs;
             ALTER TABLE settings DROP COLUMN login_rate_per_min;
             ALTER TABLE settings DROP COLUMN audit_retention_days;
             ALTER TABLE device DROP COLUMN rx_bps;
             ALTER TABLE device DROP COLUMN tx_bps;
             ALTER TABLE audit DROP COLUMN result;
             ALTER TABLE audit DROP COLUMN source_ip;
             ALTER TABLE audit DROP COLUMN detail_json;
             PRAGMA user_version=6;",
        )?;
        Ok(())
    })?;
    drop(lab.store);
    for _ in 0..2 {
        Store::open(lab._dir.path())?.read(|db| {
            assert_eq!(db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?, 13);
            assert!(db.column_exists(None, "device", "rx_bps")?);
            assert!(db.column_exists(None, "device", "tx_bps")?);
            for column in ["result", "source_ip", "detail_json"] {
                assert!(db.column_exists(None, "audit", column)?);
            }
            let settings: (String, u32, String, u32, u32, u32) = db.query_row(
                "SELECT captcha_mode,session_ttl_hours,default_timezone,max_enrollment_key_ttl_secs,login_rate_per_min,audit_retention_days
                 FROM settings WHERE tenant=?", [&lab.admin.tenant],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )?;
            assert_eq!(settings, ("always".into(), 2, "UTC".into(), 604800, 20, 90));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn upgrading_v5_preserves_device_transport_choice_membership_and_login() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let key = lab.key(2, "setup")?;
    let device = lab
        .register(&key, &Keys::generate()?, "existing")?
        .device
        .unwrap();
    let session = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?;
    lab.store.write(|db| {
        db.execute_batch(
            r#"DROP TRIGGER tenant_settings;
            DROP TABLE settings;
            DROP TABLE mfa_challenge;
            ALTER TABLE device DROP COLUMN subnet_router;
            ALTER TABLE device DROP COLUMN transports;
            ALTER TABLE device ADD COLUMN transports TEXT NOT NULL DEFAULT '["udp","tcp","wss"]';
            UPDATE device SET transports='["tcp","wss"]';
            PRAGMA user_version=5;"#,
        )?;
        Ok(())
    })?;
    drop(lab.store);
    for _ in 0..2 {
        let store = Store::open(lab._dir.path())?;
        store.read(|db| {
            assert_eq!(
                db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))?,
                13
            );
            assert!(db.table_exists(None, "mfa_challenge")?);
            let actor = auth::authenticate(db, &session.token, &lab.admin.tenant)?;
            assert_eq!(actor.id, lab.admin.id);
            let row: (String, bool, String, String) = db.query_row(
                "SELECT d.transports,d.subnet_router,m.network,s.default_transports FROM device d
                 JOIN member m ON d.tenant=m.tenant AND d.id=m.device
                 JOIN settings s ON d.tenant=s.tenant WHERE d.id=?",
                [&device],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            assert_eq!(
                row,
                (
                    r#"["tcp","wss"]"#.into(),
                    false,
                    lab.network.clone(),
                    r#"["udp","tcp"]"#.into()
                )
            );
            assert_eq!(
                db.query_row(
                    "SELECT dflt_value FROM pragma_table_info('device') WHERE name='transports'",
                    [],
                    |r| r.get::<_, String>(0)
                )?,
                r#"'["udp","tcp"]'"#
            );
            Ok(())
        })?;
    }
    Ok(())
}

async fn tls_fingerprint(profile: &meshtern::client::Profile, url: &str) -> Result<String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use sha2::{Digest, Sha256};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(
        profile.remote.ca.as_bytes(),
    )?)?;
    let mut config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone(),
    )
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_client_auth_cert(
        vec![CertificateDer::from_pem_slice(
            profile
                .registration
                .certificate
                .as_ref()
                .unwrap()
                .as_bytes(),
        )?],
        PrivateKeyDer::from_pem_slice(profile.keys.control.as_bytes())?,
    )?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp =
        tokio::net::TcpStream::connect(("127.0.0.1", reqwest::Url::parse(url)?.port().unwrap()))
            .await?;
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect("localhost".try_into()?, tcp)
        .await?;
    Ok(format!(
        "{:x}",
        Sha256::digest(&tls.get_ref().1.peer_certificates().unwrap()[0])
    ))
}

#[tokio::test]
async fn live_https_and_grpc_reissue_preserves_existing_streams() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let profile = lab.profile(&api.remote, &lab.key(1, "setup")?, "client")?;
    let expiry =
        meshtern::client::cert_not_after_ms(profile.registration.certificate.as_ref().unwrap())
            .unwrap();
    assert!(!profile.needs_rotation(expiry - 30 * 86_400_000_i64, 30));
    assert!(profile.needs_rotation(expiry - 100, 30));
    let before = response(api.get("settings/certificates")).await?;
    assert_eq!(before["auto_rotate_certs"], true);
    assert_eq!(before["total_devices"], 1);
    assert_eq!(before["expiring_devices"], json!([]));
    assert_eq!(
        response(api.update(json!({"auto_rotate_certs":false}))).await?["auto_rotate_certs"],
        false
    );
    assert_eq!(
        response(api.get("settings")).await?["auto_rotate_certs"],
        false
    );
    let urls = [&api.remote.https, &api.remote.grpc];
    for url in urls {
        assert_eq!(
            tls_fingerprint(&profile, url).await?,
            before["server"]["fingerprint"]
        );
    }
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let mut stream = profile
        .channel()
        .await?
        .sync(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await?
        .into_inner();
    let mut scope = stream.message().await?.unwrap().scope.unwrap();
    let reissue = |body: Value| {
        api.http
            .post(format!("{}/settings/certificates/server/reissue", api.base))
            .bearer_auth(&api.admin)
            .json(&body)
    };
    error(reissue(json!({"hosts":["bad:host"]})), 400, "INVALID_HOSTS").await?;
    let after = response(reissue(
        json!({"hosts":[" localhost ","LOCALHOST","::1","127.0.0.1"]}),
    ))
    .await?;
    assert_eq!(after["sans"], json!(["localhost", "::1", "127.0.0.1"]));
    assert_ne!(after["fingerprint"], before["server"]["fingerprint"]);
    for url in urls {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while tls_fingerprint(&profile, url).await? != after["fingerprint"] {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
    }
    scope.network_id = lab.network.clone();
    tx.send(meshtern::wire::AgentFrame {
        scope: Some(scope),
        event: Some(meshtern::wire::agent_frame::Event::Resume(
            Default::default(),
        )),
    })
    .await?;
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.message())
            .await??
            .is_some()
    );
    assert_eq!(response(reissue(json!({}))).await?["sans"], after["sans"]);
    lab.store.change(|db|{
        db.execute("UPDATE device SET cert_not_after=?",[now()+86_400_000])?;
        assert_eq!(db.query_row("SELECT count(*) FROM audit WHERE action='cert.server_reissued' AND json_array_length(detail_json,'$.sans')=3",[],|r|r.get::<_,i64>(0))?,2);
        Ok(())
    })?;
    let certificates = response(api.get("settings/certificates")).await?;
    assert_eq!(certificates["auto_rotate_certs"], false);
    assert_eq!(certificates["expiring_devices"][0]["name"], "client");
    assert_eq!(certificates["expiring_devices"][0]["satellite"], false);
    let inventory = response(api.get("inventory")).await?;
    assert_eq!(inventory["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(inventory["ca_fingerprint"], before["ca"]["fingerprint"]);
    assert_eq!(inventory["summary"]["expiring_certs"], 1);
    assert_eq!(inventory["devices"][0]["rotate_requested"], false);
    lab.store.change(|db| {
        db.execute("UPDATE device SET tags='[\"relay\"]'", [])?;
        Ok(())
    })?;
    let certificates = response(api.get("settings/certificates")).await?;
    assert_eq!(certificates["expiring_devices"][0]["satellite"], true);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn online_engine_rotates_from_signed_request_and_reconnects() -> Result<()> {
    use meshtern::{client::Profile, engine::mobile::Tunnel};
    use tokio::time::{Duration, sleep, timeout};
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let profile = lab.profile(&api.remote, &lab.key(1, "setup")?, "mobile")?;
    response(api.update(json!({"auto_rotate_certs":false}))).await?;
    let device = profile.registration.device.as_deref().unwrap();
    let home = tempfile::tempdir()?;
    profile.save(home.path())?;
    let mut tunnel = Tunnel::prepare(home.path(), Default::default()).await?;
    let request = || {
        api.http
            .post(format!("{}/devices/{device}/rotate", api.base))
            .bearer_auth(&api.admin)
    };
    for binding in [1, 2] {
        timeout(Duration::from_secs(12), async {
            loop {
                let status = tunnel.execute(meshtern::engine::Action::Status).await?;
                if status["control_online"] == true
                    && Profile::load(home.path())?.registration.binding == binding
                {
                    assert_eq!(status["client_version"], env!("CARGO_PKG_VERSION"));
                    assert_eq!(status["server_version"], env!("CARGO_PKG_VERSION"));
                    assert_eq!(status["update_available"], false);
                    assert_eq!(
                        response(api.get("inventory")).await?["devices"][0]["client_version"],
                        env!("CARGO_PKG_VERSION")
                    );
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        if binding == 1 {
            assert_eq!(
                response(request()).await?,
                json!({"ok":true,"rotate_requested":true})
            );
        }
    }
    tunnel.stop().await;
    let operations = response(api.get("operations")).await?;
    assert_eq!(operations[0]["summary"]["labels"], json!(["mobile"]));
    lab.store.change(|db| {
        assert!(db.query_row(
            "SELECT prev_fingerprint IS NULL AND rotate_requested=0 AND binding=2 FROM device",
            [],
            |r| r.get::<_, bool>(0)
        )?);
        meshtern::enroll::set_status(db, &lab.admin, device, "disabled")
    })?;
    error(request(), 409, "DEVICE_NOT_ACTIVE").await?;
    Ok(())
}

#[tokio::test]
async fn startup_renews_expiring_server_only_when_enabled() -> Result<()> {
    use meshtern::identity::cert_metadata;
    use std::fs;
    for enabled in [false, true] {
        let lab = Lab::new("100.64.0.0/24")?;
        let home = lab._dir.path();
        let issuer: Value = serde_json::from_slice(&fs::read(home.join("issuer.json"))?)?;
        let key = rcgen::KeyPair::from_pem(issuer["ca"].as_str().unwrap())?;
        let ca =
            rcgen::CertificateParams::from_ca_cert_pem(&fs::read_to_string(home.join("ca.pem"))?)?
                .self_signed(&key)?;
        let server = rcgen::KeyPair::from_pem(&fs::read_to_string(home.join("server.key"))?)?;
        let mut leaf = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?;
        leaf.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(10);
        let short = leaf.signed_by(&server, &ca, &key)?.pem();
        fs::write(home.join("server.pem"), &short)?;
        lab.store.change(|db| {
            db.execute("UPDATE settings SET auto_rotate_certs=?", [enabled])?;
            Ok(())
        })?;
        let api = Console::start(&lab).await?;
        let profile = lab.profile(&api.remote, &lab.key(1, "setup")?, "renewal")?;
        let mut rpc = profile.channel().await?;
        rpc.announce(meshtern::wire::Endpoint {
            socket: "127.0.0.1:23456".into(),
        })
        .await?;
        let original = cert_metadata(&short)?;
        let current = response(api.get("settings/certificates")).await?["server"].clone();
        assert_eq!(current["fingerprint"] != original.fingerprint, enabled);
        assert_eq!(current["sans"], json!(original.sans));
        assert_eq!(current["days_remaining"].as_i64().unwrap() >= 360, enabled);
        lab.store.read(|db| {
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM audit WHERE action='cert.server_auto_renewed'",
                    [],
                    |r| r.get::<_, u32>(0)
                )?,
                u32::from(enabled)
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[tokio::test]
async fn metrics_environment_token_requires_a_single_tenant() -> Result<()> {
    const TOKEN: &str = "test-environment-token";
    if std::env::var("MESHTERN_METRICS_TOKEN").as_deref() != Ok(TOKEN) {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "metrics_environment_token_requires_a_single_tenant",
            ])
            .env("MESHTERN_METRICS_TOKEN", TOKEN)
            .status()?;
        assert!(status.success());
        return Ok(());
    }
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let metrics = || {
        api.http
            .get(format!("{}/metrics", api.remote.https))
            .bearer_auth(TOKEN)
    };
    metrics().send().await?.error_for_status()?;
    response(
        api.http
            .post(format!("{}/settings/metrics/token", api.base))
            .bearer_auth(&api.admin),
    )
    .await?;
    let revoked = response(
        api.http
            .delete(format!("{}/settings/metrics/token", api.base))
            .bearer_auth(&api.admin),
    )
    .await?;
    assert_eq!(revoked, json!({"enabled":true}));
    assert_eq!(revoked, response(api.get("settings/metrics")).await?);
    metrics().send().await?.error_for_status()?;
    Lab::organization(lab.store.clone(), lab._dir.clone(), "Other", "10.1.0.0/24")?;
    error(metrics(), 401, "UNAUTHENTICATED").await?;
    lab.store.change(|db| {
        db.execute("UPDATE tenant SET status='deleted' WHERE name='Other'", [])?;
        Ok(())
    })?;
    metrics()
        .header("x-forwarded-for", "192.0.2.10")
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tokio::test]
async fn metrics_rejects_missing_bearer_before_reading_authority() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let metrics = || api.http.get(format!("{}/metrics", api.remote.https));
    response(api.get("settings")).await?;
    std::fs::write(lab._dir.path().join("authority"), "stale")?;
    error(metrics(), 401, "UNAUTHENTICATED").await?;
    error(
        metrics().header("authorization", "Bearer "),
        401,
        "UNAUTHENTICATED",
    )
    .await?;
    error(metrics().bearer_auth("wrong"), 503, "AUTHORITY_UNAVAILABLE").await?;
    for i in 0..40 {
        let reply = metrics()
            .header("x-forwarded-for", format!("192.0.2.{i}"))
            .send()
            .await?;
        if reply.status() == 429 {
            return Ok(());
        }
        assert_eq!(reply.status(), 401);
    }
    anyhow::bail!("metrics requests from the same peer must be throttled")
}

#[tokio::test]
async fn metrics_token_is_single_use_disclosure_and_tenant_scoped() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let other = Lab::organization(lab.store.clone(), lab._dir.clone(), "Other", "10.1.0.0/24")?;
    other.register(&other.key(1, "setup")?, &Keys::generate()?, "other")?;
    let api = Console::start(&lab).await?;
    let metrics = || api.http.get(format!("{}/metrics", api.remote.https));
    let rotate = || {
        api.http
            .post(format!("{}/settings/metrics/token", api.base))
            .bearer_auth(&api.admin)
    };
    assert_eq!(
        response(api.get("settings/metrics")).await?,
        json!({"enabled":false})
    );
    error(metrics(), 401, "UNAUTHENTICATED").await?;
    error(metrics().bearer_auth("wrong"), 401, "UNAUTHENTICATED").await?;
    let first = rotate().send().await?.error_for_status()?;
    assert_eq!(first.headers()["cache-control"], "no-store");
    let first: Value = first.json().await?;
    let token = first["token"].as_str().unwrap();
    assert!(token.len() >= 40);
    assert_eq!(
        response(api.get("settings/metrics")).await?,
        json!({"enabled":true})
    );
    error(metrics().bearer_auth("wrong"), 401, "UNAUTHENTICATED").await?;
    let result = metrics()
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        result.headers()["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(result.headers()["cache-control"], "no-store");
    let body = result.text().await?;
    assert!(body.ends_with('\n'));
    let mut lines = body.lines().peekable();
    let mut families = std::collections::BTreeSet::new();
    while let Some(help) = lines.next() {
        let (name, description) = help
            .strip_prefix("# HELP ")
            .unwrap()
            .split_once(' ')
            .unwrap();
        assert!(name.starts_with("meshtern_") && !description.is_empty());
        assert!(families.insert(name), "duplicate declaration for {name}");
        let kind = match name {
            "meshtern_relay_rx_bytes_total"
            | "meshtern_relay_tx_bytes_total"
            | "meshtern_auth_denied_total" => "counter",
            _ => "gauge",
        };
        assert_eq!(lines.next().unwrap(), format!("# TYPE {name} {kind}"));
        let mut count = 0;
        while let Some(sample) = lines.next_if(|line| !line.starts_with('#')) {
            assert_eq!(sample.split(['{', ' ']).next(), Some(name));
            assert!(
                sample
                    .rsplit_once(' ')
                    .unwrap()
                    .1
                    .parse::<f64>()?
                    .is_finite()
            );
            count += 1;
        }
        assert_eq!(
            count,
            if name == "meshtern_devices_total" {
                3
            } else {
                1
            }
        );
    }
    assert_eq!(families.len(), 15);
    assert!(body.contains("meshtern_devices_total{status=\"active\"} 0\n"));
    assert!(body.contains(&format!(
        "meshtern_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    )));
    for name in [
        "devices_online",
        "satellites_total",
        "satellites_online",
        "p2p_peers",
        "relay_peers",
        "p2p_ratio",
        "relay_rx_bytes_total",
        "relay_tx_bytes_total",
        "policy_rev",
        "policy_sync_pending_deliveries",
        "policy_sync_failed_deliveries",
        "auth_denied_total",
        "cert_min_days_remaining",
    ] {
        assert!(families.contains(format!("meshtern_{name}").as_str()));
    }
    let next = response(rotate()).await?;
    let new = next["token"].as_str().unwrap();
    error(metrics().bearer_auth(token), 401, "UNAUTHENTICATED").await?;
    metrics()
        .bearer_auth(new)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        response(
            api.http
                .delete(format!("{}/settings/metrics/token", api.base))
                .bearer_auth(&api.admin)
        )
        .await?,
        json!({"enabled":false})
    );
    error(metrics().bearer_auth(new), 401, "UNAUTHENTICATED").await?;
    lab.store.read(|db| {
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM audit WHERE action LIKE 'settings.metrics_token_%'",
                [],
                |r| r.get::<_, u64>(0)
            )?,
            3
        );
        Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn webhook_crud_authorization_redaction_and_ssrf() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let url = format!("{}/webhooks", api.base);
    let create = |body: &Value| api.http.post(&url).bearer_auth(&api.admin).json(body);
    let mut input =
        json!({"name":"ops","events":["device.pending"],"secret":"private-signing-key"});
    for address in [
        "http://169.254.169.254",
        "http://[fe80::1]",
        "https://user@example.com/",
        "http://0.0.0.0",
    ] {
        input["url"] = json!(address);
        error(create(&input), 400, "INVALID_WEBHOOK_URL").await?;
    }
    if std::env::var("MESHTERN_ALLOW_LOOPBACK_WEBHOOKS").as_deref() != Ok("1") {
        input["url"] = json!("http://127.0.0.1");
        error(create(&input), 400, "INVALID_WEBHOOK_URL").await?;
    }
    input["url"] = json!("https://localhost/test?token=secret-query");
    let created = response(create(&input)).await?;
    assert_eq!(created["has_secret"], true);
    assert!(created.get("secret").is_none());
    let item = format!("{url}/{}", created["id"].as_str().unwrap());
    let list = response(api.get("webhooks")).await?;
    assert_eq!(list["webhooks"][0], created);
    assert!(!list.to_string().contains("private-signing-key"));
    let operator = std::fs::read_to_string(lab._dir.path().join("operator.token"))?
        .trim()
        .to_owned();
    let delegation = response(api.http.post(format!("{}/delegations",api.base)).bearer_auth(&api.admin)
        .json(&json!({"operator":digest(&operator),"expires":now()+60_000,"scopes":[lab.network]}))).await?;
    for request in [
        api.http.get(&url),
        api.http.post(&url).json(&input),
        api.http.put(&item).json(&input),
        api.http.delete(&item),
        api.http.post(format!("{item}/test")),
        api.http.get(format!("{}/settings/metrics", api.base)),
        api.http
            .post(format!("{}/settings/metrics/token", api.base)),
    ] {
        error(
            request
                .bearer_auth(&operator)
                .header("x-meshtern-delegation", delegation["id"].as_str().unwrap()),
            403,
            "DENIED",
        )
        .await?;
    }
    input.as_object_mut().unwrap().remove("secret");
    let update = |body: &Value| api.http.put(&item).bearer_auth(&api.admin).json(body);
    assert_eq!(response(update(&input)).await?["has_secret"], true);
    input["secret"] = json!("");
    assert_eq!(response(update(&input)).await?["has_secret"], false);
    if std::env::var("MESHTERN_ALLOW_LOOPBACK_WEBHOOKS").as_deref() != Ok("1") {
        let result = response(
            api.http
                .post(format!("{item}/test"))
                .bearer_auth(&api.admin),
        )
        .await?;
        assert_eq!(
            result,
            json!({"ok":false,"status":null,"error":"blocked address"})
        );
    }
    for _ in 1..20 {
        response(create(&input)).await?;
    }
    error(create(&input), 409, "WEBHOOK_LIMIT").await?;
    assert_eq!(
        api.http
            .delete(&item)
            .bearer_auth(&api.admin)
            .send()
            .await?
            .status(),
        204
    );
    error(update(&input), 404, "RESOURCE_NOT_FOUND").await?;
    lab.store.read(|db| {
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM audit WHERE action LIKE 'webhook.%' AND
            (detail_json LIKE '%secret-query%' OR detail_json LIKE '%private-signing-key%')",
                [],
                |r| r.get::<_, u64>(0)
            )?,
            0
        );
        Ok(())
    })?;
    Ok(())
}
