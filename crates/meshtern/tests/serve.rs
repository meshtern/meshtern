use anyhow::{Result, ensure};
use meshtern::{auth::Session, store::id};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, hash_map::Entry},
    fs,
    io::ErrorKind,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::Path,
    process::Stdio,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

fn meshtern(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_meshtern"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("MESHTERN_") {
            cmd.env_remove(name);
        }
    }
    cmd.arg("--home").arg(home);
    cmd
}

async fn initialize() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let init = meshtern(dir.path()).arg("init").output().await?;
    ensure!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    Ok(dir)
}

async fn serve(home: &Path, env: &[(&str, &str)], args: &[&str]) -> Result<(Child, String)> {
    let mut child = meshtern(home)
        .arg("serve")
        .args(args)
        .envs(env.iter().copied())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .await?;
    ensure!(line.starts_with("MeshTern "), "serve failed: {line}");
    Ok((child, line.trim_end().to_owned()))
}

#[tokio::test]
async fn default_listeners_match_the_local_api_client() -> Result<()> {
    let dir = initialize().await?;
    let home = dir.path();
    for (env, expected) in [
        (&[][..], "HTTPS 127.0.0.1:3001"),
        (&[("MESHTERN_REDIS_URL", "")][..], "HTTPS 127.0.0.1:3001"),
        (
            &[("MESHTERN_PLAIN_HTTP", "true")][..],
            "HTTP 127.0.0.1:3000",
        ),
    ] {
        let (mut child, line) = serve(home, env, &[]).await?;
        assert_eq!(line, format!("MeshTern {expected} / gRPC 127.0.0.1:28444"));
        let api = meshtern(home)
            .envs(env.iter().copied())
            .args(["api", "GET", "health"])
            .output()
            .await?;
        child.kill().await?;
        ensure!(
            api.status.success(),
            "{}",
            String::from_utf8_lossy(&api.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&api.stdout)?["ready"],
            true
        );
    }
    Ok(())
}

#[tokio::test]
async fn listener_overrides_follow_cli_address_port_and_mode_precedence() -> Result<()> {
    let dir = initialize().await?;
    let home = dir.path();
    let mut reservations = HashMap::new();
    let mut reserve = |ip: &str, control: bool| -> std::io::Result<SocketAddr> {
        loop {
            let tcp = TcpListener::bind((ip, 0))?;
            let addr = tcp.local_addr()?;
            if let Entry::Vacant(entry) = reservations.entry(addr.port()) {
                let udp = match control.then(|| UdpSocket::bind(addr)).transpose() {
                    Err(err) if err.kind() == ErrorKind::AddrInUse => continue,
                    result => result?,
                };
                entry.insert((tcp, udp));
                return Ok(addr);
            }
        }
    };
    let http_port = reserve("::1", false)?.port().to_string();
    let https_port = reserve("::1", false)?.port().to_string();
    let control_port = reserve("::1", true)?.port().to_string();
    let port = reserve("::1", false)?.port().to_string();
    let https_addr = reserve("127.0.0.1", false)?.to_string();
    let grpc_addr = reserve("127.0.0.1", true)?.to_string();
    let cli_https = reserve("127.0.0.1", false)?.to_string();
    let cli_grpc = reserve("127.0.0.1", true)?.to_string();
    let mut env = vec![
        ("MESHTERN_BIND", "::1"),
        ("MESHTERN_HTTP_PORT", &http_port),
        ("MESHTERN_HTTPS_PORT", &https_port),
        ("MESHTERN_CONTROL_PORT", &control_port),
        ("MESHTERN_PLAIN_HTTP", "false"),
    ];
    drop(reservations);
    for (args, mode, expected_port) in [
        (&[][..], "HTTPS", &https_port),
        (&["--plain-http"][..], "HTTP", &http_port),
    ] {
        let (mut child, line) = serve(home, &env, args).await?;
        assert_eq!(
            line,
            format!("MeshTern {mode} [::1]:{expected_port} / gRPC [::1]:{control_port}")
        );
        child.kill().await?;
    }
    env.push(("MESHTERN_PORT", &port));
    for (args, mode) in [(&[][..], "HTTPS"), (&["--plain-http"][..], "HTTP")] {
        let (mut child, line) = serve(home, &env, args).await?;
        assert_eq!(
            line,
            format!("MeshTern {mode} [::1]:{port} / gRPC [::1]:{control_port}")
        );
        child.kill().await?;
    }
    env.extend([
        ("MESHTERN_HTTPS", https_addr.as_str()),
        ("MESHTERN_GRPC_ADDR", grpc_addr.as_str()),
    ]);
    let (mut child, line) = serve(home, &env, &[]).await?;
    assert_eq!(
        line,
        format!("MeshTern HTTPS {https_addr} / gRPC {grpc_addr}")
    );
    child.kill().await?;
    let args = ["--https", &cli_https, "--grpc", &cli_grpc];
    let (mut child, line) = serve(home, &env, &args).await?;
    assert_eq!(
        line,
        format!("MeshTern HTTPS {cli_https} / gRPC {cli_grpc}")
    );
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn only_trusted_peers_can_split_source_buckets() -> Result<()> {
    let dir = initialize().await?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for (proxies, trusted) in [
        ("", false),
        ("192.0.2.0/24", false),
        ("127.0.0.1, ::1, 10.0.0.0/8, 2001:db8::/32", true),
    ] {
        let (mut child, line) = serve(
            dir.path(),
            &[("MESHTERN_TRUSTED_PROXIES", proxies)],
            &[
                "--plain-http",
                "--https",
                "127.0.0.1:0",
                "--grpc",
                "127.0.0.1:0",
            ],
        )
        .await?;
        let address = line.split_whitespace().nth(2).unwrap();
        let post = || client.post(format!("http://{address}/api/v1/login"));
        let mut limited = false;
        for i in 1..=80 {
            let mut request = post()
                .header("x-forwarded-for", format!("192.0.2.{i}"))
                .header("x-real-ip", format!("203.0.113.{i}"));
            if trusted {
                request = request.header(
                    "x-forwarded-for",
                    "invalid, 198.51.100.1, 10.1.2.3, 2001:db8::1",
                );
            }
            let status = request.send().await?.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break;
            }
            assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        assert!(limited, "source budget not enforced for {proxies}");
        if !trusted {
            let base = format!("http://{address}/api/v1/bootstrap");
            for request in [
                client.get(format!("{base}/status")),
                client.post(format!("{base}/init")),
            ] {
                assert_eq!(
                    request.send().await?.status(),
                    StatusCode::TOO_MANY_REQUESTS
                );
            }
        }
        let next = post()
            .header("x-forwarded-for", "198.51.100.2")
            .header("x-real-ip", "203.0.113.200")
            .send()
            .await?;
        if !trusted {
            assert_eq!(next.status(), StatusCode::TOO_MANY_REQUESTS);
            child.kill().await?;
            continue;
        }
        assert_eq!(next.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let fallback = post()
            .header("x-forwarded-for", "invalid")
            .header("x-real-ip", "::ffff:198.51.100.1")
            .send()
            .await?;
        assert_eq!(fallback.status(), StatusCode::TOO_MANY_REQUESTS);
        for i in 1..=70 {
            let response = post()
                .header("x-forwarded-for", format!("10.0.0.{i}, ::1"))
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        child.kill().await?;
    }
    Ok(())
}

async fn serve_api(home: &Path, env: &[(&str, &str)]) -> Result<(Child, String, u16)> {
    let (child, line) = serve(
        home,
        env,
        &[
            "--plain-http",
            "--https",
            "127.0.0.1:0",
            "--grpc",
            "127.0.0.1:0",
        ],
    )
    .await?;
    let address = line.split_whitespace().nth(2).unwrap();
    let grpc: std::net::SocketAddr = line.split_whitespace().last().unwrap().parse()?;
    Ok((child, format!("http://{address}/api/v1"), grpc.port()))
}

#[tokio::test]
async fn online_backup_works_without_a_system_temp_directory() -> Result<()> {
    let home = initialize().await?;
    let not_a_directory = home.path().join("authority");
    let path = not_a_directory.to_str().unwrap();
    let (_server, api, _) = serve_api(
        home.path(),
        &[("TMPDIR", path), ("TEMP", path), ("TMP", path)],
    )
    .await?;
    let http = Client::builder().no_proxy().build()?;
    let session = http
        .post(format!("{api}/bootstrap/init"))
        .json(&json!({
            "setup_token":fs::read_to_string(home.path().join("operator.token"))?,
            "organization":"Acme","login":"owner","password":id()
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<Session>()
        .await?;
    let export = http
        .post(format!(
            "{api}/tenants/{}/settings/backup",
            session.actor.tenant
        ))
        .bearer_auth(session.token)
        .send()
        .await?;
    assert_eq!(export.status(), StatusCode::OK);
    assert!(export.bytes().await?.starts_with(b"SQLite format 3\0"));
    assert!(!home.path().read_dir()?.any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("meshtern-")
    }));
    Ok(())
}

#[tokio::test]
async fn setup_is_atomic_and_returns_the_first_live_session() -> Result<()> {
    let home = initialize().await?;
    let token = fs::read_to_string(home.path().join("operator.token"))?;
    assert!(token.ends_with('\n'));
    let (_server, api, _) = serve_api(home.path(), &[]).await?;
    let http = Client::builder().no_proxy().build()?;
    let status = || http.get(format!("{api}/bootstrap/status")).send();
    assert_eq!(
        status().await?.json::<Value>().await?,
        json!({
            "initialized":false, "suspended":false, "tenant":null, "organization":null, "oidc":false,
            "public_url":null,
            "oidc_enabled":false,"captcha_mode":"on_failure","captcha_required":false,"captcha_url":"/api/v1/captcha"
        })
    );
    let credentials = json!({"login":"owner", "password":id()});
    let login = || http.post(format!("{api}/login")).json(&credentials).send();
    assert_eq!(
        login().await?.json::<Value>().await?["code"],
        "NO_ACTIVE_TENANT"
    );
    let tenants = |token: &str| http.get(format!("{api}/tenants")).bearer_auth(token).send();
    let wrong = tenants("incorrect").await?;
    assert_eq!(wrong.status(), 401);
    assert_eq!(
        wrong.json::<Value>().await?["code"],
        "INVALID_PLATFORM_TOKEN"
    );
    let setup = |token: &str, totp: Option<&str>| {
        http.post(format!("{api}/bootstrap/init"))
            .json(&json!({
                "setup_token":token, "organization":"Acme", "login":"owner",
                "password":credentials["password"], "totp":totp
            }))
            .send()
    };
    let wrong = setup("incorrect", None).await?;
    assert_eq!(wrong.status(), 401);
    assert_eq!(wrong.json::<Value>().await?["code"], "INVALID_SETUP_TOKEN");
    let padded = format!(" \t{token}  ");
    assert_eq!(setup(&padded, Some("invalid")).await?.status(), 400);
    assert_eq!(status().await?.json::<Value>().await?["initialized"], false);
    let (one, two) = tokio::try_join!(setup(&padded, None), setup(&padded, None))?;
    let (created, duplicate) = match one.status().as_u16() {
        201 => (one, two),
        _ => (two, one),
    };
    assert_eq!(created.status(), 201);
    let session = created.json::<Session>().await?;
    assert_eq!(session.actor.role, meshtern::auth::Role::Admin);
    assert_eq!(session.organization, "Acme");
    for response in [duplicate, setup(&token, None).await?] {
        assert_eq!(response.status(), 409);
        assert_eq!(
            response.json::<Value>().await?["code"],
            "ALREADY_INITIALIZED"
        );
    }
    assert_eq!(
        status().await?.json::<Value>().await?,
        json!({
            "initialized":true, "suspended":false, "tenant":session.actor.tenant, "organization":"Acme", "oidc":false,
            "public_url":null,
            "oidc_enabled":false,"captcha_mode":"on_failure","captcha_required":false,"captcha_url":"/api/v1/captcha"
        })
    );
    let me = http
        .get(format!("{api}/tenants/{}/me", session.actor.tenant))
        .bearer_auth(format!("  {}  ", session.token))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(me["actor"]["id"], session.actor.id);
    let denied = tenants(&session.token).await?;
    assert_eq!(denied.status(), 403);
    assert_eq!(denied.json::<Value>().await?["code"], "DENIED");
    tenants(&format!("  {}  ", token.trim()))
        .await?
        .error_for_status()?;
    assert_eq!(
        login()
            .await?
            .error_for_status()?
            .json::<Session>()
            .await?
            .actor
            .id,
        session.actor.id
    );
    http.put(format!("{api}/tenants/{}/status", session.actor.tenant))
        .bearer_auth(token.trim())
        .json(&json!({"status":"suspended"}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        status().await?.json::<Value>().await?,
        json!({"initialized":true, "suspended":true, "tenant":session.actor.tenant, "organization":"Acme", "oidc":false,
            "public_url":null,
            "oidc_enabled":false,"captcha_mode":"on_failure","captcha_required":false,"captcha_url":"/api/v1/captcha"})
    );
    let second = http
        .post(format!("{api}/tenants"))
        .bearer_auth(token.trim())
        .header("idempotency-key", id())
        .json(&json!({"name":"Other","login":"owner","password":id()}))
        .send()
        .await?;
    assert_eq!(second.status(), 409);
    assert_eq!(
        second.json::<Value>().await?["code"],
        "COMMUNITY_SINGLE_ORG"
    );
    assert_eq!(
        login().await?.json::<Value>().await?["code"],
        "NO_ACTIVE_TENANT"
    );
    Ok(())
}

#[tokio::test]
async fn serve_provisions_once_and_ignores_later_bootstrap_credentials() -> Result<()> {
    let home = initialize().await?;
    let http = Client::builder().no_proxy().build()?;
    let password = id();
    let vars = [
        ("MESHTERN_ADMIN_USER", "admin"),
        ("MESHTERN_ADMIN_PASSWORD", password.as_str()),
        ("MESHTERN_PUBLIC_GRPC", "https://control.example:18444"),
        ("MESHTERN_PUBLIC_URL", "https://console.example"),
        ("MESHTERN_TRUSTED_PROXIES", "10.0.0.0/8"),
    ];
    let (mut server, api, port) = serve_api(home.path(), &vars).await?;
    let forwarded = || {
        http.get(format!("{api}/bootstrap/status"))
            .header("x-forwarded-proto", "https")
            .send()
    };
    assert!(
        forwarded()
            .await?
            .json::<Value>()
            .await?
            .get("ca_pem")
            .is_none()
    );
    let login = |api: &str| {
        http.post(format!("{api}/login"))
            .json(&json!({"login":"admin","password":password}))
            .send()
    };
    let session = login(&api)
        .await?
        .error_for_status()?
        .json::<Session>()
        .await?;
    assert_eq!(session.organization, "MeshTern");
    let current = || {
        http.get(format!("{api}/session"))
            .bearer_auth(&session.token)
            .header("x-forwarded-proto", "https")
            .send()
    };
    let insecure = current().await?.error_for_status()?.json::<Value>().await?;
    assert_eq!(insecure["public_grpc"], vars[2].1);
    assert!(insecure["ca_pem"].is_null());
    let base = format!("{api}/tenants/{}", session.actor.tenant);
    let inventory = http
        .get(format!("{base}/inventory"))
        .bearer_auth(&session.token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(
        inventory["endpoints"],
        json!({"control_port":port,"public_grpc":vars[2].1,"public_url":vars[3].1})
    );
    assert_eq!(inventory["tenant_limit"], 1);
    assert_eq!(inventory["settings"]["trusted_proxies"], vars[4].1);
    http.put(format!("{base}/settings"))
        .bearer_auth(&session.token)
        .json(&json!({"trusted_proxies":"127.0.0.1/32"}))
        .send()
        .await?
        .error_for_status()?;
    let status = forwarded().await?.json::<Value>().await?;
    assert!(status.get("public_grpc").is_none() && status.get("ca_pem").is_none());
    assert_eq!(
        current().await?.error_for_status()?.json::<Value>().await?["ca_pem"],
        fs::read_to_string(home.path().join("ca.pem"))?
    );
    http.put(format!("{base}/settings"))
        .bearer_auth(&session.token)
        .json(&json!({"public_url":"https://updated.example","trusted_proxies":""}))
        .send()
        .await?
        .error_for_status()?;
    server.kill().await?;
    let (_server, api, _) = serve_api(
        home.path(),
        &[
            vars[0],
            ("MESHTERN_ADMIN_PASSWORD", "short"),
            ("MESHTERN_ORG_NAME", "Changed"),
            vars[2],
            vars[3],
            vars[4],
        ],
    )
    .await?;
    let after = login(&api)
        .await?
        .error_for_status()?
        .json::<Session>()
        .await?;
    assert_eq!(after.actor.id, session.actor.id);
    assert_eq!(after.organization, "MeshTern");
    let settings = format!("{api}/tenants/{}/settings", after.actor.tenant);
    let persisted: Value = http
        .get(&settings)
        .bearer_auth(&after.token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(persisted["public_url"], "https://updated.example");
    assert_eq!(persisted["public_grpc"], vars[2].1);
    assert_eq!(persisted["trusted_proxies"], "");
    let restored: Value = http
        .put(&settings)
        .bearer_auth(&after.token)
        .json(&json!({"public_url":null}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(restored["public_url"], vars[3].1);
    Ok(())
}
