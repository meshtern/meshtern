#[path = "common/totp.rs"]
mod totp;

use anyhow::Result;
use meshtern::{
    api, auth,
    control::{Center, Redis},
    identity::Issuer,
    store::{Store, digest, id},
};
use parking_lot::Mutex;
use reqwest::Client;
use serde_json::{Value, json};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::{Instant, sleep, timeout},
};

#[derive(Default)]
struct Data {
    entries: HashMap<String, (String, Instant)>,
    commands: Vec<Vec<String>>,
    disconnect: bool,
    close_after_ping: bool,
    stall: bool,
}

impl Data {
    fn execute(&mut self, args: &[String]) -> String {
        let now = Instant::now();
        self.entries.retain(|_, (_, expiry)| *expiry > now);
        match args[0].as_str() {
            "PING" => "+PONG\r\n".into(),
            "AUTH" | "SELECT" => "+OK\r\n".into(),
            "SET" => {
                assert_eq!(args[3], "EX");
                let expiry = now + Duration::from_secs(args[4].parse().unwrap());
                self.entries
                    .insert(args[1].clone(), (args[2].clone(), expiry));
                "+OK\r\n".into()
            }
            "GET" | "GETDEL" => {
                let row = match args[0].as_str() {
                    "GET" => self.entries.get(&args[1]).cloned(),
                    _ => self.entries.remove(&args[1]),
                };
                match row {
                    Some((value, _)) => format!("${}\r\n{value}\r\n", value.len()),
                    None => "$-1\r\n".into(),
                }
            }
            "DEL" => format!(":{}\r\n", u8::from(self.entries.remove(&args[1]).is_some())),
            "EVAL" => {
                assert!(args[1].contains("'INCR'") && args[1].contains("'EXPIRE'"));
                assert_eq!(args[2], "1");
                let entry = self.entries.entry(args[3].clone()).or_insert_with(|| {
                    (
                        "0".into(),
                        now + Duration::from_secs(args[4].parse().unwrap()),
                    )
                });
                entry.0 = (entry.0.parse::<u64>().unwrap() + 1).to_string();
                format!(":{}\r\n", entry.0)
            }
            _ => panic!("unexpected Redis command"),
        }
    }
}

async fn respond(
    socket: impl AsyncRead + AsyncWrite + Unpin,
    data: Arc<Mutex<Data>>,
) -> Result<()> {
    let mut socket = BufReader::new(socket);
    loop {
        let mut line = String::new();
        if socket.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let count = line.trim().strip_prefix('*').unwrap().parse::<usize>()?;
        let mut args = Vec::new();
        for _ in 0..count {
            line.clear();
            socket.read_line(&mut line).await?;
            let size = line.trim().strip_prefix('$').unwrap().parse::<usize>()?;
            let mut bytes = vec![0; size + 2];
            socket.read_exact(&mut bytes).await?;
            assert_eq!(&bytes[size..], b"\r\n");
            bytes.truncate(size);
            args.push(String::from_utf8(bytes)?);
        }
        let (reply, stall) = {
            let mut data = data.lock();
            if data.disconnect {
                return Ok(());
            }
            let reply = data.execute(&args);
            data.commands.push(args);
            (reply, data.stall)
        };
        if stall {
            sleep(Duration::from_secs(3)).await;
        }
        socket.write_all(reply.as_bytes()).await?;
        if reply == "+PONG\r\n" && data.lock().close_after_ping {
            return Ok(());
        }
    }
}

struct Mock {
    addr: SocketAddr,
    data: Arc<Mutex<Data>>,
}

impl Mock {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let data = Arc::new(Mutex::new(Data::default()));
        let shared = data.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(respond(socket, shared.clone()));
            }
        });
        Ok(Self { addr, data })
    }

    fn client(&self) -> Arc<Redis> {
        Arc::new(Redis::parse(&format!("redis://{}", self.addr)).unwrap())
    }
}

#[test]
fn urls_and_errors_do_not_disclose_credentials() {
    for host in ["localhost", "[::1]:6379/0", "127.0.0.1:1234/9"] {
        let redis = Redis::parse(&format!("rediss://alice:private@{host}")).unwrap();
        assert!(!format!("{redis:?}").contains("private"));
    }
    for url in [
        "http://user:private@example.com",
        "redis://user:private@/0",
        "redis://user:private@localhost:99999",
        "redis://user:private@localhost/-1",
        "redis://user:private@localhost/2/3",
        "redis://user:private%zz@localhost",
        "redis://user:private@localhost?db=1",
    ] {
        let error = Redis::parse(url).unwrap_err();
        assert!(!format!("{error:?}").contains("private"));
    }
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_meshtern"))
        .env("MESHTERN_REDIS_URL", "redis://:private@localhost")
        .args(["serve", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("--redis-url") && !stdout.contains("private"));
}

#[test]
fn rediss_rejects_missing_or_invalid_explicit_ca() -> Result<()> {
    if std::env::var_os("MESHTERN_TEST_BAD_CA").is_some() {
        let error = Redis::parse("rediss://localhost").unwrap_err();
        assert!(error.to_string().contains("SSL_CERT_FILE"));
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("bundle.pem");
    for content in [
        None,
        Some("-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"),
    ] {
        if let Some(pem) = content {
            std::fs::write(&file, pem)?;
        }
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "rediss_rejects_missing_or_invalid_explicit_ca"])
            .env("MESHTERN_TEST_BAD_CA", "1")
            .env("SSL_CERT_FILE", &file)
            .status()?;
        assert!(status.success());
    }
    Ok(())
}

#[tokio::test]
async fn stale_connection_reconnects_once_and_reselects_database() -> Result<()> {
    let mock = Mock::start().await?;
    let redis = Redis::parse(&format!("redis://{}/4", mock.addr))?;
    mock.data.lock().close_after_ping = true;
    redis.ping().await?;
    redis.ping().await?;
    let data = mock.data.lock();
    let commands: Vec<_> = data.commands.iter().map(|args| args[0].as_str()).collect();
    assert_eq!(commands, ["SELECT", "PING", "SELECT", "PING"]);
    Ok(())
}

#[tokio::test]
async fn auth_select_bulk_and_fixed_window_expiry() -> Result<()> {
    let mock = Mock::start().await?;
    let redis = Redis::parse(&format!("redis://alice:p%40ss%3Aword@{}/4", mock.addr))?;
    redis.ping().await?;
    let value = "云\r\n".repeat(1400);
    redis.set_ex("key", &value, 12).await?;
    assert_eq!(redis.get("key").await?, Some(value));
    redis.del("key").await?;
    assert_eq!(redis.get("key").await?, None);
    assert_eq!(redis.increment("attempts", 60).await?, 1);
    let expiry = mock.data.lock().entries["attempts"].1;
    assert_eq!(redis.increment("attempts", 60).await?, 2);
    assert_eq!(mock.data.lock().entries["attempts"].1, expiry);
    mock.data.lock().entries.get_mut("attempts").unwrap().1 = Instant::now();
    assert_eq!(redis.increment("attempts", 60).await?, 1);
    Redis::parse(&format!("redis://:pass@{}", mock.addr))?
        .ping()
        .await?;
    let data = mock.data.lock();
    assert_eq!(data.commands[0], ["AUTH", "alice", "p@ss:word"]);
    assert_eq!(data.commands[1], ["SELECT", "4"]);
    assert_eq!(&data.commands[3][3..], ["EX", "12"]);
    assert_eq!(data.commands[data.commands.len() - 2], ["AUTH", "pass"]);
    Ok(())
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[tokio::test]
async fn rediss_verifies_the_server_and_sends_resp_over_tls() -> Result<()> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    if let Ok(endpoint) = std::env::var("MESHTERN_TEST_REDIS_TLS") {
        let redis = Redis::parse(&endpoint)?;
        redis.ping().await?;
        redis.set_ex("tls", "ok", 10).await?;
        assert_eq!(redis.get("tls").await?.as_deref(), Some("ok"));
        return Ok(());
    }
    meshtern::client::configure_tls();
    let dir = tempfile::tempdir()?;
    Issuer::init(dir.path(), vec!["127.0.0.1".into()])?;
    let config = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone(),
    )
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from_pem_file(
            dir.path().join("server.pem"),
        )?],
        PrivateKeyDer::from_pem_file(dir.path().join("server.key"))?,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("rediss://{}", listener.local_addr()?);
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        while let Ok((socket, _)) = listener.accept().await {
            if let Ok(stream) = acceptor.accept(socket).await {
                tokio::spawn(respond(stream, Arc::default()));
            }
        }
    });
    assert!(Redis::parse(&url)?.ping().await.is_err());
    let status = tokio::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "rediss_verifies_the_server_and_sends_resp_over_tls",
        ])
        .env("MESHTERN_TEST_REDIS_TLS", url)
        .env("SSL_CERT_FILE", dir.path().join("ca.pem"))
        .status()
        .await?;
    assert!(status.success());
    Ok(())
}

struct Deployment {
    dir: tempfile::TempDir,
    store: Store,
    credentials: Value,
    token: String,
}

impl Deployment {
    fn new(totp: Option<String>) -> Result<Self> {
        meshtern::client::configure_tls();
        let dir = tempfile::tempdir()?;
        let store = Store::create(dir.path())?;
        Issuer::init(dir.path(), vec!["localhost".into()])?;
        let password = id();
        let session = auth::setup(
            &store,
            auth::TenantInput {
                name: "Acme".into(),
                login: "owner".into(),
                password: password.clone(),
            },
            totp,
        )?;
        Ok(Self {
            dir,
            store,
            credentials: json!({"login":"owner", "password":password}),
            token: session.token,
        })
    }

    async fn serve(&self, redis: Arc<Redis>) -> Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let center =
            Center::new(self.store.clone(), Issuer::load(self.dir.path())?).with_redis(Some(redis));
        let url = format!("http://{}/api/v1", listener.local_addr()?);
        tokio::spawn(api::listen(
            center,
            self.dir.path().to_owned(),
            listener,
            None,
            true,
        ));
        Ok(url)
    }
}

#[tokio::test]
async fn sessions_fill_on_read_and_login_and_cannot_survive_logout() -> Result<()> {
    let mock = Mock::start().await?;
    let deployment = Deployment::new(None)?;
    let root = deployment.serve(mock.client()).await?;
    let http = Client::new();
    let session = |token: &str| http.get(format!("{root}/session")).bearer_auth(token);
    let key = format!("meshtern:session:{}", digest(&deployment.token));
    let reply = session(&deployment.token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(reply["organization"], "Acme");
    assert!(!mock.data.lock().entries[&key].0.contains(&deployment.token));
    session(&deployment.token)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        mock.data
            .lock()
            .commands
            .iter()
            .filter(|cmd| cmd[0] == "SET" && cmd[1] == key)
            .count(),
        1
    );
    let signed_in = http
        .post(format!("{root}/login"))
        .json(&deployment.credentials)
        .send()
        .await?
        .error_for_status()?
        .json::<auth::Session>()
        .await?;
    let key = format!("meshtern:session:{}", digest(&signed_in.token));
    let stale = mock.data.lock().entries[&key].clone();
    assert!(!stale.0.contains(&signed_in.token));
    http.post(format!("{root}/logout"))
        .bearer_auth(&signed_in.token)
        .send()
        .await?
        .error_for_status()?;
    assert!(!mock.data.lock().entries.contains_key(&key));
    mock.data.lock().entries.insert(key, stale);
    assert_eq!(session(&signed_in.token).send().await?.status(), 401);
    deployment.store.change(|db| {
        db.execute("UPDATE settings SET require_admin_mfa=1", [])?;
        Ok(())
    })?;
    assert_eq!(session(&deployment.token).send().await?.status(), 401);
    Ok(())
}

async fn captcha_login(http: &Client, root: &str, mut login: Value) -> Result<Value> {
    let image = http
        .get(format!("{root}/captcha"))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let text = image["svg"]
        .as_str()
        .unwrap()
        .split_once(" = ?")
        .unwrap()
        .0
        .rsplit_once('>')
        .unwrap()
        .1;
    let (left, right) = text.split_once(" + ").unwrap();
    login["captcha_id"] = image["id"].clone();
    login["captcha_answer"] = json!((left.parse::<u32>()? + right.parse::<u32>()?).to_string());
    Ok(login)
}

#[tokio::test]
async fn two_centers_share_captcha_consumption_and_login_budget() -> Result<()> {
    let mock = Mock::start().await?;
    let deployment = Deployment::new(None)?;
    deployment.store.change(|db| {
        db.execute(
            "UPDATE settings SET login_rate_per_min=5,captcha_mode='always'",
            [],
        )?;
        Ok(())
    })?;
    let first = deployment.serve(mock.client()).await?;
    let second = deployment.serve(mock.client()).await?;
    let http = Client::new();
    let login = captcha_login(&http, &first, deployment.credentials.clone()).await?;
    let key = format!("meshtern:captcha:{}", login["captcha_id"].as_str().unwrap());
    assert!(mock.data.lock().entries.contains_key(&key));
    http.post(format!("{second}/login"))
        .json(&login)
        .send()
        .await?
        .error_for_status()?;
    assert!(!mock.data.lock().entries.contains_key(&key));
    for root in [&first, &second, &first, &second] {
        let response = http
            .post(format!("{root}/login"))
            .json(&login)
            .send()
            .await?;
        assert_eq!(response.json::<Value>().await?["code"], "INVALID_CAPTCHA");
    }
    assert_eq!(
        http.post(format!("{first}/login"))
            .json(&login)
            .send()
            .await?
            .status(),
        429
    );
    assert!(
        mock.data
            .lock()
            .entries
            .contains_key("meshtern:rl:source:127.0.0.1")
    );
    Ok(())
}

#[tokio::test]
async fn mfa_is_consumed_once_even_after_a_wrong_code() -> Result<()> {
    let mock = Mock::start().await?;
    let secret = rand::random::<[u8; 20]>();
    let deployment = Deployment::new(Some(data_encoding::BASE32_NOPAD.encode(&secret)))?;
    let root = deployment.serve(mock.client()).await?;
    let http = Client::new();
    for expected in [401, 200] {
        let challenge = http
            .post(format!("{root}/login"))
            .json(&deployment.credentials)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let token = challenge["mfa_token"].as_str().unwrap();
        let key = format!("meshtern:mfa:{}", digest(token));
        assert!(!mock.data.lock().entries[&key].0.contains(token));
        let code = match expected {
            401 => "invalid".to_string(),
            _ => totp::code(&secret)?,
        };
        let finish = || {
            http.post(format!("{root}/login/mfa"))
                .json(&json!({"mfa_token":token,"code":code}))
        };
        let response = finish().send().await?;
        assert_eq!(response.status(), expected);
        assert!(!mock.data.lock().entries.contains_key(&key));
        assert_eq!(finish().send().await?.status(), 401);
    }
    Ok(())
}

#[tokio::test]
async fn timeout_and_disconnect_fall_back_and_reconnect() -> Result<()> {
    let mock = Mock::start().await?;
    let deployment = Deployment::new(None)?;
    let redis = mock.client();
    let root = deployment.serve(redis.clone()).await?;
    let http = Client::new();
    mock.data.lock().stall = true;
    timeout(
        Duration::from_secs(2),
        http.get(format!("{root}/session"))
            .bearer_auth(&deployment.token)
            .send(),
    )
    .await??
    .error_for_status()?;
    mock.data.lock().stall = false;
    sleep(Duration::from_millis(1050)).await;
    redis.ping().await?;
    mock.data.lock().disconnect = true;
    let login = captcha_login(&http, &root, deployment.credentials.clone()).await?;
    http.post(format!("{root}/login"))
        .json(&login)
        .send()
        .await?
        .error_for_status()?;
    let replay = http
        .post(format!("{root}/login"))
        .json(&login)
        .send()
        .await?;
    assert_eq!(replay.json::<Value>().await?["code"], "INVALID_CAPTCHA");
    Ok(())
}
