mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::{Context, Result};
use common::Lab;
use hmac::{Hmac, Mac};
use meshtern::{
    auth::{self, Session},
    client::Remote,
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
    response(api.update(json!({"captcha_mode":"off","session_ttl_hours":2}))).await?;
    for name in ["alice", "unknown"] {
        error(
            api.login(&json!({"login":name,"password":"incorrect"})),
            401,
            "SESSION_EXPIRED",
        )
        .await?;
    }
    let credentials = json!({"login":"alice","password":password});
    let challenge = response(api.login(&credentials)).await?;
    assert_eq!(challenge["mfa_required"], true);
    assert_eq!(challenge["organization"], "Acme");
    assert!(challenge.get("token").is_none());
    let token = challenge["mfa_token"].as_str().unwrap();
    let finish = |token: &str, code: &str| {
        api.http
            .post(format!("{}/login/mfa", api.root))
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
    let expired = response(api.login(&credentials)).await?;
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
    let challenge =
        response(api.login(&json!({"login":"alice","password":password,"code":""}))).await?;
    let next = challenge["mfa_token"].as_str().unwrap();
    lab.store.read(|db| {
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM mfa_challenge", [], |row| row
                .get::<_, u32>(0))?,
            1
        );
        Ok(())
    })?;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&secret)?;
    mac.update(&(now() / 30_000).to_be_bytes());
    let output = mac.finalize().into_bytes();
    let offset = usize::from(output[19] & 15);
    let digits = u32::from_be_bytes(output[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    let code = format!("{:06}", digits % 1_000_000);
    error(finish(token, &code), 401, "SESSION_EXPIRED").await?;
    let at = now();
    let session: Session = serde_json::from_value(response(finish(next, &code)).await?)?;
    assert_eq!(session.actor.id, account.id);
    assert!((at + 7_200_000..=now() + 7_200_000).contains(&session.expires));
    error(finish(next, &code), 401, "SESSION_EXPIRED").await?;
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
    let svg = image["svg"].as_str().unwrap();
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
    Ok((
        id.into(),
        (left.parse::<u32>()? + right.parse::<u32>()?).to_string(),
    ))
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
    error(api.login(&credentials), 401, "CAPTCHA_REQUIRED").await?;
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
    assert_eq!(initial["default_transports"], json!(["udp", "tcp"]));
    assert_eq!(initial["default_language"], "zh-CN");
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
    assert!(
        response(oidc()).await?["url"]
            .as_str()
            .unwrap()
            .starts_with(issuer)
    );
    let updates = json!({
        "organization":"Acme Asia","public_url":"https://console.example","public_grpc":"https://control.example:28444",
        "trusted_proxies":"127.0.0.1/32,2001:db8::/32","min_password_len":20,"oidc_enabled":false,
        "session_ttl_hours":3,"max_lease_secs":120,"default_approval":"auto","default_language":"en-US"
    });
    let updated = response(api.update(updates.clone())).await?;
    for (key, value) in updates.as_object().unwrap() {
        assert_eq!(updated[key], *value);
    }
    assert_eq!(updated["oidc_configured"], true);
    assert!(updated["updated_at"].as_i64().unwrap() > 0);
    let status = response(api.status()).await?;
    assert_eq!(status["oidc"], false);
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
                6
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
