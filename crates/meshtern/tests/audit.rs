mod common;
#[path = "common/oidc.rs"]
mod oidc;
#[path = "common/rpc.rs"]
mod rpc;
#[path = "common/totp.rs"]
mod totp;

use anyhow::Result;
use common::Lab;
use meshtern::{
    auth::{self, Actor, LoginResponse},
    client::Remote,
    store::{audit_event, id, now},
};
use reqwest::{Client, Method, RequestBuilder, Url};
use rusqlite::params;
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};

struct Console {
    http: Client,
    base: String,
    token: String,
    remote: Remote,
}

impl Console {
    async fn start(lab: &Lab) -> Result<Self> {
        let remote = lab.start().await?;
        let admin = lab
            .store
            .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?;
        Ok(Self {
            http: remote.http()?,
            base: format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant),
            token: admin.token,
            remote,
        })
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}/{path}", self.base))
            .bearer_auth(&self.token)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        Ok(self
            .request(Method::GET, path)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn post(&self, path: &str, data: Value) -> Result<Value> {
        Ok(self
            .request(Method::POST, path)
            .json(&data)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
}

#[tokio::test]
async fn self_service_uses_only_the_callers_sessions_and_audits_changes() -> Result<()> {
    use meshtern::store::digest;
    let lab = Lab::new("100.64.0.0/24")?;
    let mut api = Console::start(&lab).await?;
    let old = id();
    let new = id();
    let account = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"a+b@example.org","password":old,"role":"admin"
        }))?,
    )?;
    let login = |password: &str| {
        api.http
            .post(format!("{}/api/v1/login", api.remote.https))
            .json(&json!({"login":account.login,"password":password}))
    };
    let first = login(&old)
        .send()
        .await?
        .error_for_status()?
        .json::<auth::Session>()
        .await?;
    let other = login(&old)
        .send()
        .await?
        .error_for_status()?
        .json::<auth::Session>()
        .await?;
    let owner = std::mem::replace(&mut api.token, first.token);
    let profile = || {
        api.http
            .get(format!("{}/me/profile", api.base))
            .header("cookie", format!("meshtern_session={}", api.token))
    };
    let data: Value = profile().send().await?.error_for_status()?.json().await?;
    assert_eq!(data["id"], account.id);
    assert_eq!(data["role_name"], "admin");
    assert_eq!(data["has_password"], true);
    assert_eq!(data["require_mfa"], false);
    assert_eq!(data["min_password_len"], 12);
    let sessions = data["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    for s in sessions {
        let hash = s["id"].as_str().unwrap();
        assert_eq!(hash.len(), 16);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(s["method"], "local");
    }
    for value in [
        &api.token,
        &other.token,
        &old,
        &digest(&api.token),
        &digest(&other.token),
    ] {
        assert!(!data.to_string().contains(value));
    }
    let change = |current: &str, next: &str| {
        api.request(Method::PUT, "me/password")
            .json(&json!({"current_password":current,"new_password":next}))
    };
    assert_eq!(change("wrong", &new).send().await?.status(), 403);
    for invalid in ["short", &"x".repeat(513)] {
        assert_eq!(
            change(&old, invalid).send().await?.json::<Value>().await?["code"],
            "PASSWORD_LENGTH"
        );
    }
    change(&old, &new).send().await?.error_for_status()?;
    assert_eq!(login(&old).send().await?.status(), 401);
    let session = |token: &str| {
        api.http
            .get(format!("{}/me/profile", api.base))
            .bearer_auth(token)
    };
    assert_eq!(session(&other.token).send().await?.status(), 401);
    assert_eq!(session(&owner).send().await?.status(), 200);
    let current = api.get("me/profile").await?;
    assert_eq!(current["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(current["sessions"][0]["current"], true);
    let next = login(&new)
        .send()
        .await?
        .error_for_status()?
        .json::<auth::Session>()
        .await?;
    let revoked: Value = api
        .request(Method::DELETE, "me/sessions")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(revoked, json!({"revoked":1}));
    assert_eq!(session(&next.token).send().await?.status(), 401);
    assert_eq!(profile().send().await?.status(), 200);
    let audit = api.get("audit").await?;
    let denied = api
        .get("audit?action=account.password_changed&result=denied")
        .await?;
    assert_eq!(denied.as_array().unwrap().len(), 1);
    assert_eq!(denied[0]["actor"], account.id);
    assert_eq!(denied[0]["detail"], json!({}));
    for action in ["account.password_changed", "account.sessions_revoked"] {
        assert!(
            audit
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["action"] == action
                    && v["actor"] == account.id
                    && v["object"] == account.id
                    && v["result"] == "ok")
        );
    }
    Ok(())
}

#[tokio::test]
async fn self_service_totp_requires_password_and_fresh_code_and_honors_admin_policy() -> Result<()>
{
    let lab = Lab::new("100.64.0.0/24")?;
    let mut api = Console::start(&lab).await?;
    let password = id();
    let actor = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"a+b@example.org","password":password,"role":"admin"
        }))?,
    )?;
    api.token = lab
        .store
        .write(|db| auth::issue_session(db, actor.clone(), "local", None))?
        .token;
    let setup = api.post("me/totp/setup", json!({})).await?;
    let secret = setup["secret"].as_str().unwrap();
    let key = data_encoding::BASE32_NOPAD.decode(secret.as_bytes())?;
    assert_eq!(key.len(), 20);
    assert_eq!(
        setup["otpauth_uri"],
        format!("otpauth://totp/MeshTern:a%2Bb%40example.org?secret={secret}&issuer=MeshTern")
    );
    assert_eq!(api.get("me/profile").await?["mfa"], false);
    let enable = |body: Value| api.request(Method::PUT, "me/totp").json(&body);
    assert_eq!(
        enable(json!({"secret":secret,"code":totp::code(&key)?}))
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        enable(json!({"secret":"?","code":"000000","current_password":password}))
            .send()
            .await?
            .status(),
        400
    );
    assert_eq!(
        enable(json!({"secret":secret,"code":"12345","current_password":password}))
            .send()
            .await?
            .status(),
        403
    );
    let code = totp::code(&key)?;
    enable(json!({"secret":secret,"code":code,"current_password":password}))
        .send()
        .await?
        .error_for_status()?;
    let profile = api.get("me/profile").await?;
    assert_eq!(profile["mfa"], true);
    assert!(!profile.to_string().contains(secret));
    let disable = |code: &str| {
        api.request(Method::DELETE, "me/totp")
            .json(&json!({"code":code,"current_password":password}))
    };
    assert_eq!(disable(&code).send().await?.status(), 403);
    let require = |value: bool| {
        api.request(Method::PUT, "settings")
            .json(&json!({"require_admin_mfa":value}))
    };
    require(true).send().await?.error_for_status()?;
    assert_eq!(api.get("me/profile").await?["require_mfa"], true);
    let denied = disable(&code).send().await?;
    assert_eq!(denied.status(), 409);
    assert_eq!(denied.json::<Value>().await?["code"], "MFA_REQUIRED");
    require(false).send().await?.error_for_status()?;
    // Move the recorded step back one window without a wall-clock sleep.
    lab.store.write(|db| {
        db.execute(
            "UPDATE account SET totp_step=totp_step-1 WHERE tenant=? AND id=?",
            params![actor.tenant, actor.id],
        )?;
        Ok(())
    })?;
    disable(&totp::code(&key)?)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(api.get("me/profile").await?["mfa"], false);
    let audit = api.get("audit").await?;
    assert!(!audit.to_string().contains(secret));
    for action in ["account.mfa_enabled", "account.mfa_disabled"] {
        assert!(
            audit
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["action"] == action && v["actor"] == actor.id)
        );
    }
    Ok(())
}

#[tokio::test]
async fn group_admin_can_manage_own_credentials_and_sessions() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let mut api = Console::start(&lab).await?;
    let password = id();
    let next = id();
    let manager = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"manager","role":"group_admin","scope":[lab.network],"password":password
        }))?,
    )?;
    api.token = lab
        .store
        .write(|db| {
            db.execute(
                "UPDATE settings SET require_admin_mfa=1 WHERE tenant=?",
                [&lab.admin.tenant],
            )?;
            auth::issue_session(db, manager, "local", None)
        })?
        .token;
    let profile = api.get("me/profile").await?;
    assert_eq!(profile["role"], "group_admin");
    assert_eq!(profile["require_mfa"], false);
    api.request(Method::PUT, "me/password")
        .json(&json!({"current_password":password,"new_password":next}))
        .send()
        .await?
        .error_for_status()?;
    let setup = api.post("me/totp/setup", json!({})).await?;
    let secret = setup["secret"].as_str().unwrap();
    let key = data_encoding::BASE32_NOPAD.decode(secret.as_bytes())?;
    api.request(Method::PUT, "me/totp")
        .json(&json!({"current_password":next,"secret":secret,"code":totp::code(&key)?}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(api.get("me/profile").await?["mfa"], true);
    api.request(Method::DELETE, "me/sessions")
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tokio::test]
async fn oidc_only_totp_attempts_are_audited_and_rate_limited() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let key = [17; 20];
    let secret = data_encoding::BASE32_NOPAD.encode(&key);
    let actor = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"sso","role":"member","issuer":"https://example.org","subject":"sso","totp":secret
        }))?,
    )?;
    let code = totp::code(&key)?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, actor.clone(), "oidc", Some(&code)))?
        .token;
    let attempt = || {
        api.http
            .delete(format!("{}/me/totp", api.base))
            .bearer_auth(&token)
            .json(&json!({"code":"wrong"}))
    };
    for _ in 0..8 {
        assert_eq!(attempt().send().await?.status(), 403);
    }
    let limited = attempt().send().await?;
    assert_eq!(limited.status(), 429);
    assert_eq!(limited.json::<Value>().await?["code"], "RATE_LIMITED");
    let events = api
        .get("audit?action=account.mfa_disabled&result=denied")
        .await?;
    assert_eq!(events.as_array().unwrap().len(), 8);
    assert!(
        events
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["actor"] == actor.id
                && event["source_ip"] == "127.0.0.1"
                && event["detail"] == json!({}))
    );
    Ok(())
}

#[tokio::test]
async fn delegated_support_cannot_use_self_service() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let operator = std::fs::read_to_string(lab._dir.path().join("operator.token"))?;
    let token = operator.trim();
    let grant = api
        .post(
            "delegations",
            json!({"operator":meshtern::store::digest(token),
        "expires":now()+60_000,"scopes":[lab.network]}),
        )
        .await?;
    for (method, path) in [
        (Method::GET, "profile"),
        (Method::PUT, "password"),
        (Method::POST, "totp/setup"),
        (Method::PUT, "totp"),
        (Method::DELETE, "totp"),
        (Method::DELETE, "sessions"),
    ] {
        let denied = api
            .http
            .request(method, format!("{}/me/{path}", api.base))
            .bearer_auth(token)
            .header("x-meshtern-delegation", grant["id"].as_str().unwrap())
            .json(&json!({}))
            .send()
            .await?;
        assert_eq!(denied.status(), 403);
        assert_eq!(denied.json::<Value>().await?["code"], "DENIED");
    }
    Ok(())
}

#[tokio::test]
async fn unrelated_changes_do_not_put_an_online_device_behind() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let profile = lab.profile(&api.remote, &lab.key(1, "setup")?, "unaffected")?;
    let path = format!(
        "devices/{}/diagnostics",
        profile.registration.device.as_ref().unwrap()
    );
    let sync = tokio::spawn(async move {
        meshtern::client::sync(&profile, &Default::default(), |_| Ok(())).await
    });
    let before = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let result = api.get(&path).await?;
            if result["online"] == true {
                return Ok::<_, anyhow::Error>(result);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    api.request(Method::PUT, "groups/unrelated")
        .json(&json!({}))
        .send()
        .await?
        .error_for_status()?;
    let diagnosis = api.get(&path).await?;
    sync.abort();
    assert_eq!(diagnosis["online"], true);
    assert!(diagnosis["policy_rev"].as_u64() > before["policy_rev"].as_u64());
    assert_eq!(diagnosis["applied_rev"], Value::Null);
    assert_eq!(diagnosis["sync_lag"], 0);
    assert_eq!(
        diagnosis["checks"][1],
        json!({"id":"policy_sync","status":"ok","code":"synced"})
    );
    Ok(())
}

#[tokio::test]
async fn operations_link_device_group_and_network_audits() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let device = lab
        .profile(&api.remote, &lab.key(1, "setup")?, "laptop")?
        .registration
        .device
        .unwrap();
    let network = api
        .post(
            "networks",
            json!({"name":"branch","initial_policy":"mesh",
        "pool":{"cidr":"10.24.0.0/24"}}),
        )
        .await?;
    let network = network["id"].as_str().unwrap();
    let member = format!("networks/{network}/members/{device}");
    for (method, path, body) in [
        (Method::PUT, "groups/staff".to_owned(), json!({})),
        (Method::PUT, member.clone(), json!({})),
        (Method::DELETE, member, json!({})),
        (
            Method::PUT,
            format!("devices/{device}/status"),
            json!({"status":"disabled"}),
        ),
    ] {
        api.request(method, &path)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
    }
    let operations = api.get("operations").await?;
    for (index, (kind, label)) in [
        ("device", "laptop"),
        ("network", "branch"),
        ("network", "branch"),
        ("group", "staff"),
        ("network", "branch"),
    ]
    .into_iter()
    .enumerate()
    {
        let summary = &operations[index]["summary"];
        assert_eq!(summary["kind"], kind);
        assert_eq!(summary["labels"], json!([label]));
    }
    Ok(())
}

#[tokio::test]
async fn recent_operations_and_failed_deliveries_follow_current_scope() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let device = lab
        .profile(&api.remote, &lab.key(1, "setup")?, "laptop")?
        .registration
        .device
        .unwrap();
    let other = api
        .post(
            "networks",
            json!({"name":"branch","pool":{"cidr":"10.24.0.0/24"}}),
        )
        .await?;
    let branch = other["id"].as_str().unwrap();
    api.request(Method::PUT, &format!("networks/{branch}/members/{device}"))
        .json(&json!({}))
        .send()
        .await?
        .error_for_status()?;
    api.request(Method::PUT, "groups/staff")
        .json(&json!({}))
        .send()
        .await?
        .error_for_status()?;
    let role = api.post("roles",json!({"name":"Maintainer","permissions":["devices:read","devices:write","devices:admin"]})).await?;
    let actor: Actor = serde_json::from_value(
        api.post(
            "accounts",
            json!({
                "login":"maintainer","password":id(),"role_id":role["id"]
            }),
        )
        .await?,
    )?;
    let session = || {
        lab.store.write(|db| {
            auth::issue_session(
                db,
                auth::account(db, &actor.tenant, &actor.id)?,
                "local",
                None,
            )
        })
    };
    let token = session()?.token;
    for i in 1..=6 {
        api.http
            .put(format!("{}/devices/{device}/posture", api.base))
            .bearer_auth(&token)
            .json(&json!({"rx_bps":4096*i}))
            .send()
            .await?
            .error_for_status()?;
    }
    lab.store.write(|db| {
        db.execute(
            "UPDATE delivery SET reason='REJECTED' WHERE tenant=? AND device=?",
            params![actor.tenant, device],
        )?;
        Ok(())
    })?;
    let diagnosis = api.get(&format!("devices/{device}/diagnostics")).await?;
    let failures = diagnosis["failed_deliveries"].as_array().unwrap();
    assert_eq!(failures.len(), 10);
    assert_eq!(failures[0]["rev"], diagnosis["policy_rev"]);
    assert_eq!(failures[0]["operation_id"], failures[1]["operation_id"]);
    assert_ne!(failures[0]["network_id"], failures[1]["network_id"]);
    api.http
        .post(format!("{}/devices/{device}/revoke", api.base))
        .bearer_auth(&token)
        .header("idempotency-key", id())
        .send()
        .await?
        .error_for_status()?;
    for (scope, visible) in [
        (json!({"networks":[lab.network]}), 1),
        (json!({"groups":["staff"]}), 0),
    ] {
        api.request(Method::PUT, &format!("roles/{}", actor.role_id))
            .json(&json!({"resource_scopes":scope}))
            .send()
            .await?
            .error_for_status()?;
        let rows: Value = api
            .http
            .get(format!("{}/operations", api.base))
            .bearer_auth(session()?.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(rows[0]["summary"]["kind"], "revoke");
        assert_eq!(rows[0]["summary"]["labels"], json!([]));
        assert_eq!(rows[1]["required_executors"], visible);
        assert_eq!(rows[1]["failed_executors"], visible);
        assert_eq!(rows[1]["summary"]["labels"], json!([]));
    }
    Ok(())
}

#[tokio::test]
async fn operations_and_device_diagnostics_follow_delivery_and_visibility() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let key = lab.key(2, "setup")?;
    let phone = lab
        .profile(&api.remote, &key, "phone")?
        .registration
        .device
        .unwrap();
    let server = lab
        .profile(&api.remote, &key, "server")?
        .registration
        .device
        .unwrap();
    let path = format!("devices/{server}/diagnostics");
    let tenant = &lab.admin.tenant;
    let other = api
        .post(
            "networks",
            json!({"name":"other","pool":{"cidr":"10.55.0.0/24"}}),
        )
        .await?;
    for (login, role, network, status) in [
        ("limited", "auditor", &other["id"], 404),
        ("reader", "auditor", &json!(lab.network), 200),
        ("employee", "member", &json!(lab.network), 403),
    ] {
        let actor = auth::add_user(
            &lab.store,
            &lab.admin,
            serde_json::from_value(json!({
                "login":login,"role":role,"password":id(),"resource_scopes":{"networks":[network]}
            }))?,
        )?;
        let token = lab
            .store
            .write(|db| auth::issue_session(db, actor, "local", None))?
            .token;
        let response = api
            .http
            .get(format!("{}/{path}", api.base))
            .bearer_auth(token)
            .send()
            .await?;
        assert_eq!(response.status(), status);
    }
    let changes = json!({"changes":[{"action":"put_rule","rule":{
        "id":"read","network":lab.network,"target":{"kind":"device","device_id":server,
        "network":lab.network,"name":"Files"},"subjects":{"devices":[phone]},"bidirectional":true,
        "services":[{"protocol":"tcp","port":443}]
    }}]});
    let preview = api.post("policy/preview", changes.clone()).await?;
    let progress: Value = api
        .request(Method::POST, "policy/changes")
        .header("if-match", preview["base_policy_rev"].to_string())
        .header("idempotency-key", id())
        .json(&changes)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let op = progress["operation_id"].as_str().unwrap();
    let pending = &api.get("operations").await?[0];
    assert_eq!(pending["id"], op);
    assert_eq!(pending["actor_id"], lab.admin.id);
    assert_eq!(pending["actor_login"], lab.admin.login);
    assert_eq!(pending["rev"], progress["policy_rev"]);
    assert_eq!(pending["accepted"], progress["accepted_at"]);
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["required_executors"], 2);
    assert_eq!(pending["offline_executors"], 2);
    assert_eq!(
        pending["summary"],
        json!({"kind":"policy","added_rules":1,"updated_rules":0,
        "removed_rules":0,"added_resources":0,"updated_resources":0,"removed_resources":0,"labels":["read"]})
    );
    let initial = api.get(&path).await?;
    assert_eq!(initial["device_id"], server);
    assert_eq!(initial["online"], false);
    assert_eq!(initial["pending_deliveries"], 1);
    assert_eq!(initial["checks"][0]["code"], "offline");
    assert_eq!(initial["checks"][1]["code"], "behind");
    assert_eq!(initial["checks"][2]["code"], "ready");
    assert_eq!(initial["checks"][3]["code"], "none_online");
    assert_eq!(initial["checks"][4]["code"], "non_compliant");
    lab.store.write(|db| {
        db.execute(
            "UPDATE delivery SET applied=? WHERE tenant=? AND operation=? AND device=?",
            params![now(), tenant, op, phone],
        )?;
        db.execute(
            "UPDATE delivery SET reason='REJECTED' WHERE tenant=? AND operation=? AND device=?",
            params![tenant, op, server],
        )?;
        Ok(())
    })?;
    let failed = &api.get("operations").await?[0];
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["failed_executors"], 1);
    assert_eq!(failed["applied_executors"], 1);
    assert_eq!(failed["offline_executors"], 0);
    let diagnosis = api.get(&path).await?;
    assert_eq!(diagnosis["pending_deliveries"], 0);
    assert_eq!(diagnosis["failed_deliveries"][0]["operation_id"], op);
    assert_eq!(diagnosis["failed_deliveries"][0]["network_id"], lab.network);
    assert_eq!(diagnosis["failed_deliveries"][0]["reason"], "REJECTED");
    assert_eq!(diagnosis["checks"][1]["code"], "failed");
    lab.store.write(|db| {
        db.execute(
            "UPDATE delivery SET applied=?,reason=NULL WHERE tenant=? AND operation=?",
            params![now(), tenant, op],
        )?;
        Ok(())
    })?;
    assert_eq!(api.get("operations").await?[0]["state"], "applied");
    let synced = api.get(&path).await?;
    assert_eq!(synced["applied_rev"], pending["rev"]);
    assert_eq!(synced["sync_lag"], 0);
    assert_eq!(synced["checks"][1]["code"], "synced");
    api.request(Method::POST, &format!("devices/{server}/revoke"))
        .header("idempotency-key", id())
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(api.get(&path).await?["checks"][0]["code"], "revoked");
    let revoke = &api.get("operations").await?[0]["summary"];
    assert_eq!(revoke["kind"], "revoke");
    assert_eq!(revoke["labels"], json!(["server"]));
    Ok(())
}

#[tokio::test]
async fn network_templates_create_audited_editable_rules_and_explain_concrete_access() -> Result<()>
{
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let key = lab.key(2, "setup")?;
    let first = lab
        .profile(&api.remote, &key, "phone")?
        .registration
        .device
        .unwrap();
    let second = lab
        .profile(&api.remote, &key, "desktop")?
        .registration
        .device
        .unwrap();
    let create =
        |name: &str, cidr: &str| json!({"name":name,"pool":{"cidr":cidr},"initial_policy":name});
    for permission in ["policies:write", "policies:deploy"] {
        let mut limited = lab.admin.clone();
        limited.permissions.retain(|perm| perm != permission);
        let denied = serde_json::from_value(create("mesh", "10.2.0.0/24"))?;
        assert_eq!(
            lab.store
                .change(|db| meshtern::network::create(db, &limited, denied))
                .unwrap_err()
                .1,
            "DENIED"
        );
    }
    api.post("networks", create("deny", "10.0.0.0/24")).await?;
    assert_eq!(api.get("inventory").await?["rules"], json!([]));
    for (mode, cidr) in [("self", "10.1.0.0/24"), ("mesh", "10.2.0.0/24")] {
        let network = api.post("networks", create(mode, cidr)).await?["id"]
            .as_str()
            .unwrap()
            .to_owned();
        for device in [&first, &second] {
            api.request(Method::PUT, &format!("networks/{network}/members/{device}"))
                .json(&json!({}))
                .send()
                .await?
                .error_for_status()?;
        }
        let inventory = api.get("inventory").await?;
        assert_eq!(inventory["resources"], json!([]));
        let rules = inventory["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        let rule_id = rule["id"].as_str().unwrap();
        assert_eq!(rule["target"], json!({"kind":mode}));
        assert_eq!(
            rule["services"],
            json!([
                {"protocol":"tcp","port":1,"last":65535},{"protocol":"udp","port":1,"last":65535},
                {"protocol":"icmp","port":0,"last":255},{"protocol":"icmpv6","port":0,"last":255}
            ])
        );
        let audit = api.get("audit?action=policy.changed").await?;
        assert_eq!(audit[0]["detail"]["after"]["rules"][rule_id], *rule);
        assert!(audit[0]["detail"]["before"]["rules"][rule_id].is_null());
        assert_eq!(audit[0]["actor"], lab.admin.id);
        assert!(!audit[0]["source_ip"].as_str().unwrap().is_empty());
        let resource = format!("device:{network}:{second}");
        let path = format!(
            "access/explain?device={first}&network={network}&resource={resource}&protocol=tcp&port=65535"
        );
        let explain = api.get(&path).await?;
        assert_eq!(explain["allowed"], true);
        assert_eq!(explain["sources"], json!({(rule_id):null}));
        assert_eq!(explain["rev"], inventory["policy_rev"]);
        let remove = json!({"changes":[{"action":"remove_rule","rule_id":rule_id}]});
        let preview = api.post("policy/preview", remove.clone()).await?;
        assert_eq!(preview["required_executors"], 2);
        assert_eq!(preview["lost"].as_array().unwrap().len(), 8);
        assert!(
            preview["lost"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["source"] == first && k["resource"] == resource)
        );
        api.request(Method::POST, "policy/changes")
            .header("if-match", preview["base_policy_rev"].to_string())
            .header("idempotency-key", id())
            .json(&remove)
            .send()
            .await?
            .error_for_status()?;
        assert_eq!(api.get(&path).await?["allowed"], false);
        assert_eq!(
            api.get("operations").await?[0]["summary"]["removed_rules"],
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn trusted_proxy_attributes_management_and_oidc_events_to_the_client() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    meshtern::control::configure_tls();
    let home = lab._dir.path();
    let issuer = oidc::serve(home).await?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let device = lab
        .register(
            &lab.key(1, "setup")?,
            &meshtern::identity::Keys::generate()?,
            "edge",
        )?
        .device
        .unwrap();
    lab.store.write(|db| {
        db.execute(
            "INSERT INTO audit(tenant,actor,action,object,at_ms) VALUES(?,'system','old','old',?)",
            params![lab.admin.tenant, now() - 8 * 86_400_000],
        )?;
        Ok(())
    })?;
    let mut server = tokio::process::Command::new(env!("CARGO_BIN_EXE_meshtern"))
        .arg("--home")
        .arg(home)
        .args(["serve", "--https", "127.0.0.1:0", "--grpc", "127.0.0.1:0"])
        .env("MESHTERN_TRUSTED_PROXIES", "127.0.0.1/32")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut line = String::new();
    BufReader::new(server.stderr.take().unwrap())
        .read_line(&mut line)
        .await?;
    assert!(line.starts_with("MeshTern HTTPS "), "{line}");
    let remote = Remote {
        https: format!("https://{}", line.split_whitespace().nth(2).unwrap()),
        grpc: format!("https://{}", line.split_whitespace().last().unwrap()),
        ca: std::fs::read_to_string(home.join("ca.pem"))?,
    };
    let api = Console {
        http: remote.http()?,
        base: format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant),
        token,
        remote,
    };
    let client = "198.51.100.42";
    let request = |method, path: &str| api.request(method, path).header("x-forwarded-for", client);
    for (method, path, data) in [
        (Method::PUT, "groups/eng", json!({})),
        (
            Method::POST,
            "roles",
            json!({"name":"Read","permissions":["audit:read"]}),
        ),
        (Method::PUT, "settings", json!({"audit_retention_days":7})),
        (
            Method::POST,
            "devices/batch",
            json!({"action":"disable","ids":[device]}),
        ),
        (
            Method::PUT,
            "provider",
            json!({
                "issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
                "redirect_uri":format!("{}/",api.remote.https),"token_endpoint":format!("{issuer}/token"),
                "client_id":"lab","jwks_uri":format!("{issuer}/keys"),"ca":api.remote.ca,
                "group_mapping":{"enterprise":"eng"}
            }),
        ),
        (
            Method::POST,
            "accounts",
            json!({"login":"sso","role":"member","issuer":issuer,"subject":"linked"}),
        ),
    ] {
        request(method, path)
            .json(&data)
            .send()
            .await?
            .error_for_status()?;
    }
    request(Method::POST, &format!("devices/{device}/revoke"))
        .header("idempotency-key", id())
        .send()
        .await?
        .error_for_status()?;
    request(Method::POST, "settings/backup")
        .send()
        .await?
        .error_for_status()?;
    request(Method::GET, "audit/export")
        .send()
        .await?
        .error_for_status()?;
    let start: Value = api.remote.post("oidc/start", json!({})).await?;
    let url = Url::parse(start["url"].as_str().unwrap())?;
    let q = url.query_pairs().into_owned().collect::<BTreeMap<_, _>>();
    let code = format!("{}|linked|{}|valid", q["code_challenge"], q["nonce"]);
    api.http
        .post(format!("{}/api/v1/oidc/complete", api.remote.https))
        .header("x-forwarded-for", client)
        .json(&json!({"tenant":lab.admin.tenant, "state":q["state"], "code":code}))
        .send()
        .await?
        .error_for_status()?;
    let events = api.get("audit").await?;
    for action in [
        "group.updated",
        "role.created",
        "settings.updated",
        "audit.pruned",
        "devices.batch",
        "device.status",
        "policy.changed",
        "oidc.updated",
        "account.created",
        "audit.exported",
        "settings.backup_exported",
        "oidc.groups_changed",
        "login",
    ] {
        let event = events
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action"] == action)
            .unwrap_or_else(|| panic!("missing {action}"));
        assert_eq!(event["source_ip"], client, "{action}");
    }
    api.request(Method::PUT, "groups/eng")
        .header("forwarded", r#"for="[2001:db8::42]:1234";proto=https"#)
        .json(&json!({}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        api.get("audit?action=group.updated").await?[0]["source_ip"],
        "2001:db8::42"
    );
    request(Method::PUT, "settings")
        .json(&json!({"trusted_proxies":"192.0.2.0/24"}))
        .send()
        .await?
        .error_for_status()?;
    request(Method::PUT, "groups/eng")
        .json(&json!({}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        api.get("audit?action=group.updated").await?[0]["source_ip"],
        "127.0.0.1"
    );
    Ok(())
}

#[tokio::test]
async fn maintenance_prunes_only_active_tenants_using_their_retention_periods() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    Lab::organization(
        lab.store.clone(),
        lab._dir.clone(),
        "Other",
        "100.65.0.0/24",
    )?;
    Lab::organization(
        lab.store.clone(),
        lab._dir.clone(),
        "Suspended",
        "100.66.0.0/24",
    )?;
    lab.store.write(|db| {
        db.execute(
            "UPDATE tenant SET status='suspended' WHERE name='Suspended'",
            [],
        )?;
        db.execute(
            "UPDATE settings SET audit_retention_days=7 WHERE tenant IN
            (SELECT id FROM tenant WHERE name!='Other')",
            [],
        )?;
        db.execute(
            "INSERT INTO audit(tenant,actor,action,object,at_ms)
            SELECT id,'system','test',name,? FROM tenant",
            [now() - 8 * 86_400_000],
        )?;
        Ok(())
    })?;
    let api = Console::start(&lab).await?;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rows = api.get("audit?action=audit.pruned").await?;
            if rows[0]["actor"] == "system" {
                assert_eq!(rows[0]["detail"]["deleted"], 1);
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    lab.store.read(|db| {
        let mut query =
            db.prepare("SELECT object FROM audit WHERE action='test' ORDER BY object")?;
        let kept = query
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(kept, ["Other", "Suspended"]);
        Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn sign_in_and_mfa_record_outcomes_without_credentials() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let tenant = &lab.admin.tenant;
    let secret = rand::random::<[u8; 20]>();
    let seed = data_encoding::BASE32_NOPAD.encode(&secret);
    let password = id();
    let user: Actor = serde_json::from_value(
        api.post(
            "accounts",
            json!({
                "login":"alice","role":"member","password":password,"totp":seed,
            }),
        )
        .await?,
    )?;
    let source = "192.0.2.2";
    let login = |password: &str| {
        auth::login_from(
            &lab.store,
            tenant,
            serde_json::from_value(json!({"login":"alice","password":password})).unwrap(),
            source,
        )
    };
    assert!(login("wrong-password").is_err());
    let mfa_token = match login(&password)? {
        LoginResponse::Challenge { mfa_token, .. } => mfa_token,
        LoginResponse::SignedIn(_) => anyhow::bail!("expected an MFA challenge"),
    };
    assert!(auth::finish_mfa_from(&lab.store, tenant, &user.id, "bad-code", source).is_err());
    let code = totp::code(&secret)?;
    let session = auth::finish_mfa_from(&lab.store, tenant, &user.id, &code, source)?;
    auth::record_login_lockout(&lab.store, tenant, source)?;
    let events = api.get("audit?source_ip=192.0.2.2").await?;
    let outcomes: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!([row["action"], row["result"]]))
        .collect();
    assert_eq!(
        json!(outcomes),
        json!([
            ["login.lockout", "denied"],
            ["login", "ok"],
            ["mfa", "ok"],
            ["mfa", "failed"],
            ["mfa.challenge", "ok"],
            ["login", "failed"]
        ])
    );
    assert_eq!(events[1]["actor_login"], "alice");
    assert_eq!(events[1]["detail"]["mfa"], true);
    let client_secret = id();
    api.request(Method::PUT, "provider").json(&json!({
        "issuer":"https://example.org","authorization_endpoint":"https://example.org/auth",
        "token_endpoint":"https://example.org/token","jwks_uri":"https://example.org/keys",
        "client_id":"console","client_secret":client_secret,"redirect_uri":"https://example.org/done"
    })).send().await?.error_for_status()?;
    let audit = api.get("audit").await?;
    assert_eq!(audit[0]["detail"]["after"]["client_id"], "console");
    let details = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["detail"].to_string())
        .collect::<Vec<_>>()
        .join("\n");
    for value in [
        &password,
        &seed,
        &mfa_token,
        &session.token,
        &client_secret,
        &api.token,
        &json!(code).to_string(),
        "wrong-password",
        "bad-code",
    ] {
        assert!(!details.contains(value));
    }
    Ok(())
}

#[tokio::test]
async fn role_and_policy_snapshots_match_committed_state_and_skip_replays() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let role = api
        .post("roles", json!({"name":"Read","permissions":["audit:read"]}))
        .await?;
    api.request(
        Method::PUT,
        &format!("roles/{}", role["id"].as_str().unwrap()),
    )
    .header("x-forwarded-for", "198.51.100.42")
    .header("forwarded", "for=198.51.100.42")
    .json(&json!({"permissions":["devices:read"],"resource_scopes":{"networks":[lab.network]}}))
    .send()
    .await?
    .error_for_status()?;
    let changed = api.get("audit?action=role.updated").await?;
    assert_eq!(changed[0]["source_ip"], "127.0.0.1");
    let diff = &changed[0]["detail"];
    assert_eq!(diff["before"]["permissions"], json!(["audit:read"]));
    assert_eq!(diff["after"]["permissions"], json!(["devices:read"]));
    assert_eq!(
        diff["after"]["resource_scopes"]["networks"],
        json!([lab.network])
    );

    let server = lab
        .profile(&api.remote, &lab.key(1, "setup")?, "server")?
        .registration
        .device
        .unwrap();
    api.request(Method::PUT, &format!("devices/{server}/posture"))
        .json(&json!({"subnet_router":true}))
        .send()
        .await?
        .error_for_status()?;
    for (port, name) in [(443, "Files"), (8443, "Archive")] {
        let batch = json!({"changes":[
            {"action":"put_resource","resource":{"id":"site","name":name,"network":lab.network,
                "kind":"subnet","backend":"10.50.0.0/24","executors":[server]}},
            {"action":"put_rule","rule":{"id":"read","network":lab.network,"target":{"kind":"device","device_id":server,"network":lab.network,"name":name},
                "subjects":{},"services":[{"protocol":"tcp","port":port}]}}
        ]});
        let preview = api.post("policy/preview", batch.clone()).await?;
        for _ in 0..2 {
            api.request(Method::POST, "policy/changes")
                .json(&batch)
                .header("if-match", preview["base_policy_rev"].to_string())
                .header("idempotency-key", name)
                .send()
                .await?
                .error_for_status()?;
        }
    }
    let events = api.get("audit?action=policy.changed").await?;
    assert_eq!(events.as_array().unwrap().len(), 2);
    let entries = api.get("operations").await?;
    assert_eq!(entries[0]["summary"]["updated_rules"], 1);
    assert_eq!(entries[0]["summary"]["updated_resources"], 1);
    assert_eq!(entries[0]["summary"]["labels"], json!(["read", "Archive"]));
    assert_eq!(entries[1]["summary"]["added_resources"], 1);
    assert_eq!(entries[1]["state"], "no_targets");
    assert_eq!(entries[2]["summary"]["kind"], "device");
    assert_eq!(entries[2]["summary"]["labels"], json!(["server"]));
    let detail = &events[0]["detail"];
    assert_eq!(detail["before"]["resources"]["site"]["name"], "Files");
    assert_eq!(detail["after"]["resources"]["site"]["name"], "Archive");
    assert_eq!(detail["before"]["rules"]["read"]["target"]["name"], "Files");
    assert_eq!(
        detail["after"]["rules"]["read"]["target"]["name"],
        "Archive"
    );
    assert_eq!(
        detail["before"]["rules"]["read"]["services"][0]["port"],
        443
    );
    assert_eq!(
        detail["after"]["rules"]["read"]["services"][0]["port"],
        8443
    );
    Ok(())
}

#[tokio::test]
async fn filters_cursors_and_export_are_tenant_scoped_and_permission_checked() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let other = Lab::organization(
        lab.store.clone(),
        lab._dir.clone(),
        "Other",
        "100.65.0.0/24",
    )?;
    let api = Console::start(&lab).await?;
    for role in ["member", "auditor"] {
        let actor: Actor = serde_json::from_value(
            api.post(
                "accounts",
                json!({
                    "login":role,"role":role,"password":id()
                }),
            )
            .await?,
        )?;
        let token = lab
            .store
            .write(|db| auth::issue_session(db, actor, "local", None))?
            .token;
        for path in [
            "audit",
            "audit/export?format=csv",
            "audit/export?format=json",
        ] {
            let response = api
                .http
                .get(format!("{}/{path}", api.base))
                .bearer_auth(&token)
                .send()
                .await?;
            let expected = match role {
                "member" => 403,
                _ => 200,
            };
            assert_eq!(response.status(), expected);
        }
    }
    lab.store.write(|db| {
        db.execute(
            "INSERT INTO audit(tenant,actor,action,object,at_ms,result,source_ip) VALUES
              (?1,?2,'login','Target', 9,'failed','192.0.2.1'),
              (?1,?2,'login','Target',10,'failed','192.0.2.1'),
              (?1,?2,'login','Target',11,'failed','192.0.2.1'),
              (?1,?2,'login','Target',12,'failed','192.0.2.1'),
              (?1,?2,'mfa',  'Target',10,'failed','192.0.2.1'),
              (?1,?2,'login','Target',10,'ok',    '192.0.2.1'),
              (?1,?2,'login','Target',10,'failed','192.0.2.2'),
              (?1,?2,'login','Other', 10,'failed','192.0.2.1'),
              (?1,?3,'login','Target',10,'failed','192.0.2.1'),
              (?4,?3,'login','Target',10,'failed','192.0.2.1')",
            params![
                lab.admin.tenant,
                lab.admin.id,
                other.admin.id,
                other.admin.tenant
            ],
        )?;
        Ok(())
    })?;
    let filters =
        "from_ms=10&to_ms=11&actor=owner&action=login&result=failed&source_ip=192.0.2.1&q=tarGET";
    let first = api.get(&format!("audit?{filters}&limit=1")).await?;
    assert_eq!(first.as_array().unwrap().len(), 1);
    assert_eq!(first[0]["at_ms"], 11);
    for cursor in ["before_id", "before"] {
        let next = api
            .get(&format!("audit?{filters}&{cursor}={}", first[0]["id"]))
            .await?;
        assert_eq!(next.as_array().unwrap().len(), 1);
        assert_eq!(next[0]["at_ms"], 10);
    }
    let entries = api
        .get(&format!("audit/export?format=json&{filters}"))
        .await?;
    assert_eq!(entries.as_array().unwrap().len(), 2);
    assert_eq!(entries[0], first[0]);
    let export = api.get("audit?action=audit.exported").await?;
    assert_eq!(export[0]["detail"]["format"], "json");
    assert_eq!(export[0]["detail"]["row_count"], 2);
    assert_eq!(export[0]["detail"]["filters"]["q"], "tarGET");
    let other_actor = api.get(&format!("audit?actor={}", other.admin.id)).await?;
    assert_eq!(other_actor.as_array().unwrap().len(), 1);
    assert_eq!(other_actor[0]["actor_login"], Value::Null);
    Ok(())
}

#[tokio::test]
async fn csv_quotes_fields_and_neutralizes_formulas_without_changing_json() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let values = ["=cmd", "+1", "-1", "@SUM", "\ttab", "\rreturn"];
    lab.store.write(|db| {
        for object in values {
            audit_event(
                db,
                &lab.admin.tenant,
                "=actor",
                "csv",
                object,
                "ok",
                "127.0.0.1",
                &json!({"n":1}),
            )?;
        }
        audit_event(
            db,
            &lab.admin.tenant,
            "audit",
            "csv",
            "quoted,\"item\"\r\nnext",
            "ok",
            "",
            &json!({}),
        )
    })?;
    let response = api
        .request(Method::GET, "audit/export?format=csv&action=csv")
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.headers()["content-type"],
        "text/csv; charset=utf-8"
    );
    let csv = response.text().await?;
    assert!(
        csv.starts_with("id,actor,actor_login,action,object,at_ms,result,source_ip,detail\r\n")
    );
    assert!(csv.contains("\"quoted,\"\"item\"\"\r\nnext\""));
    assert!(csv.contains("\"'=actor\""));
    assert!(csv.ends_with("\"{\"\"n\"\":1}\"\r\n"));
    for value in values {
        assert!(csv.contains(&format!("\"'{value}\"")));
    }
    let rows = api.get("audit/export?format=json&action=csv").await?;
    assert_eq!(rows[6]["object"], "=cmd");
    let exports = api.get("audit?action=audit.exported").await?;
    assert_eq!(exports[1]["detail"]["format"], "csv");
    assert_eq!(exports[1]["detail"]["row_count"], 7);
    Ok(())
}

#[tokio::test]
async fn retention_validates_bounds_and_prunes_only_expired_tenant_entries() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    assert_eq!(api.get("settings").await?["audit_retention_days"], 90);
    let update = |days| {
        api.request(Method::PUT, "settings")
            .json(&json!({"audit_retention_days":days}))
    };
    for days in [6, 3651] {
        assert_eq!(update(days).send().await?.status(), 400);
    }
    lab.store.write(|db| {
        let old = now() - 8 * 86_400_000;
        db.execute(
            "INSERT INTO audit(tenant,actor,action,object,at_ms)
            VALUES(?1,'system','test','old',?2),('other','system','test','old',?2),
                  (?1,'system','test','recent',?3)",
            params![lab.admin.tenant, old, now()],
        )?;
        Ok(())
    })?;
    for days in [3650, 7, 7] {
        let settings: Value = update(days)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(settings["audit_retention_days"], days);
    }
    assert_eq!(api.get("settings").await?["audit_retention_days"], 7);
    let events = api.get("audit?action=test").await?;
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["object"], "recent");
    let pruned = api.get("audit?action=audit.pruned").await?;
    assert_eq!(pruned.as_array().unwrap().len(), 1);
    assert_eq!(pruned[0]["detail"]["deleted"], 1);
    assert_eq!(pruned[0]["detail"]["retention_days"], 7);
    lab.store.read(|db| {
        db.query_row(
            "SELECT 1 FROM audit WHERE tenant='other' AND object='old'",
            [],
            |_| Ok(()),
        )?;
        Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn normal_pages_and_exports_have_separate_caps() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let api = Console::start(&lab).await?;
    let latest = now();
    lab.store.write(|db| {
        db.execute(
            "WITH RECURSIVE series(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM series WHERE n<10001)
             INSERT INTO audit(tenant,actor,action,object,at_ms)
             SELECT ?1,'system','sample','batch',?2+n FROM series",
            params![lab.admin.tenant, latest - 10001],
        )?;
        Ok(())
    })?;
    for (path, count) in [
        ("audit?action=sample", 50),
        ("audit?action=sample&limit=999", 200),
        ("audit/export?format=json&action=sample&limit=20000", 10_000),
    ] {
        let rows = api.get(path).await?;
        assert_eq!(rows.as_array().unwrap().len(), count);
        assert_eq!(rows[0]["at_ms"], latest);
    }
    Ok(())
}
