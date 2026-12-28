#![cfg(unix)]

#[path = "../../meshtern/tests/common/mod.rs"]
mod common;
#[path = "../../meshtern/tests/common/oidc.rs"]
mod oidc;
#[path = "../../meshtern/tests/common/rpc.rs"]
mod rpc;
#[path = "../../meshtern/tests/common/totp.rs"]
mod totp;

use anyhow::Result;
use common::Lab;
use meshtern::{
    auth,
    client::{Profile, Remote},
    engine::employee::{Choosing, Enrollment, Selection},
    store::{digest, id, now},
};
use meshtern_android::Bridge;
use reqwest::Url;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn authorization_code(start: &Value, issuer: &str) -> Result<String> {
    assert_eq!(start["state"], "sso");
    let url = Url::parse(start["url"].as_str().unwrap())?;
    assert_eq!(url.origin().ascii_serialization(), issuer);
    let query = url.query_pairs().into_owned().collect::<BTreeMap<_, _>>();
    assert!(!query["state"].is_empty());
    Ok(format!(
        "{}|authenticated|{}|valid",
        query["code_challenge"], query["nonce"]
    ))
}

#[tokio::test]
async fn sso_member_can_cancel_then_sign_in_with_mfa_and_enroll_after_a_ttl_cut() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let issuer = oidc::serve(lab._dir.path()).await?;
    let admin = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?;
    let http = remote.http()?;
    let put = |path: &str, input: Value| {
        http.put(format!(
            "{}/api/v1/tenants/{}/{path}",
            remote.https, lab.admin.tenant
        ))
        .bearer_auth(&admin.token)
        .json(&input)
    };
    let home = tempfile::tempdir()?;
    let mut bridge = Bridge::open(home.path())?;
    let mut link = Url::parse("meshtern://connect")?;
    link.query_pairs_mut().append_pair("server", &remote.https);
    let status = bridge
        .bootstrap_status(link.as_str(), "", remote.ca.clone())
        .await?;
    assert_eq!(status["server"], remote.https);
    assert_eq!(status["oidc_enabled"], false);
    assert!(bridge.start_sso().await.is_err());
    put(
        "groups/managed",
        json!({"require_sso":true,"require_mfa":true,"networks":[lab.network]}),
    )
    .send()
    .await?
    .error_for_status()?;
    put(
        "provider",
        json!({
            "issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
            "redirect_uri":format!("{}/",remote.https),"token_endpoint":format!("{issuer}/token"),
            "client_id":"lab","jwks_uri":format!("{issuer}/keys"),"ca":remote.ca,
            "group_mapping":{"enterprise":"managed"}
        }),
    )
    .send()
    .await?
    .error_for_status()?;
    let password = id();
    let secret = id();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "role":"member","login":"member","password":password,"groups":["managed"],
            "issuer":issuer,"subject":"authenticated","totp":data_encoding::BASE32_NOPAD.encode(secret.as_bytes())
        }))?,
    )?;
    let error = bridge
        .login("member".into(), password, None)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "SSO_REQUIRED");
    assert_eq!(bridge.status_json().await?["oidc_enabled"], true);
    put("settings", json!({"oidc_enabled":false}))
        .send()
        .await?
        .error_for_status()?;
    let status = bridge
        .bootstrap_status(&remote.https, &remote.grpc, remote.ca.clone())
        .await?;
    assert_eq!(status["oidc_enabled"], false);
    put(
        "settings",
        json!({"oidc_enabled":true,"max_enrollment_key_ttl_secs":604800}),
    )
    .send()
    .await?
    .error_for_status()?;
    let password_step = bridge
        .bootstrap_status(&remote.https, &remote.grpc, remote.ca.clone())
        .await?;
    assert_eq!(password_step["oidc_enabled"], true);
    let code = authorization_code(&bridge.start_sso().await?, &issuer)?;
    assert_eq!(
        bridge.status_json().await?,
        json!({"state":"sso","organization":"Acme"})
    );
    assert_eq!(bridge.cancel_sso().await?, password_step);
    assert!(bridge.finish_sso(code, None).await.is_err());
    let code = authorization_code(&bridge.start_sso().await?, &issuer)?;
    assert_eq!(
        bridge.finish_sso(code, None).await.unwrap_err().to_string(),
        "MFA_REQUIRED"
    );
    assert_eq!(bridge.status_json().await?, password_step);
    let code = authorization_code(&bridge.start_sso().await?, &issuer)?;
    let choose = bridge
        .finish_sso(code.clone(), Some(totp::code(secret.as_bytes())?))
        .await?;
    assert_eq!(choose["state"], "choose");
    assert_eq!(choose["networks"][0]["id"], lab.network);
    assert!(choose.get("token").is_none());
    assert!(bridge.finish_sso(code, None).await.is_err());
    assert_eq!(home.path().read_dir()?.count(), 0);
    put("settings", json!({"max_enrollment_key_ttl_secs":300}))
        .send()
        .await?
        .error_for_status()?;
    let before = now();
    let active = bridge.enroll(lab.network, "Phone").await?;
    assert_eq!(active["state"], "active");
    assert_eq!(active["login"], "member");
    let expires: i64 = lab.store.read(|db| {
        Ok(db.query_row(
            "SELECT expires FROM enrollment_key WHERE kind='employee'",
            [],
            |row| row.get(0),
        )?)
    })?;
    assert!((before + 300_000..=now() + 300_000).contains(&expires));
    Ok(())
}

#[tokio::test]
async fn network_switch_updates_live_vpn_and_restores_original_identity() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let target = lab.store.change(|db| {
        let target = meshtern::network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({"name":"Second","pool":{"cidr":"10.2.0.0/24"}}))?,
        )?;
        db.execute(
            "INSERT INTO group_policy VALUES (?,'staff',?)",
            [
                &lab.admin.tenant,
                &json!({"networks":[lab.network,target],"max_devices":1}).to_string(),
            ],
        )?;
        Ok(target)
    })?;
    let password = id();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "role":"member","login":"member","password":password,"groups":["staff"]
        }))?,
    )?;
    let home = tempfile::tempdir()?;
    let mut bridge = Bridge::open(home.path())?;
    bridge
        .bootstrap_status(&remote.https, &remote.grpc, remote.ca)
        .await?;
    bridge.login("member".into(), password, None).await?;
    let active = bridge.enroll(lab.network.clone(), "Phone").await?;
    assert_eq!(active["available_networks"].as_array().unwrap().len(), 2);
    let online = async |bridge: &mut Bridge, address: &str| -> Result<Value> {
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                let status = bridge.status_json().await?;
                if status["control_online"] == true
                    && status["vpn"]["addresses"][0] == address
                    && status["available_networks"].as_array().unwrap().len() == 2
                {
                    return Ok(status);
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await?
    };
    let exit = home
        .path()
        .join("profiles")
        .read_dir()?
        .next()
        .unwrap()?
        .path()
        .join("exit.json");
    std::fs::write(&exit, r#"{"selected":"old","range":"0.0.0.0/0"}"#)?;
    bridge.prepare_tunnel(Default::default()).await?;
    let initial = online(&mut bridge, "10.1.0.1").await?;
    assert_eq!(initial["selected_exit"], "old");
    assert_eq!(initial["exit_status"], "blocked");
    let status = bridge.switch_network(&target).await?;
    assert_eq!(status["network_id"], target);
    assert_eq!(status["exit_status"], "local");
    assert_eq!(status["sign_out_locked"], false);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&exit)?)?,
        json!({"selected":null,"range":null})
    );
    assert_eq!(status["address"], "10.2.0.1");
    let switched = online(&mut bridge, "10.2.0.1").await?;
    assert_eq!(switched["device"], initial["device"]);
    bridge.stop_tunnel().await?;
    let mut restored = Bridge::open(home.path())?;
    let active = restored.status_json().await?;
    assert_eq!(active["network_name"], "Second");
    assert_eq!(active["address"], "10.2.0.1");
    restored.prepare_tunnel(Default::default()).await?;
    let resumed = online(&mut restored, "10.2.0.1").await?;
    assert_eq!(resumed["device"], initial["device"]);
    for state in [switched, resumed] {
        assert!(state["selected_exit"].is_null());
        assert_eq!(state["exit_status"], "local");
        assert_eq!(state["sign_out_locked"], false);
        assert!(
            !state["vpn"]["routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|route| route == "0.0.0.0/0" || route == "::/0")
        );
    }
    restored.stop_tunnel().await?;
    Ok(())
}

#[tokio::test]
async fn rejoining_with_one_device_slot_reuses_identity_across_endpoint_and_pem_changes()
-> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES (?,'staff',?)",
            [
                &lab.admin.tenant,
                &json!({"networks":[lab.network],"max_devices":1}).to_string(),
            ],
        )?;
        Ok(())
    })?;
    let member = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "role":"member","login":"member","password":id(),"groups":["staff"]
        }))?,
    )?;
    let session = lab
        .store
        .write(|db| auth::issue_session(db, member, "local", None))?;
    let home = tempfile::tempdir()?;
    let join = async |endpoint: &Remote| -> Result<Selection> {
        let user =
            Choosing::authenticate(endpoint, serde_json::from_value(json!(session))?).await?;
        let Enrollment::Active(selection) = user
            .join(home.path(), endpoint, "Phone", None, lab.network.clone())
            .await?
        else {
            panic!("Expected active device")
        };
        let count: u32 = lab
            .store
            .read(|db| Ok(db.query_row("SELECT count(*) FROM device", [], |row| row.get(0))?))?;
        assert_eq!(count, 1);
        Ok(selection)
    };
    let initial = Remote {
        grpc: "https://localhost:1".into(),
        ..remote.clone()
    };
    let selected = join(&initial).await?;
    let path = selected.folder(home.path(), &initial);
    let device = Profile::load(&path)?.registration.device.unwrap();
    let alias = Remote {
        https: remote.https.replace("localhost", "127.0.0.1"),
        ..remote.clone()
    };
    let crlf = Remote {
        ca: remote.ca.replace('\n', "\r\n"),
        ..alias.clone()
    };
    for endpoint in [&remote, &alias, &crlf] {
        let reused = join(endpoint).await?;
        assert_eq!(reused.folder(home.path(), endpoint), path);
        let profile = Profile::load(&path)?;
        assert_eq!(profile.registration.device.as_ref(), Some(&device));
        assert!(profile.remote == *endpoint);
        profile.channel().await?;
    }
    let other = Lab::new("10.1.0.0/24")?;
    let different_ca = Remote {
        ca: std::fs::read_to_string(other._dir.path().join("ca.pem"))?,
        ..remote
    };
    assert_ne!(selected.folder(home.path(), &different_ca), path);
    Ok(())
}

#[tokio::test]
async fn rejoining_migrates_the_legacy_device_and_its_preferences() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let mut old = remote.clone();
    old.grpc = "https://localhost:1".into();
    let session = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?;
    let user = Choosing::authenticate(&remote, serde_json::from_value(json!(session))?).await?;
    let initial = lab.profile(&old, &lab.key(1, "setup")?, "Phone")?;
    let selection = Selection {
        tenant: lab.admin.tenant,
        organization: user.directory.organization.clone(),
        owner: lab.admin.id,
        login: lab.admin.login,
        network: user.directory.networks[0].clone(),
        profile_network: None,
        auto_connect: true,
    };
    let legacy_key = digest(serde_json::to_vec(&(
        &old.https,
        &old.ca,
        &selection.tenant,
        &selection.owner,
        &selection.network.id,
    ))?);
    let alias = Remote {
        https: remote.https.replace("localhost", "127.0.0.1"),
        ca: remote.ca.replace('\n', "\r\n"),
        ..remote.clone()
    };
    for endpoint in [&remote, &alias] {
        let home = tempfile::tempdir()?;
        let legacy = home.path().join("profiles").join(&legacy_key);
        std::fs::create_dir_all(&legacy)?;
        initial.save(&legacy)?;
        std::fs::write(legacy.join("exit.json"), "{}")?;
        let Enrollment::Active(reused) = user
            .join(home.path(), endpoint, "Phone", None, lab.network.clone())
            .await?
        else {
            panic!("Expected existing device")
        };
        let path = reused.folder(home.path(), endpoint);
        assert!(!legacy.exists());
        assert_eq!(std::fs::read_to_string(path.join("exit.json"))?, "{}");
        let updated = Profile::load(&path)?;
        assert_eq!(updated.registration.device, initial.registration.device);
        assert!(updated.remote == *endpoint);
        updated.channel().await?;
    }
    Ok(())
}
