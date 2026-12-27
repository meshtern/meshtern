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
    client::Profile,
    engine::employee::{Choosing, Enrollment, Selection},
    store::id,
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
async fn sso_only_member_can_cancel_then_sign_in_with_mfa_and_enroll() -> Result<()> {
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
    let status = bridge
        .bootstrap_status(&remote.https, &remote.grpc, remote.ca.clone())
        .await?;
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
        json!({"oidc_enabled":true,"max_enrollment_key_ttl_secs":300}),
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
    let active = bridge.enroll(lab.network, "Phone").await?;
    assert_eq!(active["state"], "active");
    assert_eq!(active["login"], "member");
    Ok(())
}

#[tokio::test]
async fn rejoining_keeps_device_identity_and_uses_the_edited_grpc_endpoint() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let mut old = remote.clone();
    old.grpc = "https://localhost:1".into();
    let session = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?;
    let user = Choosing::authenticate(&remote, serde_json::from_value(json!(session))?).await?;
    let home = tempfile::tempdir()?;
    let initial = lab.profile(&old, &lab.key(1, "setup")?, "Phone")?;
    let selection = Selection {
        tenant: lab.admin.tenant,
        organization: user.directory.organization.clone(),
        owner: lab.admin.id,
        login: lab.admin.login,
        network: user.directory.networks[0].clone(),
        auto_connect: true,
    };
    let path = selection.folder(home.path(), &old);
    std::fs::create_dir_all(&path)?;
    initial.save(&path)?;
    let Enrollment::Active(reused) = user
        .join(home.path(), &remote, "Phone", None, lab.network)
        .await?
    else {
        panic!("Expected existing device")
    };
    assert_eq!(reused.folder(home.path(), &remote), path);
    let updated = Profile::load(&path)?;
    assert_eq!(updated.registration.device, initial.registration.device);
    assert_eq!(updated.remote.grpc, remote.grpc);
    updated.channel().await?;
    Ok(())
}
