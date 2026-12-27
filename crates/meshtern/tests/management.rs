mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::Result;
use axum::{
    Form, Json, Router,
    http::StatusCode,
    routing::{get, post},
};
use axum_server::tls_rustls::{RustlsConfig, from_tcp_rustls};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::Lab;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use meshtern::{
    api,
    auth::{self, Session},
    changes::{self, Mutation},
    control::Center,
    enroll::{self, KeyInput},
    identity::{Issuer, Keys},
    store::{digest, id, now},
};
use reqwest::Url;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, sync::Arc};

#[tokio::test]
async fn enrollment_without_a_tenant_binds_the_device_to_the_only_active_organization() -> Result<()>
{
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let home = tempfile::tempdir()?;
    let key = lab.key(1, "setup")?;
    let enroll = |dir| {
        meshtern::client::Profile::enroll(
            dir,
            remote.clone(),
            None,
            "laptop".into(),
            None,
            key.clone(),
        )
    };
    let registration = enroll(home.path()).await?;
    assert_eq!(registration.status, "active");
    let profile = meshtern::client::Profile::load(home.path())?;
    assert_eq!(profile.intent.tenant.as_ref(), Some(&lab.admin.tenant));
    profile.rotate(home.path()).await?;
    Lab::organization(
        lab.store.clone(),
        lab._dir.clone(),
        "Other",
        "100.65.0.0/24",
    )?;
    let other = tempfile::tempdir()?;
    let error = enroll(other.path()).await.err().unwrap();
    assert!(error.to_string().contains("MULTIPLE_ACTIVE_TENANTS"));
    Ok(())
}

#[tokio::test]
async fn management_login_works_over_https_and_plain_http_behind_a_proxy() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let password = id();
    let employee = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"employee", "role":"member", "password":password
        }))?,
    )?;
    let tls = lab.start().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let plain = format!("http://{}", listener.local_addr()?);
    tokio::spawn(api::listen(
        Center::new(lab.store.clone(), lab.ca),
        lab._dir.path().into(),
        listener,
        None,
        true,
    ));
    let http = reqwest::Client::builder().no_proxy().build()?;
    for (client, url) in [(tls.http()?, tls.https), (http, plain)] {
        let api = format!("{url}/api/v1");
        let health = client
            .get(format!("{api}/health"))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert_eq!(health["ready"], true);
        let session = client
            .post(format!("{api}/login"))
            .header("origin", "https://console.example.org")
            .header("host", "10.0.0.1:3000")
            .json(&json!({"tenant":employee.tenant,"login":employee.login,"password":password}))
            .send()
            .await?
            .error_for_status()?
            .json::<Session>()
            .await?;
        let me = client
            .get(format!("{api}/tenants/{}/me", employee.tenant))
            .bearer_auth(session.token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert_eq!(me["actor"]["id"], employee.id);
    }
    Ok(())
}

#[tokio::test]
async fn management_accepts_native_and_deployment_roots_but_control_is_pinned() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let mut profile = lab.profile(&remote, &lab.key(1, "setup")?, "workstation")?;
    let health = format!("{}/api/v1/health", remote.https);
    remote
        .http()?
        .get(&health)
        .send()
        .await?
        .error_for_status()?;
    profile.channel().await?;

    let other = tempfile::tempdir()?;
    Issuer::init(other.path(), vec!["localhost".into()])?;
    profile.remote.ca = fs::read_to_string(other.path().join("ca.pem"))?;
    assert!(profile.remote.http()?.get(&health).send().await.is_err());
    profile.save(other.path())?;

    // Give only the child processes a native root that signs the real server.
    let cli = || {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_meshtern"));
        cmd.arg("--home")
            .arg(other.path())
            .env("SSL_CERT_FILE", lab._dir.path().join("ca.pem"))
            .env_remove("MESHTERN_CA")
            .env_remove("MESHTERN_TOKEN");
        cmd
    };
    let api = cli()
        .args(["api", "--server", &remote.https, "GET", "health"])
        .output()
        .await?;
    assert!(
        api.status.success(),
        "{}",
        String::from_utf8_lossy(&api.stderr)
    );
    let control = cli().args(["announce", "127.0.0.1:31000"]).output().await?;
    let error = String::from_utf8_lossy(&control.stderr);
    assert!(
        !control.status.success() && error.contains("certificate"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn only_the_operator_can_delete_a_tenant_and_reuse_its_name() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let client = remote.http()?;
    let api = format!("{}/api/v1/tenants", remote.https);
    let url = format!("{api}/{}", lab.admin.tenant);
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let operator = fs::read_to_string(lab._dir.path().join("operator.token"))?
        .trim()
        .to_owned();
    let device = lab.profile(&remote, &lab.key(1, "setup")?, "gateway")?;
    let remove = |actor: &str, name: &str| {
        client
            .delete(&url)
            .bearer_auth(actor)
            .json(&json!({"name":name}))
    };
    assert_eq!(remove(&token, "Acme").send().await?.status(), 403);
    assert_eq!(
        remove(&operator, "Acme")
            .header("x-meshtern-delegation", "scoped")
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(remove(&operator, "Other").send().await?.status(), 404);
    assert_eq!(remove(&operator, "Acme").send().await?.status(), 204);
    assert_eq!(remove(&operator, "Acme").send().await?.status(), 404);
    let bootstrap = client
        .get(format!("{}/api/v1/bootstrap/status", remote.https))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(bootstrap["initialized"], true);
    assert!(bootstrap["tenant"].is_null() && bootstrap["organization"].is_null());
    assert_eq!(
        client
            .get(format!("{url}/inventory"))
            .bearer_auth(token)
            .send()
            .await?
            .status(),
        401
    );
    assert_eq!(
        client
            .put(format!("{url}/status"))
            .bearer_auth(&operator)
            .json(&json!({"status":"active"}))
            .send()
            .await?
            .status(),
        409
    );
    let err = device
        .channel()
        .await?
        .announce(meshtern::wire::Endpoint {
            socket: "127.0.0.1:31000".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    lab.store.read(|db| {
        for action in ["tenant.created", "tenant.deleted"] {
            db.query_row(
                "SELECT 1 FROM audit WHERE tenant=? AND action=?",
                [&lab.admin.tenant, action],
                |_| Ok(()),
            )?;
        }
        Ok(())
    })?;
    let create = |key: &str| {
        client
            .post(&api)
            .bearer_auth(&operator)
            .header("idempotency-key", key)
            .json(&json!({"name":"Acme","login":"owner","password":id()}))
    };
    assert_eq!(create("Acme").send().await?.status(), 409);
    let replacement = create(&id())
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_ne!(replacement["tenant"], lab.admin.tenant);
    Ok(())
}

#[tokio::test]
async fn delegated_access_is_bounded_and_rechecked_on_every_request() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let client = remote.http()?;
    let api = format!("{}/api/v1", remote.https);
    let base = format!("{api}/tenants/{}", lab.admin.tenant);
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let operator = fs::read_to_string(lab._dir.path().join("operator.token"))?
        .trim()
        .to_owned();
    let device = lab.profile(&remote, &lab.key(1, "setup")?, "nas")?;
    assert!(device.registration.device.is_some());
    let second = client
        .post(format!("{base}/networks"))
        .bearer_auth(&token)
        .json(&json!({"name":"private","pool":{"cidr":"100.65.0.0/24"}}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let listing = format!("{base}/inventory");
    let inventory = client
        .get(&listing)
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(inventory["networks"].as_array().unwrap().len(), 2);
    assert!(!inventory.to_string().contains("PRIVATE KEY"));
    assert_eq!(
        client
            .get(&listing)
            .bearer_auth(&operator)
            .send()
            .await?
            .status(),
        401
    );
    let rejected = client
        .post(format!("{api}/tenants"))
        .bearer_auth(&operator)
        .header("idempotency-key", id())
        .json(&json!({"name":"Other","login":lab.admin.login,"password":id()}))
        .send()
        .await?;
    assert_eq!(rejected.status(), 409);
    assert_eq!(
        rejected.json::<Value>().await?["code"],
        "COMMUNITY_SINGLE_ORG"
    );
    let other = Lab::organization(
        lab.store.clone(),
        lab._dir.clone(),
        "Other",
        "100.66.0.0/24",
    )?;
    for (path, body) in [
        ("login", json!({"login":"owner", "password":id()})),
        ("oidc/start", json!({})),
    ] {
        let response = client
            .post(format!("{api}/{path}"))
            .json(&body)
            .send()
            .await?;
        assert_eq!(response.status(), 409);
        assert_eq!(
            response.json::<Value>().await?["code"],
            "MULTIPLE_ACTIVE_TENANTS"
        );
    }
    let url = format!("{api}/tenants/{}/inventory", other.admin.tenant);
    assert_eq!(
        client.get(url).bearer_auth(&token).send().await?.status(),
        404
    );
    let grant = client
        .post(format!("{base}/delegations"))
        .bearer_auth(&token)
        .json(&json!({
            "operator":digest(&operator),"expires":now()+60_000,"scopes":[lab.network]
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let key = grant["id"].as_str().unwrap();
    let support = || {
        client
            .get(&listing)
            .bearer_auth(&operator)
            .header("x-meshtern-delegation", key)
    };
    let visible = support().send().await?.error_for_status()?.text().await?;
    assert!(!visible.contains(second["id"].as_str().unwrap()));
    assert!(visible.contains(&lab.network));
    support().send().await?.error_for_status()?;
    let uses = lab.store.read(|db| {
        Ok(db.query_row(
            "SELECT count(*) FROM audit WHERE actor=? AND action='delegation.used'",
            [key],
            |row| row.get::<_, u64>(0),
        )?)
    })?;
    assert_eq!(uses, 1);
    client
        .delete(format!("{base}/delegations/{key}"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(support().send().await?.status(), 404);
    Ok(())
}

#[tokio::test]
async fn delegated_enrollment_needs_the_entire_membership_scope() -> Result<()> {
    use meshtern::identity::Keys;
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let http = remote.http()?;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let admin = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let operator = fs::read_to_string(lab._dir.path().join("operator.token"))?
        .trim()
        .to_owned();
    for group in ["team", "other"] {
        http.put(format!("{base}/groups/{group}"))
            .bearer_auth(&admin)
            .json(&json!({"networks":[lab.network]}))
            .send()
            .await?
            .error_for_status()?;
    }
    let scope = json!([lab.network, "team"]);
    let grant = http
        .post(format!("{base}/delegations"))
        .bearer_auth(&admin)
        .json(&json!({"operator":digest(&operator),"expires":now()+60_000,"scopes":scope}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let manager = http
        .post(format!("{base}/accounts"))
        .bearer_auth(&admin)
        .json(&json!({"login":"manager","password":id(),"role":"group_admin","scope":scope}))
        .send()
        .await?
        .error_for_status()?
        .json::<auth::Actor>()
        .await?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, manager, "local", None))?
        .token;
    for support in [false, true] {
        let post = |route: &str| {
            let req = http.post(format!("{base}/{route}"));
            match support {
                true => req
                    .bearer_auth(&operator)
                    .header("x-meshtern-delegation", grant["id"].as_str().unwrap()),
                false => req.bearer_auth(&token),
            }
        };
        assert_eq!(
            post(&format!("networks/{}/pools", lab.network))
                .json(&json!({"cidr":"10.2.0.0/24"}))
                .send()
                .await?
                .status(),
            403
        );
        for (role, groups, allowed) in [
            ("member", vec!["team", "other"], false),
            ("admin", vec!["team"], false),
            ("member", vec!["team"], true),
        ] {
            let owner = http
                .post(format!("{base}/accounts"))
                .bearer_auth(&admin)
                .json(&json!({"login":id(),"password":id(),"role":role,"groups":groups}))
                .send()
                .await?
                .error_for_status()?
                .json::<auth::Actor>()
                .await?;
            let body = json!({"owner":owner.id,"networks":[lab.network],"kind":"setup",
                "uses":1,"manual":true,"expires":now()+60_000});
            let issued = post("enrollment-keys").json(&body).send().await?;
            assert_eq!(issued.status().is_success(), allowed);
            if !allowed {
                assert_eq!(issued.status(), 403);
            }
            let key = http
                .post(format!("{base}/enrollment-keys"))
                .bearer_auth(&admin)
                .json(&body)
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            let request = id();
            let pending =
                lab.register(key["key"].as_str().unwrap(), &Keys::generate()?, &request)?;
            assert_eq!(pending.status, "pending");
            let response = post(&format!("enrollments/{request}/approve"))
                .send()
                .await?;
            if allowed {
                assert_eq!(response.status(), 202);
                continue;
            }
            let missing = post("enrollments/absent/approve").send().await?;
            assert_eq!(missing.status(), 404);
            assert_eq!(response.status(), missing.status());
            assert_eq!(
                response.json::<Value>().await?["code"],
                missing.json::<Value>().await?["code"]
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn joining_and_transferring_an_address_track_the_affected_executor() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let key = lab.key(3, "setup")?;
    let old = lab.register(&key, &Keys::generate()?, "old")?;
    let address = old.memberships[0].address;
    let old = old.device.unwrap();
    let next = lab
        .register(&key, &Keys::generate()?, "next")?
        .device
        .unwrap();
    let server = lab
        .register(&key, &Keys::generate()?, "server")?
        .device
        .unwrap();
    lab.store.change(|db| {
        enroll::set_status(db, &lab.admin, &old, "revoked")?;
        meshtern::network::leave(db, &lab.admin.tenant, &lab.network, &next)?;
        db.execute("UPDATE reservation SET until_ms=?", [now() - 1])?;
        Ok(())
    })?;
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_resource","resource":{"id":"files","name":"files","network":lab.network,"executors":[server]}},
        {"action":"put_rule","rule":{"id":"read","network":lab.network,"resource":"files",
            "subjects":{},"services":[{"protocol":"tcp","port":443}]}}
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        "files",
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    let http = remote.http()?;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let net = format!("{base}/networks/{}", lab.network);
    let requests = [
        http.put(format!("{net}/members/{next}"))
            .json(&json!({"address":"100.64.0.8"})),
        http.post(format!("{net}/migrate"))
            .json(&json!({"address":address, "previous":old,"replacement":next})),
    ];
    let mut operations = std::collections::BTreeSet::new();
    for (request, expected) in requests
        .into_iter()
        .zip([json!("100.64.0.8"), json!(address)])
    {
        let response = request
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?;
        let op = response.headers()["x-operation-id"].to_str()?.to_owned();
        assert!(operations.insert(op.clone()));
        let member: Value = response.json().await?;
        assert_eq!(member["address"], expected);
        let report = http
            .get(format!("{base}/operations/{op}"))
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert_eq!(report["required_executors"], 1);
        assert_eq!(report["targets"][0]["device_id"], server);
    }
    Ok(())
}

#[tokio::test]
async fn expired_accounts_and_suspended_tenants_return_the_same_login_error() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let password = id();
    auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"employee", "role":"member", "password":password
        }))?,
    )?;
    let http = remote.http()?;
    for update in [
        "UPDATE account SET expires=1 WHERE login='employee'",
        "UPDATE account SET expires=NULL; UPDATE tenant SET status='suspended'",
    ] {
        lab.store.change(|db| {
            db.execute_batch(update)?;
            Ok(())
        })?;
        let response = http
            .post(format!("{}/api/v1/login", remote.https))
            .json(&json!({"tenant":lab.admin.tenant,"login":"employee","password":password}))
            .send()
            .await?;
        assert_eq!(response.status(), 401);
        assert_eq!(response.json::<Value>().await?["code"], "SESSION_EXPIRED");
    }
    Ok(())
}

#[tokio::test]
async fn local_mfa_is_single_use_and_adding_sso_closes_the_password_route() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let url = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let http = remote.http()?;
    let configure = |require_sso: bool| {
        http.put(format!("{url}/groups/managed"))
            .bearer_auth(&token)
            .json(&json!({"require_mfa":true,"require_sso":require_sso,"networks":[lab.network]}))
    };
    configure(false).send().await?.error_for_status()?;
    let password = id();
    let secret = rand::random::<[u8; 20]>();
    let created = http
        .post(format!("{url}/accounts"))
        .bearer_auth(token.as_str())
        .json(&json!({
            "login":"alice","role":"member","password":password,"groups":["managed"],
            "totp":data_encoding::BASE32_NOPAD.encode(&secret)
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let mut credentials = json!({"tenant":lab.admin.tenant,"login":"alice","password":password});
    assert!(remote.post::<Session>("login", &credentials).await.is_err());
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&secret)?;
    mac.update(&(now() / 30_000).to_be_bytes());
    let output = mac.finalize().into_bytes();
    let index = usize::from(output[19] & 0xf);
    let digits = u32::from_be_bytes(output[index..index + 4].try_into().unwrap()) & 0x7fff_ffff;
    credentials["code"] = json!(format!("{:06}", digits % 1_000_000));
    let session: Session = remote.post("login", &credentials).await?;
    assert_eq!(created["id"], session.actor.id);
    assert!(remote.post::<Session>("login", &credentials).await.is_err());
    let member = || http.get(format!("{url}/me")).bearer_auth(&session.token);
    assert!(member().send().await?.status().is_success());
    assert_eq!(
        http.get(format!("{url}/inventory"))
            .bearer_auth(&session.token)
            .send()
            .await?
            .status(),
        403
    );
    configure(true).send().await?.error_for_status()?;
    assert_eq!(member().send().await?.status(), 401);
    assert!(
        remote
            .post::<Session>("login", &credentials)
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("403")
    );
    Ok(())
}

#[tokio::test]
async fn oidc_binds_pkce_nonce_issuer_subject_and_trusted_groups() -> Result<()> {
    let lab = Lab::new("10.3.0.0/24")?;
    let remote = lab.start().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("https://localhost:{}", listener.local_addr()?.port());
    let api = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let admin = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let http = remote.http()?;
    http.put(format!("{api}/groups/managed"))
        .bearer_auth(&admin)
        .json(&json!({"require_sso":true,"networks":[lab.network]}))
        .send()
        .await?
        .error_for_status()?;
    http.put(format!("{api}/provider")).bearer_auth(&admin).json(&json!({
        "issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
        "redirect_uri":format!("{}/",remote.https),"token_endpoint":format!("{issuer}/token"),
        "client_id":"lab","jwks_uri":format!("{issuer}/keys"),"ca":remote.ca,"group_mapping":{"enterprise":"managed"}
    })).send().await?.error_for_status()?;
    let status = http
        .get(format!("{}/api/v1/bootstrap/status", remote.https))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(status["oidc"], true);
    let user = http
        .post(format!("{api}/accounts"))
        .bearer_auth(&admin)
        .json(&json!({
            "role":"member","login":"external","issuer":issuer,"subject":"authenticated"
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;

    let member_key = lab.store.change(|db| {
        enroll::issue_key(
            db,
            &lab.admin,
            &KeyInput {
                owner: user["id"].as_str().unwrap().into(),
                networks: [lab.network.clone()].into(),
                kind: "setup".into(),
                expires: now() + 60_000,
                uses: 1,
                manual: false,
            },
        )
    })?;
    lab.register(&member_key, &Keys::generate()?, "source")?;
    let target = lab.register(&lab.key(1, "setup")?, &Keys::generate()?, "target")?;
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_resource","resource":{"id":"files","name":"files","network":lab.network,
         "executors":[target.device]}},
        {"action":"put_rule","rule":{"id":"read","network":lab.network,"resource":"files",
         "subjects":{"any_groups":["managed"]},"services":[{"protocol":"tcp","port":443}]}}
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        "files",
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;

    let signing = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let key = Arc::new(EncodingKey::from_ed_pem(
        signing.serialize_pem().as_bytes(),
    )?);
    let jwk = json!({"keys":[{"kid":"test","kty":"OKP","crv":"Ed25519","alg":"EdDSA",
        "x":URL_SAFE_NO_PAD.encode(signing.public_key_raw())}]});
    let routes=Router::new()
        .route("/keys",get(move||async move{Json(jwk)}))
        .route("/token",post(move|Form(data):Form<BTreeMap<String,String>>|{
            let key=key.clone();
            let issuer=issuer.clone();
            async move{
                let parts=data["code"].split('|').collect::<Vec<_>>();
                if digest(&data["code_verifier"])!=parts[0]{return Err(StatusCode::UNAUTHORIZED)}
                let mut header=Header::new(Algorithm::EdDSA);
                header.kid=Some("test".into());
                let mut groups=vec!["untrusted"];
                if parts[3] != "removed" {
                    groups.push("enterprise");
                }
                let claims=json!({"iss":issuer,"aud":"lab","sub":parts[1],"nonce":parts[2],"email":"owner",
                    "groups":groups,"iat":now()/1000,"exp":now()/1000+45});
                Ok(Json(json!({"id_token":encode(&header,&claims,&key).unwrap()})))
            }
        }));
    let home = lab._dir.path();
    let tls = RustlsConfig::from_pem_file(home.join("server.pem"), home.join("server.key")).await?;
    tokio::spawn(from_tcp_rustls(listener.into_std()?, tls)?.serve(routes.into_make_service()));
    for mode in [
        "unknown",
        "wrong_nonce",
        "wrong_verifier",
        "valid",
        "removed",
        "restored",
        "expired",
    ] {
        let input = match mode {
            "valid" => json!({}),
            _ => json!({"tenant":lab.admin.tenant}),
        };
        let start: Value = remote.post("oidc/start", input).await?;
        assert_eq!(start["tenant"], lab.admin.tenant);
        let url = Url::parse(start["url"].as_str().unwrap())?;
        let mut q = url.query_pairs().into_owned().collect::<BTreeMap<_, _>>();
        assert_eq!(q["code_challenge_method"], "S256");
        if mode == "wrong_nonce" {
            q.insert("nonce".into(), id());
        }
        if mode == "wrong_verifier" {
            q.insert("code_challenge".into(), id());
        }
        let subject = match mode {
            "unknown" => "unlinked",
            _ => "authenticated",
        };
        let code = format!("{}|{subject}|{}|{mode}", q["code_challenge"], q["nonce"]);
        let body = json!({"state":q["state"],"tenant":lab.admin.tenant,"code":code});
        if mode == "expired" {
            lab.store.change(|db| {
                db.execute("UPDATE account SET expires=1 WHERE login='external'", [])?;
                Ok(())
            })?;
            let response = http
                .post(format!("{}/api/v1/oidc/complete", remote.https))
                .json(&body)
                .send()
                .await?;
            assert_eq!(response.status(), 401);
            assert_eq!(response.json::<Value>().await?["code"], "SESSION_EXPIRED");
            continue;
        }
        let response = remote.post::<Session>("oidc/complete", &body).await;
        if matches!(mode, "unknown" | "wrong_nonce" | "wrong_verifier") {
            assert!(response.is_err());
            continue;
        }
        let session = response?;
        assert_eq!(session.actor.id, user["id"]);
        let expected: &[&str] = match mode {
            "removed" => &[],
            _ => &["managed"],
        };
        assert_eq!(session.actor.groups, expected);
        lab.store.read(|db| {
            let operation = db.query_row(
                "SELECT o.id FROM audit a JOIN operation o ON (o.tenant,o.id)=(a.tenant,a.object)
                 JOIN tenant t ON t.id=o.tenant AND t.rev=o.rev
                 WHERE a.action='oidc.groups_changed' AND a.actor=? AND o.actor=a.actor",
                [&session.actor.id],
                |r| r.get::<_, String>(0),
            )?;
            let progress = changes::status(db, &lab.admin, &operation)?;
            assert_eq!(progress.required_executors, 1);
            assert_eq!(
                progress.targets[0].device_id,
                *target.device.as_ref().unwrap()
            );
            assert!(changes::status(db, &session.actor, &operation).is_err());
            Ok(())
        })?;
        assert!(remote.post::<Session>("oidc/complete", body).await.is_err());
    }
    Ok(())
}
