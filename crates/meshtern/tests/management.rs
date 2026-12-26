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
    auth::{self, Session},
    store::{digest, id, now},
};
use reqwest::Url;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, sync::Arc};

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
    let operator = fs::read_to_string(lab._dir.path().join("operator.token"))?;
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
    let other = client
        .post(format!("{api}/tenants"))
        .bearer_auth(&operator)
        .header("idempotency-key", id())
        .json(&json!({"name":"Other","login":lab.admin.login,"password":id()}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let url = format!(
        "{api}/tenants/{}/inventory",
        other["tenant"].as_str().unwrap()
    );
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
        .json(&json!({"require_sso":true}))
        .send()
        .await?
        .error_for_status()?;
    http.put(format!("{api}/provider")).bearer_auth(&admin).json(&json!({
        "issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
        "redirect_uri":format!("{}/",remote.https),"token_endpoint":format!("{issuer}/token"),
        "client_id":"lab","jwks_uri":format!("{issuer}/keys"),"ca":remote.ca,"group_mapping":{"enterprise":"managed"}
    })).send().await?.error_for_status()?;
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
                let claims=json!({"iss":issuer,"aud":"lab","sub":parts[1],"nonce":parts[2],"email":"owner",
                    "groups":["enterprise","untrusted"],"iat":now()/1000,"exp":now()/1000+45});
                Ok(Json(json!({"id_token":encode(&header,&claims,&key).unwrap()})))
            }
        }));
    let home = lab._dir.path();
    let tls = RustlsConfig::from_pem_file(home.join("server.pem"), home.join("server.key")).await?;
    tokio::spawn(from_tcp_rustls(listener.into_std()?, tls)?.serve(routes.into_make_service()));
    for mode in ["unknown", "wrong_nonce", "wrong_verifier", "valid"] {
        let start: Value = remote
            .post("oidc/start", json!({"tenant":lab.admin.tenant}))
            .await?;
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
        let code = format!("{}|{subject}|{}", q["code_challenge"], q["nonce"]);
        let body = json!({"state":q["state"],"tenant":lab.admin.tenant,"code":code});
        let response = remote.post::<Session>("oidc/complete", &body).await;
        if mode != "valid" {
            assert!(response.is_err());
            continue;
        }
        let session = response?;
        assert_eq!(session.actor.id, user["id"]);
        assert_eq!(session.actor.groups, ["managed"]);
        assert!(remote.post::<Session>("oidc/complete", body).await.is_err());
    }
    Ok(())
}
