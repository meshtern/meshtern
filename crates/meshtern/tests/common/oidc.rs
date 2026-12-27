use anyhow::Result;
use axum::{
    Form, Json, Router,
    http::StatusCode,
    routing::{get, post},
};
use axum_server::tls_rustls::{RustlsConfig, from_tcp_rustls};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use meshtern::store::{digest, now};
use serde_json::json;
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub async fn serve(home: &Path) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("https://localhost:{}", listener.local_addr()?.port());
    let address = issuer.clone();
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
    let tls = RustlsConfig::from_pem_file(home.join("server.pem"), home.join("server.key")).await?;
    tokio::spawn(from_tcp_rustls(listener.into_std()?, tls)?.serve(routes.into_make_service()));
    Ok(address)
}
