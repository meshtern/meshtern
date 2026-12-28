use crate::{
    auth::{self, Actor, Session},
    changes::track_in_transaction,
    error::{DENIED, Result, UNAUTHENTICATED, UNAVAILABLE, invalid},
    store::{Store, advance, audit, digest, json_column, now, secret},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use reqwest::Url;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub ca: Option<String>,
    #[serde(default)]
    pub group_mapping: BTreeMap<String, String>,
}

#[derive(Deserialize)]
pub struct Authorization {
    pub tenant: String,
    pub state: String,
    pub code: String,
    pub mfa: Option<String>,
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    nonce: String,
    iat: i64,
    aud: serde_json::Value,
    azp: Option<String>,
    #[serde(default)]
    groups: BTreeSet<String>,
}

impl Provider {
    fn client(&self) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10));
        if let Some(pem) = &self.ca {
            builder = builder.tls_built_in_root_certs(false).add_root_certificate(
                reqwest::Certificate::from_pem(pem.as_bytes())
                    .map_err(|_| invalid("INVALID_PROVIDER_CA"))?,
            );
        }
        builder.build().map_err(|_| UNAVAILABLE)
    }

    pub fn save(&self, db: &Connection, a: &Actor) -> Result<()> {
        a.require_global("settings:admin")?;
        for endpoint in [
            &self.issuer,
            &self.authorization_endpoint,
            &self.token_endpoint,
            &self.jwks_uri,
            &self.redirect_uri,
        ] {
            let url = Url::parse(endpoint).map_err(|_| invalid("INVALID_OIDC_URL"))?;
            if url.scheme() != "https"
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(invalid("INVALID_OIDC_URL"));
            }
        }
        self.client()?;
        for name in self.group_mapping.values() {
            db.query_row(
                "SELECT 1 FROM group_policy WHERE tenant=? AND name=?",
                params![a.tenant, name],
                |_| Ok(()),
            )?;
        }
        db.execute("DELETE FROM oidc_flow WHERE tenant=?", [&a.tenant])?;
        db.execute("INSERT INTO provider VALUES(?,?) ON CONFLICT(tenant) DO UPDATE SET config=excluded.config",
            params![a.tenant,serde_json::to_string(self)?])?;
        audit(db, &a.tenant, &a.id, "oidc.updated", &self.issuer)
    }
}

fn provider(db: &Connection, t: &str) -> Result<Provider> {
    if !db.query_row(
        "SELECT oidc_enabled FROM settings WHERE tenant=?",
        [t],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(DENIED);
    }
    Ok(db.query_row("SELECT config FROM provider p JOIN tenant t ON p.tenant=t.id WHERE p.tenant=? AND t.status='active'",
        [t],|r|json_column(r,0))?)
}

pub fn start(store: &Store, t: &str) -> Result<String> {
    store.write(|db| {
        let p = provider(db, t)?;
        let verifier = secret();
        let nonce = secret();
        let state = secret();
        let mut url =
            Url::parse(&p.authorization_endpoint).map_err(|_| invalid("INVALID_OIDC_URL"))?;
        url.query_pairs_mut()
            .append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", &p.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid profile groups")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &digest(&verifier));
        db.execute("DELETE FROM oidc_flow WHERE expires<=?", [now()])?;
        db.execute(
            "INSERT INTO oidc_flow VALUES(?,?,?,?,?)",
            params![digest(state), t, verifier, nonce, now() + 180_000],
        )?;
        Ok(url.to_string())
    })
}

async fn exchange(p: &Provider, code: &str, verifier: &str, nonce: &str) -> Result<Claims> {
    let client = p.client()?;
    let mut params = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", verifier),
        ("redirect_uri", &p.redirect_uri),
    ];
    let mut req = client.post(&p.token_endpoint);
    match &p.client_secret {
        Some(secret) => req = req.basic_auth(&p.client_id, Some(secret)),
        None => params.push(("client_id", &p.client_id)),
    }
    let tokens = req
        .form(&params)
        .send()
        .await
        .map_err(|_| UNAVAILABLE)?
        .error_for_status()
        .map_err(|_| UNAUTHENTICATED)?
        .json::<Tokens>()
        .await
        .map_err(|_| UNAUTHENTICATED)?;
    let header = decode_header(&tokens.id_token).map_err(|_| UNAUTHENTICATED)?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA
    ) {
        return Err(UNAUTHENTICATED);
    }
    let keys = client
        .get(&p.jwks_uri)
        .send()
        .await
        .map_err(|_| UNAVAILABLE)?
        .error_for_status()
        .map_err(|_| UNAVAILABLE)?
        .json::<JwkSet>()
        .await
        .map_err(|_| UNAVAILABLE)?;
    let jwk = keys
        .find(header.kid.as_deref().ok_or(UNAUTHENTICATED)?)
        .ok_or(UNAUTHENTICATED)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| UNAUTHENTICATED)?;
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[&p.issuer]);
    validation.set_audience(&[&p.client_id]);
    validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    let claims = decode::<Claims>(&tokens.id_token, &key, &validation)
        .map_err(|_| UNAUTHENTICATED)?
        .claims;
    if claims.nonce != nonce
        || claims.iat > now() / 1000 + 5
        || claims.iat < now() / 1000 - 300
        || claims
            .azp
            .as_ref()
            .is_some_and(|client| client != &p.client_id)
        || (claims.aud.as_array().is_some_and(|aud| aud.len() > 1) && claims.azp.is_none())
    {
        return Err(UNAUTHENTICATED);
    }
    Ok(claims)
}

pub async fn complete(
    store: &Store,
    auth: Authorization,
    online_relays: impl FnOnce(&str) -> BTreeSet<String>,
) -> Result<Session> {
    let t = &auth.tenant;
    let (p,verifier,nonce)=store.write(|db|{
        let values=db.query_row("DELETE FROM oidc_flow WHERE state=? AND tenant=? AND expires>? RETURNING verifier,nonce",
            params![digest(auth.state),t,now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(|_|UNAUTHENTICATED)?;
        Ok((provider(db,t)?,values.0,values.1))
    })?;
    let claims = exchange(&p, &auth.code, &verifier, &nonce).await?;
    store.change(|db| {
        if serde_json::to_vec(&provider(db, t)?)? != serde_json::to_vec(&p)? {
            return Err(DENIED);
        }
        let owner: String = db
            .query_row(
                "SELECT id FROM account WHERE tenant=? AND issuer=? AND subject=? AND active=1",
                params![t, p.issuer, claims.sub],
                |r| r.get(0),
            )
            .map_err(|_| UNAUTHENTICATED)?;
        let mut actor = auth::login_account(db, t, &owner)?;
        if !p.group_mapping.is_empty() {
            let mapped = claims
                .groups
                .iter()
                .filter_map(|g| p.group_mapping.get(g))
                .collect::<BTreeSet<_>>();
            let managed = p.group_mapping.values().collect::<BTreeSet<_>>();
            let previous = actor
                .groups
                .iter()
                .filter(|g| managed.contains(g))
                .collect::<BTreeSet<_>>();
            if previous != mapped {
                actor.groups.retain(|g| !managed.contains(g));
                actor.groups.extend(mapped.into_iter().cloned());
                let online = online_relays(t);
                let (operation, ()) = track_in_transaction(db, &actor, Some(&online), |db, _| {
                    db.execute(
                        "UPDATE account SET groups_json=? WHERE tenant=? AND id=?",
                        params![serde_json::to_string(&actor.groups)?, t, owner],
                    )?;
                    db.execute(
                        "UPDATE enrollment_key SET disabled=1 WHERE tenant=? AND owner=?",
                        params![t, owner],
                    )?;
                    advance(db, t)?;
                    Ok(())
                })?;
                audit(db, t, &owner, "oidc.groups_changed", &operation)?;
            }
        }
        auth::issue_session(db, actor, "oidc", auth.mfa.as_deref())
    })
}
