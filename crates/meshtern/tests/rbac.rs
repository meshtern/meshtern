mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::Result;
use common::Lab;
use meshtern::{
    auth::{self, Actor},
    store::{Store, id},
};
use reqwest::{Client, Method, RequestBuilder};
use serde_json::{Value, json};

struct Console {
    http: Client,
    base: String,
    token: String,
}

impl Console {
    async fn start(lab: &Lab) -> Result<Self> {
        let remote = lab.start().await?;
        Ok(Self {
            http: remote.http()?,
            base: format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant),
            token: session(lab, lab.admin.clone())?,
        })
    }
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}/{}", self.base, path))
            .bearer_auth(&self.token)
    }
    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        Ok(self
            .request(Method::POST, path)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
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
}

fn session(lab: &Lab, actor: Actor) -> Result<String> {
    Ok(lab
        .store
        .write(|db| auth::issue_session(db, actor, "local", None))?
        .token)
}

#[tokio::test]
async fn roles_guard_presets_and_revoke_all_affected_sessions() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let admin = Console::start(&lab).await?;
    let listing = admin.get("roles").await?;
    assert_eq!(listing["roles"].as_array().unwrap().len(), 5);
    assert_eq!(
        listing["permission_catalog"]["satellites"],
        json!(["read", "write", "deploy", "admin"])
    );
    for method in [Method::PUT, Method::DELETE] {
        let response = admin
            .request(method, "roles/admin")
            .json(&json!({"name":"renamed"}))
            .send()
            .await?;
        assert_eq!(response.status(), 409);
        assert_eq!(response.json::<Value>().await?["code"], "BUILTIN_ROLE");
    }
    let bad = admin
        .request(Method::POST, "roles")
        .json(&json!({"name":"bad","permissions":["audit:write"]}))
        .send()
        .await?;
    assert_eq!(bad.status(), 400);
    let role = admin
        .post("roles/auditor/clone", json!({"name":"Inspect"}))
        .await?;
    assert_eq!(role["builtin"], false);
    assert!(
        role["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("audit:read"))
    );
    let path = format!("roles/{}", role["id"].as_str().unwrap());
    let mut tokens = Vec::new();
    let mut accounts = Vec::new();
    for login in ["first", "second"] {
        let actor: Actor = serde_json::from_value(
            admin
                .post(
                    "accounts",
                    json!({"role_id":role["id"],"login":login,"password":id()}),
                )
                .await?,
        )?;
        accounts.push(actor.id.clone());
        tokens.push(session(&lab, actor)?);
    }
    let roles = admin.get("roles").await?;
    assert!(
        roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == role["id"] && r["member_count"] == 2)
    );
    let used = admin.request(Method::DELETE, &path).send().await?;
    assert_eq!(used.status(), 409);
    assert_eq!(used.json::<Value>().await?["code"], "ROLE_IN_USE");
    admin
        .request(Method::PUT, &path)
        .json(&json!({"permissions":["networks:read"]}))
        .send()
        .await?
        .error_for_status()?;
    for token in &tokens {
        assert_eq!(
            admin
                .http
                .get(format!("{}/me", admin.base))
                .bearer_auth(token)
                .send()
                .await?
                .status(),
            401
        );
    }
    let actor = lab
        .store
        .read(|db| auth::account(db, &lab.admin.tenant, &accounts[0]))?;
    assert!(!actor.can("audit:read"));
    let token = session(&lab, actor)?;
    admin
        .request(Method::PUT, &path)
        .json(&json!({"resource_scopes":{"networks":[lab.network]}}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        admin
            .http
            .get(format!("{}/me", admin.base))
            .bearer_auth(token)
            .send()
            .await?
            .status(),
        401
    );
    for uid in accounts {
        let token = session(
            &lab,
            lab.store
                .read(|db| auth::account(db, &lab.admin.tenant, &uid))?,
        )?;
        admin
            .request(Method::PUT, &format!("accounts/{uid}"))
            .json(&json!({"role":"member"}))
            .send()
            .await?
            .error_for_status()?;
        assert_eq!(
            admin
                .http
                .get(format!("{}/me", admin.base))
                .bearer_auth(token)
                .send()
                .await?
                .status(),
            401
        );
    }
    assert_eq!(
        admin.request(Method::DELETE, &path).send().await?.status(),
        204
    );
    let audit = admin.get("audit").await?;
    for event in [
        "role.cloned",
        "role.updated",
        "role.deleted",
        "account.updated",
    ] {
        assert!(
            audit
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["action"] == event)
        );
    }
    Ok(())
}

#[tokio::test]
async fn rename_network_respects_scope_and_preserves_memberships_and_rules() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let admin = Console::start(&lab).await?;
    let network = admin
        .post(
            "networks",
            json!({
                "name":"other","pool":{"cidr":"10.0.1.0/24"},"initial_policy":"mesh"
            }),
        )
        .await?;
    let target = network["id"].as_str().unwrap();
    let key = admin
        .post(
            "enrollment-keys",
            json!({
                "owner":lab.admin.id,"networks":[target],"kind":"setup","uses":1,
                "expires":meshtern::store::now()+60_000
            }),
        )
        .await?;
    lab.register(
        key["key"].as_str().unwrap(),
        &meshtern::identity::Keys::generate()?,
        "router",
    )?;
    let role = admin
        .post(
            "roles",
            json!({
                "name":"Operator","permissions":["networks:read","networks:write"],
                "resource_scopes":{"networks":[target]}
            }),
        )
        .await?;
    let actor: Actor = serde_json::from_value(
        admin
            .post(
                "accounts",
                json!({
                    "login":"operator","password":id(),"role_id":role["id"]
                }),
            )
            .await?,
    )?;
    let token = session(&lab, actor)?;
    let rename = |network: &str, name: &str, bearer: &str| {
        admin
            .http
            .put(format!("{}/networks/{network}", admin.base))
            .bearer_auth(bearer)
            .json(&json!({"name":name}))
    };
    let before = admin.get("inventory").await?;
    let name = "网".repeat(120);
    for input in [format!("  {name}  "), name.clone()] {
        let reply = rename(target, &input, &token).send().await?;
        assert_eq!(reply.status(), 200);
        assert_eq!(
            reply.json::<Value>().await?,
            json!({"id":target,"name":name})
        );
    }
    for (request, status, code) in [
        (rename(target, " office ", &token), 409, "NAME_TAKEN"),
        (rename(target, "   ", &token), 400, "INVALID_NAME"),
        (
            rename(target, &"网".repeat(121), &token),
            400,
            "INVALID_NAME",
        ),
        (rename(&lab.network, "denied", &token), 403, "DENIED"),
        (
            rename("missing", "absent", &admin.token),
            404,
            "RESOURCE_NOT_FOUND",
        ),
    ] {
        let reply = request.send().await?;
        assert_eq!(reply.status(), status);
        assert_eq!(reply.json::<Value>().await?["code"], code);
    }
    let after = admin.get("inventory").await?;
    assert!(
        after["networks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == target && n["name"] == name)
    );
    assert_eq!(before["rules"].as_array().unwrap().len(), 1);
    assert_eq!(before["rules"], after["rules"]);
    let members = &before["devices"][0]["memberships"];
    assert_eq!(members[0]["network"], target);
    assert_eq!(*members, after["devices"][0]["memberships"]);
    let audit = admin.get("audit?action=network.renamed").await?;
    assert_eq!(audit.as_array().unwrap().len(), 1);
    assert_eq!(audit[0]["object"], target);
    assert_eq!(audit[0]["detail"], json!({"from":"other","to":name}));
    Ok(())
}

#[tokio::test]
async fn device_alias_keeps_the_original_hostname_and_grant() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let admin = Console::start(&lab).await?;
    let net = admin
        .post(
            "networks",
            json!({
                "name":"alias","pool":{"cidr":"10.0.2.0/24"},"initial_policy":"mesh"
            }),
        )
        .await?;
    let key = admin
        .post(
            "enrollment-keys",
            json!({
                "owner":lab.admin.id, "networks":[net["id"]], "kind":"setup","uses":2,
                "expires":meshtern::store::now()+60_000
            }),
        )
        .await?;
    let register = |name| {
        lab.register(
            key["key"].as_str().unwrap(),
            &meshtern::identity::Keys::generate()?,
            name,
        )
    };
    let source = register("laptop")?.device.unwrap();
    let target = register("router")?.device.unwrap();
    let outgoing = || {
        lab.store.read(|db| {
            let policy = meshtern::policy::Policy::load(db, &lab.admin.tenant)?;
            let compiled = policy.compile(meshtern::store::now())?;
            Ok(
                compiled.views[&(source.clone(), net["id"].as_str().unwrap().to_string())].outgoing
                    [0]
                .clone(),
            )
        })
    };
    let original = outgoing()?;
    let rename = |name: &str| {
        admin
            .request(Method::PUT, &format!("devices/{target}"))
            .json(&json!({"name":name}))
    };
    for invalid in ["  ", "a\nb", &"路".repeat(121)] {
        assert_eq!(rename(invalid).send().await?.status(), 400);
    }
    for name in ["  家里路由器 ", "家里路由器"] {
        let reply = rename(name)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert_eq!(
            reply,
            json!({"id":target, "name":"家里路由器","hostname":"router"})
        );
    }
    let alias = outgoing()?;
    assert_eq!(alias.name, "家里路由器");
    assert!(alias.names.iter().any(|n| n == "router.mesh"));
    assert_eq!(alias.names, original.names);
    assert_eq!(alias.grant, original.grant);
    let events = admin.get("audit?action=device.renamed").await?;
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(
        events[0]["detail"],
        json!({"from":"router","to":"家里路由器"})
    );
    rename("router").send().await?.error_for_status()?;
    assert_eq!(outgoing()?.name, "router");
    Ok(())
}

#[tokio::test]
async fn account_and_role_scopes_limit_inventory_and_writes() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let admin = Console::start(&lab).await?;
    let remote = lab.start().await?;
    let other = admin
        .post(
            "networks",
            json!({"name":"other","pool":{"cidr":"10.0.1.0/24"}}),
        )
        .await?;
    let mut devices = Vec::new();
    let key = lab.key(2, "setup")?;
    for name in ["edge", "hidden"] {
        let device = lab
            .profile(&remote, &key, name)?
            .registration
            .device
            .unwrap();
        admin
            .post(
                &format!("satellites/{device}/promote"),
                json!({"region":"West","capabilities":{"relay":true}}),
            )
            .await?;
        devices.push(device);
    }
    let role=admin.post("roles",json!({"name":"West","permissions":["networks:read","satellites:read","satellites:write","devices:read","devices:write","devices:admin","policies:write","policies:read","resources:write"],
        "resource_scopes":{"networks":[lab.network]}})).await?;
    let actor: Actor = serde_json::from_value(
        admin
            .post(
                "accounts",
                json!({"login":"observer","password":id(),"role_id":role["id"],
        "resource_scopes":{"satellites":[devices[0]],"networks":[lab.network,other["id"]]}}),
            )
            .await?,
    )?;
    assert!(actor.can_network(&lab.network));
    assert!(!actor.can_network(other["id"].as_str().unwrap()));
    let scoped = Console {
        token: session(&lab, actor)?,
        ..admin
    };
    let data = scoped.get("inventory").await?;
    assert_eq!(data["summary"]["networks_total"], 1);
    assert_eq!(data["summary"]["satellites_total"], 1);
    assert_eq!(data["summary"]["devices_total"], 0);
    assert_eq!(data["devices"].as_array().unwrap().len(), 1);
    assert_eq!(data["accounts"], json!([]));
    assert!(data.get("roles").is_none());
    assert_eq!(
        scoped.get("satellites").await?["satellites"][0]["id"],
        devices[0]
    );
    for device in &devices {
        assert_eq!(
            scoped
                .request(Method::POST, &format!("devices/{device}/rotate"))
                .send()
                .await?
                .status(),
            403
        );
    }
    let posture = format!("devices/{}/posture", devices[0]);
    assert_eq!(data["devices"][0]["can_rename"], true);
    assert_eq!(
        scoped
            .request(Method::PUT, &format!("devices/{}", devices[1]))
            .json(&json!({"name":"outside scope"}))
            .send()
            .await?
            .status(),
        403
    );
    for (body, status) in [
        (json!({"compliant":true}), 200),
        (json!({"tags":["tag:db"]}), 403),
    ] {
        assert_eq!(
            scoped
                .request(Method::PUT, &posture)
                .json(&body)
                .send()
                .await?
                .status(),
            status
        );
    }
    let hidden = &devices[1];
    let target = format!("device:{}:{hidden}", lab.network);
    assert_eq!(
        scoped
            .request(
                Method::GET,
                &format!(
                    "access/explain?device={}&network={}&resource={target}&protocol=tcp&port=443",
                    devices[0], lab.network
                )
            )
            .send()
            .await?
            .status(),
        404
    );
    for change in [
        json!({"action":"put_rule","rule":{"id":"hidden","network":lab.network,
            "target":{"kind":"device","network":lab.network,"device_id":hidden},
            "subjects":{"devices":[devices[0]]},"services":[{"protocol":"tcp","port":443}]}}),
        json!({"action":"put_resource","resource":{"id":"hidden","name":"site","kind":"subnet",
            "network":lab.network,"executors":[hidden],"backend":"10.2.0.0/24"}}),
    ] {
        assert_eq!(
            scoped
                .request(Method::POST, "policy/preview")
                .json(&json!({"changes":[change]}))
                .send()
                .await?
                .status(),
            403
        );
    }
    for (device, status) in [(&devices[0], 200), (&devices[1], 403)] {
        assert_eq!(
            scoped
                .request(Method::PUT, &format!("satellites/{device}"))
                .json(&json!({"note":"new"}))
                .send()
                .await?
                .status(),
            status
        );
    }
    for path in ["roles", "token-profiles", "audit"] {
        assert_eq!(
            scoped.request(Method::GET, path).send().await?.status(),
            403
        );
    }
    Ok(())
}

#[tokio::test]
async fn settings_and_token_profiles_require_the_corresponding_grants() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let admin = Console::start(&lab).await?;
    let mut tokens = Vec::new();
    for (name, perm) in [
        ("writer", "members:admin"),
        ("audit", "audit:admin"),
        ("security", "settings:admin"),
    ] {
        let role = admin
            .post(
                "roles",
                json!({"name":name,"permissions":["settings:write",perm]}),
            )
            .await?;
        let actor = admin
            .post(
                "accounts",
                json!({"login":name,"password":id(),"role_id":role["id"]}),
            )
            .await?;
        tokens.push(session(&lab, serde_json::from_value(actor)?)?);
    }
    let update = |index: usize, body: Value| {
        admin
            .http
            .put(format!("{}/settings", admin.base))
            .bearer_auth(&tokens[index])
            .json(&body)
    };
    let initial = admin.get("settings").await?;
    let reply = update(0,json!({"organization":"Changed","captcha_mode":initial["captcha_mode"],
        "audit_retention_days":initial["audit_retention_days"],"trusted_proxies":initial["trusted_proxies"]}))
        .send().await?.error_for_status()?;
    assert_eq!(reply.headers()["cache-control"], "no-store");
    for body in [
        json!({"trusted_proxies":"10.0.0.1"}),
        json!({"require_admin_mfa":true}),
        json!({"oidc_enabled":false}),
        json!({"captcha_mode":"always"}),
        json!({"captcha_threshold":8}),
        json!({"min_password_len":20}),
        json!({"session_ttl_hours":1}),
        json!({"login_rate_per_min":6}),
        json!({"auto_rotate_certs":false}),
        json!({"audit_retention_days":7}),
    ] {
        let reply = update(0, body.clone()).send().await?;
        assert_eq!(reply.status(), 403, "{body}");
        assert_eq!(reply.json::<Value>().await?["code"], "DENIED");
    }
    update(1, json!({"audit_retention_days":8}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        update(1, json!({"oidc_enabled":false}))
            .send()
            .await?
            .status(),
        403
    );
    update(2, json!({"oidc_enabled":false,"audit_retention_days":9}))
        .send()
        .await?
        .error_for_status()?;
    admin
        .request(Method::PUT, "settings")
        .json(&json!({"audit_retention_days":10}))
        .send()
        .await?
        .error_for_status()?;
    let profile = json!({"name":"security","permissions":["settings:admin"],"max_ttl_secs":60});
    let profiles = format!("{}/token-profiles", admin.base);
    assert_eq!(
        admin
            .http
            .post(&profiles)
            .bearer_auth(&tokens[0])
            .json(&profile)
            .send()
            .await?
            .status(),
        403
    );
    let created = admin.post("token-profiles", profile).await?;
    let url = format!("{profiles}/{}", created["id"].as_str().unwrap());
    assert_eq!(
        admin
            .http
            .delete(&url)
            .bearer_auth(&tokens[0])
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        admin
            .http
            .delete(&url)
            .bearer_auth(&tokens[2])
            .send()
            .await?
            .status(),
        204
    );
    Ok(())
}

#[tokio::test]
async fn last_admin_and_token_profile_lifecycle() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let admin = Console::start(&lab).await?;
    for patch in [
        json!({"role":"member"}),
        json!({"active":false}),
        json!({"expires":1}),
    ] {
        let response = admin
            .request(Method::PUT, &format!("accounts/{}", lab.admin.id))
            .json(&patch)
            .send()
            .await?;
        assert_eq!(response.status(), 409);
        assert_eq!(response.json::<Value>().await?["code"], "LAST_ADMIN");
    }
    let profile=admin.post("token-profiles",json!({"name":"Read fleet","permissions":["devices:read"],"resource_scopes":{"networks":[lab.network]},"max_ttl_secs":60})).await?;
    assert_eq!(profile["created_by"], lab.admin.id);
    assert_eq!(admin.get("inventory").await?["token_profiles"][0], profile);
    assert_eq!(
        admin.get("token-profiles").await?["token_profiles"][0],
        profile
    );
    assert_eq!(
        admin
            .request(
                Method::DELETE,
                &format!("token-profiles/{}", profile["id"].as_str().unwrap())
            )
            .send()
            .await?
            .status(),
        204
    );
    assert_eq!(
        admin.get("token-profiles").await?["token_profiles"],
        json!([])
    );
    Ok(())
}

#[test]
fn existing_v4_tenant_keeps_login_session_after_repeated_open() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let token = session(&lab, lab.admin.clone())?;
    lab.store.change(|db|{
        db.execute_batch("DROP TABLE account_rbac; DROP TABLE rbac_role; DROP TABLE satellite_meta; DROP TABLE api_token_profile;
            ALTER TABLE enrollment_key DROP COLUMN satellite_plan; PRAGMA user_version=4;")?;
        Ok(())
    })?;
    drop(lab.store);
    for _ in 0..2 {
        let store = Store::open(lab._dir.path())?;
        let actor = store.read(|db| auth::authenticate(db, &token, &lab.admin.tenant))?;
        assert_eq!(actor.role_id, "admin");
        assert!(actor.can("satellites:admin"));
    }
    Ok(())
}
