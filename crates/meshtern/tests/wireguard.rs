mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use common::Lab;
use meshtern::{
    auth::{self, Actor},
    policy::{Grade, Policy},
    store::{digest, id, now},
};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn wireguard_api_keys_inventory_scope_and_revocation() -> Result<()> {
    let lab = Lab::new("100.72.0.0/24")?;
    let remote = lab.start().await?;
    let http = remote.http()?;
    let tenant = &lab.admin.tenant;
    let session = |actor: Actor| {
        lab.store
            .write(|db| auth::issue_session(db, actor, "local", None))
            .map(|s| s.token)
    };
    let token = session(lab.admin.clone())?;
    let base = format!("{}/api/v1/tenants/{tenant}", remote.https);
    let post = |path: &str, body: Value| {
        http.post(format!("{base}/{path}"))
            .bearer_auth(&token)
            .json(&body)
    };
    let get = |path: &str| http.get(format!("{base}/{path}")).bearer_auth(&token);
    let key = lab.key(2, "setup")?;
    let gw = lab
        .profile(&remote, &key, "gateway")?
        .registration
        .device
        .unwrap();
    let other = lab
        .profile(&remote, &key, "other")?
        .registration
        .device
        .unwrap();
    for device in [&gw, &other] {
        post(
            &format!("satellites/{device}/promote"),
            json!({"capabilities":{"gateway":true}}),
        )
        .send()
        .await?
        .error_for_status()?;
    }
    let input = json!({"name":"phone","owner":lab.admin.id,"network":lab.network,"gateway":gw,"tags":["tag:phone"]});
    let create = |extra: Value| {
        let mut body = input.clone();
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        post("wireguard/peers", body)
    };
    assert!(create(json!({})).send().await?.status().is_client_error());
    let endpoint = |value: Value| {
        http.put(format!("{base}/satellites/{gw}"))
            .bearer_auth(&token)
            .json(&json!({"wireguard_endpoint":value}))
    };
    for bad in [
        "vpn.test:0",
        "vpn.test:65536",
        "vpn.test:51820\n[Interface]",
        "[::1]]:123",
        "evil\r.test:123",
        "[Peer]:123",
    ] {
        assert_eq!(endpoint(json!(bad)).send().await?.status(), 400);
    }
    endpoint(json!("vpn.test:51820"))
        .send()
        .await?
        .error_for_status()?;
    let server_key = STANDARD.encode(PublicKey::from(&StaticSecret::from([45; 32])).as_bytes());
    lab.store.change(|db| {
        db.execute(
            "UPDATE satellite_meta SET wireguard_public_key=? WHERE device=?",
            [&server_key, &gw],
        )?;
        Ok(())
    })?;
    for bad in [
        json!({"tags":["gateway"]}),
        json!({"public_key":STANDARD.encode([0;32])}),
        json!({"public_key":STANDARD.encode([1;31])}),
        json!({"public_key":"\n[Peer]"}),
    ] {
        assert_eq!(create(bad).send().await?.status(), 400);
    }
    let response = create(json!({})).send().await?;
    assert_eq!(response.status(), 201);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let result: Value = response.json().await?;
    let device = result["device_id"].as_str().unwrap();
    let path = format!("devices/{device}/wireguard");
    let config = result["config"].as_str().unwrap();
    assert_eq!(result["private_key_included"], true);
    assert!(config.contains("MTU = 1280\n") && config.contains("PersistentKeepalive = 25\n"));
    assert!(config.contains(&format!(
        "PublicKey = {server_key}\nEndpoint = vpn.test:51820\n"
    )));
    assert_eq!(
        result["allowed_ips"],
        json!([format!("{}/32", result["address"].as_str().unwrap())])
    );
    let private = config
        .lines()
        .find_map(|line| line.strip_prefix("PrivateKey = "))
        .unwrap();
    let bytes: [u8; 32] = STANDARD.decode(private)?.try_into().unwrap();
    assert_eq!(
        STANDARD.encode(PublicKey::from(&StaticSecret::from(bytes)).as_bytes()),
        result["public_key"]
    );
    let mut meta: Value = get(&path).send().await?.error_for_status()?.json().await?;
    assert!(meta.get("config").is_none() && !meta.to_string().contains(private));
    assert_eq!(meta["public_key"], result["public_key"]);
    assert_eq!(meta["name"], "phone");
    for (id, name) in [(device, "手机"), (gw.as_str(), "家里路由器")] {
        http.put(format!("{base}/devices/{id}"))
            .bearer_auth(&token)
            .json(&json!({"name":name}))
            .send()
            .await?
            .error_for_status()?;
    }
    let renamed: Value = get(&path).send().await?.error_for_status()?.json().await?;
    meta["name"] = json!("手机");
    meta["gateway_name"] = json!("家里路由器");
    assert_eq!(renamed, meta);
    let custom = STANDARD.encode(PublicKey::from(&StaticSecret::from([32; 32])).as_bytes());
    let own = create(json!({"name":"tablet","public_key":custom,"tags":["tag:tablet"]}))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(own.headers()["cache-control"], "no-store");
    let own: Value = own.json().await?;
    assert_eq!(own["private_key_included"], false);
    assert!(
        own["config"]
            .as_str()
            .unwrap()
            .contains("PrivateKey = <YOUR_PRIVATE_KEY>\n")
    );
    assert_eq!(own["public_key"], custom);
    let inventory: Value = get("inventory")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let dev = inventory["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device)
        .unwrap();
    assert_eq!(dev["wireguard"], true);
    assert_eq!(dev["wireguard_gateway"], gw);
    let satellite = inventory["satellites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == gw)
        .unwrap();
    assert_eq!(satellite["wireguard_endpoint"], "vpn.test:51820");
    assert_eq!(satellite["wireguard_public_key"], server_key);
    let operator = fs::read_to_string(lab._dir.path().join("operator.token"))?;
    let delegation: Value = post(
        "delegations",
        json!({"operator":digest(operator.trim()),"expires":now()+60000,"scopes":[lab.network]}),
    )
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;
    let delegated = http
        .get(format!("{base}/{path}"))
        .bearer_auth(operator.trim())
        .header("x-meshtern-delegation", delegation["id"].as_str().unwrap());
    assert_eq!(delegated.send().await?.status(), 403);
    let role: Value = post(
        "roles",
        json!({"name":"limited","permissions":["devices:admin","devices:read","devices:write","satellites:read","satellites:write"]}),
    ).send().await?.error_for_status()?.json().await?;
    let actor: Actor = post(
        "accounts",
        json!({"login":"limited","password":id(),"role_id":role["id"],"resource_scopes":{"satellites":[other]}}),
    ).send().await?.error_for_status()?.json().await?;
    let scoped = session(actor)?;
    let scoped_inventory: Value = http
        .get(format!("{base}/inventory"))
        .bearer_auth(&scoped)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let scoped_device = scoped_inventory["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device)
        .unwrap();
    assert!(scoped_device["wireguard_gateway"].is_null());
    for req in [
        http.post(format!("{base}/wireguard/peers")).json(
            &json!({"name":"denied","owner":lab.admin.id,"network":lab.network,"gateway":gw}),
        ),
        http.post(format!("{base}/{path}/rotate")),
        http.delete(format!("{base}/{path}")),
    ] {
        let denied = req.bearer_auth(&scoped).send().await?;
        assert_eq!(denied.status(), 403);
        assert_eq!(denied.json::<Value>().await?["code"], "DENIED");
    }
    assert!(get(&path).send().await?.json::<Value>().await?["revoked_at"].is_null());
    let network_admin: Actor = post(
        "accounts",
        json!({"login":"network-admin","password":id(),"role_id":role["id"],
            "resource_scopes":{"networks":[lab.network]}}),
    )
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;
    let limited = session(network_admin)?;
    let mut prod = input.clone();
    prod["name"] = json!("prod");
    prod["tags"] = json!(["tag:prod"]);
    let provision = |actor: &str, body: &Value| {
        http.post(format!("{base}/wireguard/peers"))
            .bearer_auth(actor)
            .json(body)
    };
    let denied = provision(&limited, &prod).send().await?;
    assert_eq!(denied.status(), 403);
    assert_eq!(denied.json::<Value>().await?["code"], "DENIED");
    assert_eq!(provision(&token, &prod).send().await?.status(), 201);
    prod["name"] = json!("untagged");
    prod["tags"] = json!([]);
    http.put(format!("{base}/groups/team"))
        .bearer_auth(&token)
        .json(&json!({"networks":[lab.network]}))
        .send()
        .await?
        .error_for_status()?;
    let account = |role: &str, groups: Value, scope: Value| {
        post(
            "accounts",
            json!({"login":role,"password":id(),"role":role,"groups":groups,"scope":scope}),
        )
    };
    let owner: Actor = account("member", json!(["team"]), json!([]))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let manager: Actor = account("group_admin", json!([]), json!(["team", lab.network]))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    prod["owner"] = json!(owner.id);
    let untagged = provision(&limited, &prod).send().await?;
    assert_eq!(untagged.status(), 201);
    let peer = untagged.json::<Value>().await?;
    let peer_id = peer["device_id"].as_str().unwrap();
    let manager = session(manager)?;
    http.get(format!("{base}/devices/{peer_id}/diagnostics"))
        .bearer_auth(&manager)
        .send()
        .await?
        .error_for_status()?;
    let denied = http
        .get(format!("{base}/devices/{peer_id}/wireguard"))
        .bearer_auth(&manager)
        .send()
        .await?;
    assert_eq!(denied.status(), 403);
    assert_eq!(denied.json::<Value>().await?["code"], "DENIED");
    let rotate = || {
        http.post(format!("{base}/{path}/rotate"))
            .bearer_auth(&token)
    };
    let updated = rotate().send().await?.error_for_status()?;
    assert_eq!(updated.headers()["cache-control"], "no-store");
    let updated: Value = updated.json().await?;
    assert_ne!(updated["public_key"], result["public_key"]);
    assert!(!updated.to_string().contains(private));
    lab.store.write(|db| {
        db.execute_batch("SAVEPOINT policy_test")?;
        let at = now();
        let end = at + 60000;
        let rule = json!({"id":"access","network":lab.network,
            "subjects":{"users":[lab.admin.id],"tags":["tag:phone"]},
            "target":{"kind":"device","network":lab.network,"device_id":other},
            "services":[{"protocol":"udp","port":53}],"grade":"critical","expires":end});
        db.execute(
            "INSERT INTO rule VALUES(?,?,?,?)",
            [tenant, "access", &rule.to_string(), &id()],
        )?;
        let policy = Policy::load(db, tenant)?;
        let compiled = policy.compile(at)?;
        let gateway = &compiled.views[&(gw.clone(), lab.network.clone())];
        assert!(gateway.outgoing.is_empty());
        assert_eq!(gateway.wireguard_peers.len(), 1);
        let client = &gateway.wireguard_peers[0];
        assert_eq!(client.device, device);
        let limit = &client.outgoing[0].limit;
        assert_eq!(limit.grade, Grade::Critical);
        assert_eq!(limit.seconds, 10);
        assert_eq!(limit.end, Some(end));
        assert_eq!(gateway.renew_in_ms(), 4000);
        let target = &compiled.views[&(other.clone(), lab.network.clone())];
        assert_eq!(target.incoming.len(), 1);
        let inbound = &target.incoming[0].grant;
        assert_eq!(inbound.peer.device, gw);
        assert_eq!(inbound.peer.address, client.address);
        assert_eq!(inbound.generation, client.outgoing[0].generation);
        assert!(
            policy.compile(end)?.views[&(gw.clone(), lab.network.clone())]
                .wireguard_peers
                .is_empty()
        );
        for (sql, subject) in [
            ("UPDATE device SET status='disabled' WHERE id=?", device),
            ("UPDATE device SET status='revoked' WHERE id=?", device),
            ("UPDATE device SET tags='[]' WHERE id=?", gw.as_str()),
            (
                "UPDATE device SET status='disabled' WHERE id=?",
                gw.as_str(),
            ),
            (
                "UPDATE account SET active=0 WHERE id=?",
                lab.admin.id.as_str(),
            ),
        ] {
            db.execute_batch("SAVEPOINT withdraw")?;
            db.execute(sql, [subject])?;
            let withdrawn = Policy::load(db, tenant)?.compile(at)?;
            assert!(
                withdrawn
                    .views
                    .values()
                    .all(|v| v.wireguard_peers.is_empty()
                        && v.wireguard_routes.is_empty()
                        && v.incoming.is_empty())
            );
            db.execute_batch("ROLLBACK TO withdraw; RELEASE withdraw")?;
        }
        db.execute_batch("ROLLBACK TO policy_test; RELEASE policy_test")?;
        Ok(())
    })?;
    let posture = http
        .put(format!("{base}/devices/{device}/posture"))
        .bearer_auth(&token)
        .json(&json!({"tags":["tag:phone","relay"]}))
        .send()
        .await?;
    assert_eq!(posture.status(), 400);
    assert_eq!(
        posture.json::<Value>().await?["code"],
        "ACTIVE_LINUX_DEVICE_REQUIRED"
    );
    let member = format!("{base}/networks/{}/members/{device}", lab.network);
    let migrate = |previous: &str, replacement: &str| {
        post(
            &format!("networks/{}/migrate", lab.network),
            json!({"address":result["address"],"previous":previous,"replacement":replacement}),
        )
    };
    for request in [
        post(&format!("devices/{device}/rotate"), json!({})),
        http.put(&member).bearer_auth(&token).json(&json!({})),
        http.delete(&member).bearer_auth(&token),
        migrate(&other, device),
        migrate(device, &other),
        post(
            "devices/batch",
            json!({"action":"join_network","ids":[device],"network":lab.network}),
        ),
        post(
            "devices/batch",
            json!({"action":"leave_network","ids":[device],"network":lab.network}),
        ),
    ] {
        let response = request.send().await?;
        assert_eq!(response.status(), 409);
        assert_eq!(
            response.json::<Value>().await?["code"],
            "WIREGUARD_NOT_SUPPORTED"
        );
    }
    for (route, update) in [
        (format!("devices/{gw}/posture"), json!({"tags":[]})),
        (format!("satellites/{gw}"), json!({"capabilities":{}})),
    ] {
        let denied = http
            .put(format!("{base}/{route}"))
            .bearer_auth(&token)
            .json(&update)
            .send()
            .await?;
        assert_eq!(denied.status(), 409);
        assert_eq!(
            denied.json::<Value>().await?["code"],
            "WIREGUARD_GATEWAY_IN_USE"
        );
    }
    let deleted = http
        .delete(format!("{base}/{path}"))
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(deleted.status(), 204);
    let revoked: Value = get(&path).send().await?.error_for_status()?.json().await?;
    assert!(revoked["revoked_at"].is_number());
    let operations: Vec<Value> = get("operations")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(
        operations
            .iter()
            .filter(
                |o| o["summary"]["kind"] == "device" && o["summary"]["labels"] == json!(["手机"])
            )
            .count(),
        3
    );
    let diagnostics: Value = get(&format!("devices/{device}/diagnostics"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(diagnostics["checks"].as_array().unwrap().len(), 1);
    assert_eq!(diagnostics["checks"][0]["id"], "compliance");
    assert_eq!(revoked["address"], result["address"]);
    assert_eq!(diagnostics["status"], "revoked");
    assert_eq!(rotate().send().await?.status(), 403);
    let denied = migrate(device, &other).send().await?;
    assert_eq!(denied.status(), 409);
    assert_eq!(
        denied.json::<Value>().await?["code"],
        "WIREGUARD_NOT_SUPPORTED"
    );
    let tablet = own["device_id"].as_str().unwrap();
    post("devices/batch", json!({"action":"revoke","ids":[tablet]}))
        .send()
        .await?
        .error_for_status()?;
    let deleted_peer: Value = create(json!({"name":"temp"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let removed = deleted_peer["device_id"].as_str().unwrap();
    http.put(format!("{base}/devices/{removed}/status"))
        .bearer_auth(&token)
        .json(&json!({"status":"deleted"}))
        .send()
        .await?
        .error_for_status()?;
    lab.store.read(|db| {
        for (peer, status) in [(device,"revoked"),(tablet,"revoked"),(removed,"deleted")] {
            db.query_row("SELECT 1 FROM wireguard_peer w JOIN device d ON d.tenant=w.tenant AND d.id=w.device
                JOIN reservation r USING(tenant,device,network)
                LEFT JOIN member m USING(tenant,device,network)
                WHERE w.device=? AND d.status=? AND w.revoked_at IS NOT NULL AND m.device IS NULL", [peer,status], |_| Ok(()))?;
        }
        Ok(())
    })?;
    endpoint(Value::Null).send().await?.error_for_status()?;
    assert!(rotate().send().await?.status().is_client_error());
    lab.store.read(|db| {
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM audit WHERE action LIKE 'wireguard.%' AND object=?",
                [device],
                |r| r.get::<_, u32>(0)
            )?,
            3
        );
        let policy = Policy::load(db, tenant)?.compile(now())?;
        assert!(
            policy.views[&(gw.clone(), lab.network.clone())]
                .wireguard_peers
                .is_empty()
        );
        Ok(())
    })?;
    let backup = lab._dir.path().join("backup.db");
    lab.store.backup(&backup)?;
    let data = fs::read(backup)?;
    for secret in [private.as_bytes(), bytes.as_slice()] {
        assert!(!data.windows(secret.len()).any(|part| part == secret));
    }
    Ok(())
}
