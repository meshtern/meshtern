mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::Result;
use common::Lab;
use meshtern::{
    auth,
    changes::{self, Batch, Mutation},
    identity::Keys,
    policy::Policy,
    store::{id, now},
};
use serde_json::{Value, json};

fn submit(lab: &Lab, changes: Value) -> Result<()> {
    let batch: Batch = serde_json::from_value(json!({"changes":changes}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        &id(),
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    Ok(())
}

#[tokio::test]
async fn linux_subnet_router_keeps_its_device_identity_and_protects_live_routes() -> Result<()> {
    check_subnet_router("linux").await
}

#[tokio::test]
async fn windows_subnet_router_accepts_subnet_and_dns_resources() -> Result<()> {
    check_subnet_router("windows").await
}

async fn check_subnet_router(platform: &str) -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let http = remote.http()?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let key = lab.key(3, "setup")?;
    let gateway = lab
        .profile(&remote, &key, "gateway")?
        .registration
        .device
        .unwrap();
    let client = lab
        .profile(&remote, &key, "laptop")?
        .registration
        .device
        .unwrap();
    let other = lab
        .profile(&remote, &key, "other")?
        .registration
        .device
        .unwrap();
    let inventory = || http.get(format!("{base}/inventory")).bearer_auth(&token);
    let toggle = |enabled| {
        http.put(format!("{base}/devices/{gateway}/posture"))
            .bearer_auth(&token)
            .json(&json!({"subnet_router":enabled}))
    };
    let initial: Value = inventory().send().await?.error_for_status()?.json().await?;
    assert_eq!(initial["devices"][0]["subnet_router"], false);
    assert_eq!(initial["devices"][0]["transports"], json!(["udp", "tcp"]));
    for (os, status) in [("android", "active"), ("windows", "disabled")] {
        lab.store.write(|db| {
            db.execute(
                "UPDATE device SET os=?,status=? WHERE id=?",
                [os, status, &gateway],
            )?;
            Ok(())
        })?;
        let rejected = toggle(true).send().await?;
        assert!(rejected.status().is_client_error());
        assert_eq!(
            rejected.json::<Value>().await?["code"],
            "ACTIVE_LINUX_DEVICE_REQUIRED"
        );
    }
    lab.store.write(|db| {
        db.execute(
            "UPDATE device SET os=?,status='active' WHERE id=?",
            [platform, &gateway],
        )?;
        Ok(())
    })?;
    if platform == "windows" {
        for tag in ["relay", "p2p", "gateway", "exit"] {
            let denied = http
                .put(format!("{base}/devices/{gateway}/posture"))
                .bearer_auth(&token)
                .json(&json!({"tags":[tag]}))
                .send()
                .await?;
            assert_eq!(denied.status(), 400);
            assert_eq!(
                denied.json::<Value>().await?["code"],
                "ACTIVE_LINUX_DEVICE_REQUIRED"
            );
        }
    }
    let resources = json!([
        {"action":"put_resource","resource":{"id":"site","name":"site","network":lab.network,
            "kind":"subnet","backend":"10.50.0.0/24","executors":[gateway]}},
        {"action":"put_resource","resource":{"id":"names","name":"names","network":lab.network,
            "kind":"dns","backend":"10.51.0.1/32","names":["office.example"],"executors":[gateway]}}
    ]);
    let expected = match platform {
        "windows" => "UNSUPPORTED_EXECUTOR_PLATFORM",
        _ => "MISSING_EXECUTOR_CAPABILITY",
    };
    assert!(
        submit(&lab, resources.clone())
            .unwrap_err()
            .to_string()
            .contains(expected)
    );
    toggle(true).send().await?.error_for_status()?;
    let current: Value = inventory().send().await?.error_for_status()?.json().await?;
    assert_eq!(current["satellites"], initial["satellites"]);
    assert_eq!(current["summary"]["devices_total"], 3);
    assert_eq!(current["devices"][0]["subnet_router"], true);
    assert_eq!(current["devices"][0]["tags"], initial["devices"][0]["tags"]);
    assert_eq!(current["devices"][0]["satellite"], false);
    for (kind, id) in [("device", "shell"), ("subnet", "device:reserved")] {
        let mut invalid = resources[0].clone();
        invalid["resource"]["kind"] = json!(kind);
        invalid["resource"]["id"] = json!(id);
        assert!(
            submit(&lab, json!([invalid]))
                .unwrap_err()
                .to_string()
                .contains("INVALID_RESOURCE")
        );
    }
    submit(&lab, resources)?;
    let rule = json!({"id":"allow","network":lab.network,"target":{"kind":"subnet","id":"site"},"subjects":{"devices":[client]},
        "services":[{"protocol":"tcp","port":443}]});
    for (kind, bidirectional) in [("exit", false), ("subnet", true)] {
        let mut rejected = rule.clone();
        rejected["target"]["kind"] = json!(kind);
        rejected["bidirectional"] = json!(bidirectional);
        assert!(
            submit(&lab, json!([{"action":"put_rule","rule":rejected}]))
                .unwrap_err()
                .to_string()
                .contains("INVALID_RULE")
        );
    }
    submit(&lab, json!([{"action":"put_rule","rule":rule}]))?;
    http.put(format!("{base}/settings"))
        .bearer_auth(&token)
        .json(&json!({"max_lease_secs":30}))
        .send()
        .await?
        .error_for_status()?;
    let mut long = rule;
    long["lease_seconds"] = json!(60);
    assert!(
        submit(&lab, json!([{"action":"put_rule","rule":long}]))
            .unwrap_err()
            .to_string()
            .contains("LEASE_TOO_LONG")
    );
    lab.store.read(|db| {
        let compiled = Policy::load(db, &lab.admin.tenant)?.compile(now())?;
        let outgoing = &compiled.views[&(client.clone(), lab.network.clone())].outgoing;
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].grant.peer.device, gateway);
        assert_eq!(outgoing[0].grant.limit.seconds, 30);
        assert_eq!(
            compiled.views[&(gateway.clone(), lab.network.clone())].incoming[0]
                .grant
                .peer
                .device,
            client
        );
        assert!(
            compiled.views[&(other, lab.network.clone())]
                .outgoing
                .is_empty()
        );
        Ok(())
    })?;
    for request in [
        toggle(false),
        http.put(format!("{base}/devices/{gateway}/status"))
            .bearer_auth(&token)
            .json(&json!({"status":"deleted"})),
        http.delete(format!("{base}/networks/{}/members/{gateway}", lab.network))
            .bearer_auth(&token),
    ] {
        let response = request.send().await?;
        assert_eq!(response.status(), 409);
        assert_eq!(
            response.json::<Value>().await?["code"],
            "SUBNET_ROUTER_IN_USE"
        );
    }
    submit(
        &lab,
        json!([{"action":"remove_rule","rule_id":"allow"},{"action":"remove_resource","resource_id":"site"}]),
    )?;
    assert_eq!(toggle(false).send().await?.status(), 409);
    submit(
        &lab,
        json!([{"action":"remove_resource","resource_id":"names"}]),
    )?;
    toggle(false).send().await?.error_for_status()?;
    let final_state: Value = inventory().send().await?.error_for_status()?.json().await?;
    assert_eq!(final_state["devices"][0]["subnet_router"], false);
    assert_eq!(final_state["satellites"], json!([]));
    Ok(())
}

#[tokio::test]
async fn legacy_tags_and_promotion_drive_policy_and_block_referenced_demotion() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let http = remote.http()?;
    let admin = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let key = lab.key(3, "setup")?;
    let device = |name| -> Result<String> {
        Ok(lab
            .profile(&remote, &key, name)?
            .registration
            .device
            .unwrap())
    };
    let gateway = device("gateway")?;
    let relay = device("relay")?;
    let client = device("laptop")?;
    let satellites = format!("{base}/satellites");
    let inventory = || http.get(format!("{base}/inventory")).bearer_auth(&admin);
    for (id, tags) in [
        (&relay, json!(["relay", "tag:rack2", "relay"])),
        (&gateway, json!(["tag:custom"])),
    ] {
        http.put(format!("{base}/devices/{id}/posture"))
            .bearer_auth(&admin)
            .json(&json!({"compliant":false,"tags":tags}))
            .send()
            .await?
            .error_for_status()?;
    }
    let role: Value = http
        .post(format!("{base}/roles"))
        .bearer_auth(&admin)
        .json(&json!({"name":"writer","permissions":["devices:write","satellites:write"]}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let writer = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({"login":"writer","password":id(),"role_id":role["id"]}))?,
    )?;
    let writer = lab
        .store
        .write(|db| auth::issue_session(db, writer, "local", None))?
        .token;
    let initial = inventory()
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(initial["summary"]["satellites_total"], 1);
    assert_eq!(initial["summary"]["devices_total"], 2);
    assert_eq!(initial["summary"]["devices_online"], 0);
    assert_eq!(initial["satellites"][0]["id"], relay);
    assert_eq!(
        initial["satellites"][0]["tags"],
        json!(["relay", "tag:rack2"])
    );
    let many = (0..33).map(|i| format!("tag:t{i}")).collect::<Vec<_>>();
    assert_eq!(
        http.put(format!("{base}/devices/{client}/posture"))
            .bearer_auth(&admin)
            .json(&json!({"tags":many}))
            .send()
            .await?
            .status(),
        400
    );
    for (route, body) in [
        (
            format!("devices/{relay}/posture"),
            json!({"tags":["tag:rack2"]}),
        ),
        (format!("satellites/{relay}"), json!({"capabilities":{}})),
    ] {
        assert_eq!(
            http.put(format!("{base}/{route}"))
                .bearer_auth(&writer)
                .json(&body)
                .send()
                .await?
                .status(),
            403
        );
    }
    http.post(format!("{satellites}/{gateway}/promote"))
        .bearer_auth(&admin)
        .json(&json!({"region":"SG","capabilities":{"p2p":true}}))
        .send()
        .await?
        .error_for_status()?;
    http.put(format!("{satellites}/{gateway}")).bearer_auth(&admin).json(&json!({
        "note":"rack 1","capabilities":{"gateway":true,"exit":true},"transports":["tcp","wss"],"compliant":true
    })).send().await?.error_for_status()?;
    let list = http
        .get(&satellites)
        .bearer_auth(&admin)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(
        list["summary"],
        json!({"total":2,"online":0,"relay":1,"gateway":1,"p2p":0,"exit":1})
    );
    let sat = &list["satellites"][0];
    assert_eq!(sat["tags"], json!(["tag:custom", "gateway", "exit"]));
    assert_eq!(sat["transports"], json!(["tcp", "wss"]));
    assert_eq!(sat["compliant"], true);
    assert_eq!(sat["region"], "SG");
    let current = inventory()
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(current["satellites"], list["satellites"]);
    assert_eq!(current["summary"]["devices_total"], 1);
    assert_eq!(
        current["policy_rev"].as_u64().unwrap(),
        initial["policy_rev"].as_u64().unwrap() + 2
    );
    submit(
        &lab,
        json!([
            {"action":"put_resource","resource":{"id":"site","name":"site","network":lab.network,"kind":"subnet","backend":"10.50.0.0/24","executors":[gateway]}},
            {"action":"put_resource","resource":{"id":"internet","name":"internet","network":lab.network,"kind":"exit","mapped":"0.0.0.0/0","executors":[gateway]}},
            {"action":"put_rule","rule":{"id":"via","network":lab.network,"target":{"kind":"subnet","id":"site"},"subjects":{"devices":[client]},
              "services":[{"protocol":"tcp","port":443}],"via":{"hops":[relay],"max_hops":1,"bytes_per_second":10000,"quota_bytes":100000,"required":true}}}
        ]),
    )?;
    lab.store.read(|db| {
        let compiled = Policy::load(db, &lab.admin.tenant)?.compile(now())?;
        assert!(
            !compiled.views[&(relay.clone(), lab.network.clone())]
                .transit
                .is_empty()
        );
        Ok(())
    })?;
    for (device, tags, caps, code) in [
        (
            &relay,
            json!(["tag:rack2"]),
            json!({}),
            "SATELLITE_RELAY_IN_USE",
        ),
        (
            &gateway,
            json!(["tag:custom", "gateway"]),
            json!({"gateway":true}),
            "SATELLITE_RESOURCE_IN_USE",
        ),
        (
            &gateway,
            json!(["tag:custom", "exit"]),
            json!({"exit":true}),
            "SUBNET_ROUTER_IN_USE",
        ),
    ] {
        for (route, body) in [
            (format!("devices/{device}/posture"), json!({"tags":tags})),
            (format!("satellites/{device}"), json!({"capabilities":caps})),
        ] {
            let reply = http
                .put(format!("{base}/{route}"))
                .bearer_auth(&admin)
                .json(&body)
                .send()
                .await?;
            assert_eq!(reply.status(), 409, "{route}");
            assert_eq!(reply.json::<Value>().await?["code"], code);
        }
    }
    let demote = |id: &str| {
        http.delete(format!("{satellites}/{id}/demote"))
            .bearer_auth(&admin)
    };
    for (id, code) in [
        (&gateway, "SATELLITE_RESOURCE_IN_USE"),
        (&relay, "SATELLITE_RELAY_IN_USE"),
    ] {
        let response = demote(id).send().await?;
        assert_eq!(response.status(), 409);
        assert_eq!(response.json::<Value>().await?["code"], code);
    }
    submit(
        &lab,
        json!([{"action":"remove_rule","rule_id":"via"},{"action":"remove_resource","resource_id":"site"},{"action":"remove_resource","resource_id":"internet"}]),
    )?;
    for d in [&gateway, &relay] {
        assert_eq!(demote(d).send().await?.status(), 204);
    }
    let final_state = inventory()
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(final_state["satellites"], json!([]));
    assert_eq!(final_state["devices"][0]["tags"], json!(["tag:custom"]));
    assert_eq!(final_state["devices"][2]["tags"], json!(["tag:rack2"]));
    Ok(())
}

#[tokio::test]
async fn satellite_ops_deploys_a_single_linux_node_without_account_or_policy_access() -> Result<()>
{
    let lab = Lab::new("100.64.0.0/24")?;
    let remote = lab.start().await?;
    let http = remote.http()?;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let ops = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({"login":"ops","role":"satellite_ops","password":id()}))?,
    )?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, ops, "local", None))?
        .token;
    let post = |path: &str| http.post(format!("{base}/{path}")).bearer_auth(&token);
    let body = json!({"name":"edge","region":"West","network":lab.network,"capabilities":{"relay":true,"p2p":true},
        "transports":["udp"],"server_url":"https://center.example:3001","ttl_secs":120,"create_key":true,
        "listen":"0.0.0.0:32100","advertise":"edge.example:43210"});
    let before = now();
    let result = post("satellites/deploy-plan")
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let key = result["enrollment_key"].as_str().unwrap();
    assert!((before + 120000..=now() + 120000).contains(&result["expires_at"].as_i64().unwrap()));
    assert_eq!(result["ports"]["http"], 3000);
    assert_eq!(result["ports"]["agent"], 32100);
    let control_port = reqwest::Url::parse(&remote.grpc)?.port().unwrap();
    assert_eq!(result["ports"]["grpc"], control_port);
    let compose = result["compose_yaml"].as_str().unwrap();
    assert!(compose.contains(concat!(
        "FROM ghcr.io/meshtern/meshtern:",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(compose.contains("RUN apk add --no-cache iproute2 nftables ca-certificates"));
    for protocol in ["tcp", "udp"] {
        assert!(compose.contains(&format!("32100:32100/{protocol}")));
    }
    for field in ["compose_yaml", "cli_command"] {
        let rendered = result[field].as_str().unwrap();
        for part in [
            key,
            "MESHTERN_ENROLLMENT_KEY",
            "https://center.example:3001",
            &format!("https://center.example:{control_port}"),
            "meshtern enroll",
            "meshtern agent --listen 0.0.0.0:32100 --advertise edge.example:43210",
            "ca.pem",
        ] {
            assert!(rendered.contains(part), "{field} missing {part}");
        }
    }
    assert!(lab.register(key, &Keys::generate()?, "different").is_err());
    let enrolled = lab.register(key, &Keys::generate()?, "edge")?;
    assert_eq!(enrolled.memberships.len(), 1);
    assert_eq!(enrolled.memberships[0].network, lab.network);
    assert!(lab.register(key, &Keys::generate()?, "again").is_err());
    let edge = enrolled.device.unwrap();
    http.put(format!("{base}/satellites/{edge}"))
        .bearer_auth(&token)
        .json(&json!({"note":"changed"}))
        .send()
        .await?
        .error_for_status()?;
    let list = http
        .get(format!("{base}/satellites"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(list["satellites"][0]["region"], "West");
    assert_eq!(list["satellites"][0]["tags"], json!(["relay", "p2p"]));
    assert_eq!(list["satellites"][0]["transports"], json!(["udp"]));
    assert_eq!(list["satellites"][0]["note"], "changed");
    assert_eq!(
        http.put(format!("{base}/accounts/{}", lab.admin.id))
            .bearer_auth(&token)
            .json(&json!({"active":false}))
            .send()
            .await?
            .status(),
        403
    );
    let policy = json!({"changes":[{"action":"put_resource","resource":{"id":"r","name":"service","kind":"subnet","backend":"192.168.1.0/24","network":lab.network,"executors":[edge]}}]});
    assert_eq!(
        post("policy/preview").json(&policy).send().await?.status(),
        403
    );
    assert_eq!(
        post("policy/changes")
            .header("if-match", "1")
            .header("idempotency-key", id())
            .json(&policy)
            .send()
            .await?
            .status(),
        403
    );
    let dry = post("satellites/deploy-plan")
        .json(&json!({"name":"plan","network":lab.network,"create_key":false}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert!(dry["enrollment_key"].is_null() && dry["expires_at"].is_null());
    assert!(
        dry["cli_command"]
            .as_str()
            .unwrap()
            .ends_with("--listen 0.0.0.0:31000")
    );
    for endpoint in [
        "edge:31000;echo bad",
        "edge\nother:31000",
        "$(id):31000",
        "edge:0",
        "edge:65536",
        "0.0.0.0:31000",
    ] {
        let response = post("satellites/deploy-plan")
            .json(&json!({"name":"bad","network":lab.network,"advertise":endpoint}))
            .send()
            .await?;
        assert_eq!(response.status(), 400, "{endpoint}");
        assert_eq!(response.json::<Value>().await?["code"], "INVALID_ENDPOINT");
    }
    Ok(())
}
