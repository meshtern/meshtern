mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::{Context, Result};
use common::Lab;
use meshtern::{
    auth::{self, Actor},
    changes::{self, Mutation},
    client::Remote,
    control::{self, Center},
    identity::Issuer,
    network,
    store::{id, now},
    wire::{
        AgentFrame, PeerSample, Probe, Resume, agent_frame::Event, center_frame::Event as Received,
        control_server::ControlServer,
    },
};
use reqwest::{Client, RequestBuilder};
use rusqlite::params;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{net::TcpListener, sync::mpsc, time::timeout};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

struct Console {
    http: Client,
    base: String,
    token: String,
}

impl Console {
    fn new(lab: &Lab, remote: &Remote, actor: Actor) -> Result<Self> {
        let session = lab
            .store
            .write(|db| auth::issue_session(db, actor, "local", None))?;
        Ok(Self {
            http: remote.http()?,
            base: format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant),
            token: session.token,
        })
    }

    fn post(&self, path: &str, body: Value) -> RequestBuilder {
        self.http
            .post(format!("{}/{path}", self.base))
            .bearer_auth(&self.token)
            .json(&body)
    }

    async fn create_group(&self, group: &str) -> Result<()> {
        self.http
            .put(format!("{}/groups/{group}", self.base))
            .bearer_auth(&self.token)
            .json(&json!({}))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    async fn get(&self, path: &str) -> Result<Value> {
        Ok(self
            .http
            .get(format!("{}/{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn batch(&self, entity: &str, body: Value, status: u16) -> Result<Value> {
        let response = self.post(&format!("{entity}/batch"), body).send().await?;
        let actual = response.status();
        let result: Value = response.json().await?;
        assert_eq!(actual, status, "{entity}: {result}");
        if actual.is_success() {
            assert!(result["operation_id"].is_string());
        }
        Ok(result)
    }
}

#[tokio::test]
async fn membership_status_and_network_deletion_are_atomic_and_audited() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    let key = lab.key(2, "setup")?;
    let ids = ["one", "two"].map(|name| {
        lab.profile(&remote, &key, name)
            .unwrap()
            .registration
            .device
            .unwrap()
    });
    let extra = admin
        .post(
            "networks",
            json!({"name":"extra","pool":{"cidr":"10.2.0.0/24"}}),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let network = extra["id"].as_str().unwrap();
    for invalid in [
        json!([]),
        json!((0..101).map(|i| i.to_string()).collect::<Vec<_>>()),
        json!([ids[0], ids[0]]),
    ] {
        admin
            .batch("devices", json!({"action":"disable","ids":invalid}), 400)
            .await?;
    }
    admin
        .batch("devices", json!({"action":"join_network","ids":ids}), 400)
        .await?;
    for (action, status) in [("disable", "disabled"), ("enable", "active")] {
        admin
            .batch("devices", json!({"action":action,"ids":ids}), 200)
            .await?;
        let inventory = admin.get("inventory").await?;
        assert!(
            inventory["devices"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["status"] == status)
        );
    }
    for action in ["join_network", "leave_network"] {
        admin
            .batch(
                "devices",
                json!({"action":action,"ids":ids,"network":network}),
                200,
            )
            .await?;
        for device in &ids {
            let members = lab
                .store
                .read(|db| network::memberships(db, &lab.admin.tenant, device))?;
            assert_eq!(
                members.iter().any(|m| m.network == network),
                action == "join_network"
            );
        }
    }
    admin
        .batch(
            "networks",
            json!({"action":"delete","ids":[network,lab.network]}),
            409,
        )
        .await?;
    assert_eq!(
        admin.get("inventory").await?["networks"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    admin
        .batch("networks", json!({"action":"delete","ids":[network]}), 200)
        .await?;
    admin
        .batch("devices", json!({"action":"revoke","ids":ids}), 200)
        .await?;
    let inventory = admin.get("inventory").await?;
    assert_eq!(inventory["networks"].as_array().unwrap().len(), 1);
    assert!(
        inventory["devices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["status"] == "revoked" && d["memberships"] == json!([]))
    );
    lab.store.read(|db| {
        let detail: String = db.query_row(
            "SELECT detail_json FROM audit WHERE tenant=? AND actor=? AND action='devices.batch'
             AND object='revoke' AND result='ok' AND source_ip='127.0.0.1'",
            params![lab.admin.tenant, lab.admin.id],
            |row| row.get(0),
        )?;
        assert_eq!(
            serde_json::from_str::<Value>(&detail)?,
            json!({"ids":ids,"action":"revoke"})
        );
        let count: usize = db.query_row(
            "SELECT count(*) FROM audit WHERE tenant=? AND action='networks.batch'",
            [&lab.admin.tenant],
            |row| row.get(0),
        )?;
        assert_eq!(count, 1);
        Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn mixed_scope_and_read_only_batches_cannot_change_any_item() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    let key = lab.key(2, "setup")?;
    let first = lab
        .profile(&remote, &key, "one")?
        .registration
        .device
        .unwrap();
    let second = lab
        .profile(&remote, &key, "two")?
        .registration
        .device
        .unwrap();
    let extra = admin
        .post(
            "networks",
            json!({"name":"private","pool":{"cidr":"10.2.0.0/24"}}),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    admin
        .batch(
            "devices",
            json!({"action":"join_network","ids":[second],"network":extra["id"]}),
            200,
        )
        .await?;
    let role: Value = admin
        .post(
            "roles",
            json!({"name":"Office","permissions":["devices:write","devices:admin","networks:write"],
        "resource_scopes":{"networks":[lab.network]}}),
        )
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    for (login, role_id) in [("scoped", &role["id"]), ("observer", &json!("auditor"))] {
        let actor = auth::add_user(
            &lab.store,
            &lab.admin,
            serde_json::from_value(json!({"login":login,"password":id(),"role_id":role_id}))?,
        )?;
        let user = Console::new(&lab, &remote, actor)?;
        user.batch(
            "devices",
            json!({"action":"disable","ids":[first,second]}),
            403,
        )
        .await?;
        user.batch(
            "networks",
            json!({"action":"delete","ids":[extra["id"]]}),
            403,
        )
        .await?;
    }
    let inventory = admin.get("inventory").await?;
    assert!(
        inventory["devices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["status"] == "active")
    );
    Ok(())
}

#[tokio::test]
async fn deleting_an_empty_network_requires_global_network_admin() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    admin.create_group("eng").await?;
    let delete = json!({"action":"delete","ids":[lab.network]});
    for (login, permission, groups) in [
        ("scoped_writer", "networks:write", vec!["eng"]),
        ("writer", "networks:write", vec![]),
        ("scoped_admin", "networks:admin", vec!["eng"]),
    ] {
        let role = admin
            .post(
                "roles",
                json!({
                    "name":login, "permissions":[permission], "resource_scopes":{"groups":groups}
                }),
            )
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let actor = auth::add_user(
            &lab.store,
            &lab.admin,
            serde_json::from_value(json!({"login":login,"role_id":role["id"],"password":id()}))?,
        )?;
        let response = Console::new(&lab, &remote, actor)?
            .batch("networks", delete.clone(), 403)
            .await?;
        assert_eq!(response["code"], "DENIED");
    }
    admin.batch("networks", delete, 200).await?;
    Ok(())
}

#[tokio::test]
async fn network_references_block_deletion_and_preserve_account_and_role_edits() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    let create = |name: &str, octet: u8| {
        let input = serde_json::from_value(
            json!({"name":name,"pool":{"cidr":format!("10.{octet}.0.0/24")}}),
        )?;
        lab.store
            .change(|db| network::create(db, &lab.admin, input))
    };
    let role_net = create("role", 2)?;
    let account_net = create("account", 3)?;
    let group_net = create("group", 4)?;
    let token_net = create("profile", 5)?;
    let support_net = create("support", 6)?;
    let rule_net = create("source", 7)?;
    let role = admin
        .post(
            "roles",
            json!({
                "name":"Reader", "permissions":["networks:read"],
                "resource_scopes":{"networks":[role_net]}
            }),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let member = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"reader","password":id(),"role":"member","resource_scopes":{"networks":[account_net]}
        }))?,
    )?;
    let manager = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"manager","password":id(),"role":"group_admin","scope":[group_net]
        }))?,
    )?;
    admin
        .post(
            "token-profiles",
            json!({
                "name":"API", "permissions":["networks:read"],
                "resource_scopes":{"networks":[token_net]}, "max_ttl_secs":600
            }),
        )
        .send()
        .await?
        .error_for_status()?;
    let grant = admin
        .post(
            "delegations",
            json!({"operator":lab.ca.operator_hash,"scopes":[support_net],"expires":now()+60000}),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let server = lab.profile(&remote, &lab.key(1, "setup")?, "server")?;
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"access","target":{"kind":"device","device_id":server.registration.device,"network":lab.network,"name":"app"},"network":rule_net,
            "subjects":{},"services":[{"protocol":"tcp","port":443}]}}
    ]}))?;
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
    for network in [
        &role_net,
        &account_net,
        &group_net,
        &token_net,
        &support_net,
        &rule_net,
    ] {
        let blocked = admin
            .batch("networks", json!({"action":"delete","ids":[network]}), 409)
            .await?;
        assert_eq!(blocked["code"], "NETWORK_IN_USE");
    }
    admin
        .batch(
            "accounts",
            json!({"action":"disable","ids":[member.id,manager.id]}),
            200,
        )
        .await?;
    admin
        .http
        .put(format!(
            "{}/roles/{}",
            admin.base,
            role["id"].as_str().unwrap()
        ))
        .bearer_auth(&admin.token)
        .json(&json!({"description":"Updated"}))
        .send()
        .await?
        .error_for_status()?;
    admin
        .http
        .delete(format!(
            "{}/delegations/{}",
            admin.base,
            grant["id"].as_str().unwrap()
        ))
        .bearer_auth(&admin.token)
        .send()
        .await?
        .error_for_status()?;
    admin
        .batch(
            "networks",
            json!({"action":"delete","ids":[support_net]}),
            200,
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn referenced_resources_block_the_whole_batch() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    let key = lab.key(2, "setup")?;
    let resource = |name: &str| -> Result<Value> {
        let device = lab
            .profile(&remote, &key, name)?
            .registration
            .device
            .unwrap();
        lab.store.change(|db| {
            db.execute(
                "UPDATE device SET subnet_router=1 WHERE tenant=? AND id=?",
                params![lab.admin.tenant, device],
            )?;
            Ok(())
        })?;
        Ok(
            json!({"action":"put_resource","resource":{"id":name,"name":name,"kind":"subnet","backend":"192.168.12.0/24",
            "network":lab.network,"executors":[device]}}),
        )
    };
    let batch = serde_json::from_value(json!({"changes":[resource("free")?,resource("used")?,
        {"action":"put_rule","rule":{"id":"allow","target":{"kind":"subnet","id":"used"},"network":lab.network,
        "subjects":{"users":[lab.admin.id]},"services":[{"protocol":"tcp","port":443}]}}]}))?;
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
    admin.create_group("staff").await?;
    let role: Value = admin.post("roles", json!({
        "name":"Staff", "permissions":["resources:write","resources:deploy","resources:admin"],
        "resource_scopes":{"groups":["staff"]}
    })).send().await?.error_for_status()?.json().await?;
    let scoped = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({"login":"staff","password":id(),"role_id":role["id"]}))?,
    )?;
    Console::new(&lab, &remote, scoped)?
        .batch("resources", json!({"action":"delete","ids":["free"]}), 403)
        .await?;
    let denied = admin
        .batch(
            "resources",
            json!({"action":"delete","ids":["free","used"]}),
            409,
        )
        .await?;
    assert_eq!(denied["code"], "RESOURCE_IN_USE");
    let before = admin.get("inventory").await?;
    let free = before["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "free")
        .unwrap();
    admin
        .batch("resources", json!({"action":"delete","ids":["free"]}), 200)
        .await?;
    let events = admin.get("audit?action=resources.batch").await?;
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["detail"]["before"]["resources"]["free"], *free);
    assert_eq!(
        events[0]["detail"]["after"]["resources"],
        json!({"free":null})
    );
    assert_eq!(events[0]["detail"]["ids"], json!(["free"]));
    let inventory = admin.get("inventory").await?;
    assert_eq!(inventory["resources"].as_array().unwrap().len(), 1);
    assert_eq!(inventory["resources"][0]["id"], "used");
    Ok(())
}

#[tokio::test]
async fn account_batches_preserve_the_last_admin_and_prevent_self_disable() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    let remote = lab.start().await?;
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    let disable_self = json!({"action":"disable","ids":[lab.admin.id]});
    admin.batch("accounts", disable_self.clone(), 403).await?;
    let other = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({"login":"backup","password":id(),"role":"admin"}))?,
    )?;
    admin.batch("accounts", disable_self, 403).await?;
    let member = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({"login":"user","password":id(),"role":"member"}))?,
    )?;
    let ids = [other.id, member.id];
    admin.create_group("staff").await?;
    admin
        .batch("accounts", json!({"action":"set_groups","ids":ids}), 400)
        .await?;
    admin
        .batch(
            "accounts",
            json!({"action":"set_groups","ids":ids,"groups":["staff"]}),
            200,
        )
        .await?;
    for (action, active) in [("disable", 1), ("enable", 3)] {
        admin
            .batch("accounts", json!({"action":action,"ids":ids}), 200)
            .await?;
        let inventory = admin.get("inventory").await?;
        let users = inventory["accounts"].as_array().unwrap();
        assert_eq!(users.iter().filter(|u| u["active"] == 1).count(), active);
        assert!(
            users
                .iter()
                .filter(|u| u["id"] != lab.admin.id)
                .all(|u| u["groups"] == json!(["staff"]))
        );
    }
    Ok(())
}

#[tokio::test]
async fn fleet_counts_relay_traffic_once_across_two_endpoints_and_a_satellite() -> Result<()> {
    let lab = Lab::new("10.1.0.0/24")?;
    control::configure_tls();
    let home = lab._dir.path();
    let center = Center::new(lab.store.clone(), Issuer::load(home)?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let api = TcpListener::bind("127.0.0.1:0").await?;
    let remote = Remote {
        https: format!("https://localhost:{}", api.local_addr()?.port()),
        grpc: format!("https://localhost:{}", listener.local_addr()?.port()),
        ca: std::fs::read_to_string(home.join("ca.pem"))?,
    };
    // Drive the sampling clock explicitly instead of waiting for the five-minute timer.
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            std::fs::read(home.join("server.pem"))?,
            std::fs::read(home.join("server.key"))?,
        ))
        .client_ca_root(Certificate::from_pem(&remote.ca));
    tokio::spawn(
        Server::builder()
            .tls_config(tls)?
            .add_service(ControlServer::new(center.clone()))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    tokio::spawn(meshtern::api::listen(
        center.clone(),
        home.into(),
        api,
        None,
        false,
    ));
    let admin = Console::new(&lab, &remote, lab.admin.clone())?;
    let edge = lab.profile(&remote, &lab.key(1, "setup")?, "edge")?;
    let device = edge.registration.device.as_deref().unwrap();
    admin
        .post(
            &format!("satellites/{device}/promote"),
            json!({"capabilities":{"relay":true}}),
        )
        .send()
        .await?
        .error_for_status()?;
    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET rx_bps=700,tx_bps=900 WHERE tenant=? AND id=?",
            params![lab.admin.tenant, device],
        )?;
        Ok(())
    })?;
    let key = lab.key(2, "setup")?;
    let sender = lab.profile(&remote, &key, "sender")?;
    let receiver = lab.profile(&remote, &key, "receiver")?;
    let mut streams = Vec::new();
    for profile in [&edge, &sender, &receiver] {
        let (tx, input) = mpsc::channel(8);
        let mut rx = profile
            .channel()
            .await?
            .sync(ReceiverStream::new(input))
            .await?
            .into_inner();
        let mut scope = rx.message().await?.context("welcome")?.scope.unwrap();
        scope.network_id = lab.network.clone();
        let frame = move |event| AgentFrame {
            scope: Some(scope.clone()),
            event: Some(event),
        };
        tx.send(frame(Event::Resume(Resume::default()))).await?;
        let Some(Received::Update(view)) = rx.message().await?.context("view")?.event else {
            anyhow::bail!("missing update");
        };
        streams.push((tx, rx, frame, view.view_seq));
    }
    for (nonce, received, sent, rx_delta, tx_delta) in [
        (1, 100, 200, 0.0, 0.0),
        (2, 1100, 2200, 1000.0, 2000.0),
        (3, 5, 4, 0.0, 0.0),
    ] {
        let counters = [(received, sent), (0, received), (sent, 0)];
        for ((tx, rx, frame, seq), (rx_bytes, tx_bytes)) in streams.iter_mut().zip(counters) {
            tx.send(frame(Event::Probe(Probe {
                nonce: vec![nonce; 16],
                last_applied_seq: *seq,
                telemetry: Some(PeerSample {
                    relay_rx_bytes: rx_bytes,
                    relay_tx_bytes: tx_bytes,
                    qos_throttled: 7,
                    ..Default::default()
                }),
                ..Default::default()
            })))
            .await?;
            let ack = timeout(Duration::from_secs(3), rx.message())
                .await??
                .context("confirmation")?;
            assert!(matches!(ack.event, Some(Received::Confirmation(_))));
        }
        if nonce == 1 {
            center.record_telemetry()?;
            tokio::time::sleep(Duration::from_millis(2)).await;
            continue;
        }
        for range in ["24h", "7d", "30d"] {
            let data = admin.get(&format!("telemetry?range={range}")).await?;
            assert_eq!(data["fleet"][1]["online_devices"], 2);
            assert_eq!(data["fleet"][1]["online_satellites"], 1);
            let start = data["fleet"][0]["ts_ms"].as_i64().unwrap();
            let end = data["fleet"][1]["ts_ms"].as_i64().unwrap();
            let seconds = (end - start) as f64 / 1000.0;
            for series in [&data["fleet"], &data["satellites"][device]] {
                for (key, delta) in [("relay_rx_bps", rx_delta), ("relay_tx_bps", tx_delta)] {
                    let rate = series[1][key].as_f64().unwrap();
                    assert!((rate * seconds - delta).abs() < 0.001);
                }
            }
        }
    }
    let inventory = admin.get("inventory").await?;
    for key in ["devices", "satellites"] {
        let item = inventory[key]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == device)
            .unwrap();
        assert_eq!(item["rx_bps"], 700);
        assert_eq!(item["tx_bps"], 900);
        assert_eq!(item["relay_rx_bytes"], 5);
        assert_eq!(item["relay_tx_bytes"], 4);
        assert_eq!(item["qos_throttled"], 7);
    }
    Ok(())
}
