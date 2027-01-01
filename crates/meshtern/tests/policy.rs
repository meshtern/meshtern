mod common;
#[path = "common/rpc.rs"]
mod rpc;
use anyhow::Result;
use common::Lab;
use meshtern::{
    auth::{self, Actor, Role},
    changes::{self, Batch, Mutation},
    enroll::{self, KeyInput},
    identity::Keys,
    network,
    policy::{BandwidthLimit, Policy, Rule},
    store::{id, now},
};
use rusqlite::params;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::timeout;

fn member(lab: &Lab, login: &str, groups: &[&str]) -> Result<(Actor, String)> {
    let actor = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "role":"member","login":login,"password":id(),"groups":groups
        }))?,
    )?;
    let key = lab.store.change(|db| {
        enroll::issue_key(
            db,
            &lab.admin,
            &KeyInput {
                owner: actor.id.clone(),
                uses: 1,
                expires: Some(now() + 10000),
                kind: "one_time".into(),
                manual: false,
                networks: [lab.network.clone()].into(),
            },
        )
    })?;
    let device = lab
        .register(&key, &Keys::generate()?, login)?
        .device
        .unwrap();
    Ok((actor, device))
}

#[test]
fn bandwidth_inherits_each_direction_unless_the_device_overrides_it() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let tenant = &lab.admin.tenant;
    lab.store.change(|db| {
        for (name, policy) in [
            ("staff", json!({"rx_bps":4096,"tx_bps":8192})),
            ("team", json!({"rx_bps":8192,"tx_bps":2048})),
            ("other", json!({})),
        ] {
            db.execute(
                "INSERT INTO group_policy VALUES(?,?,?)",
                params![tenant, name, policy.to_string()],
            )?;
        }
        Ok(())
    })?;
    let (_, device) = member(&lab, "member", &["team", "staff", "other"])?;
    let bandwidth = || {
        lab.store.read(|db| {
            Ok(Policy::load(db, tenant)?.compile(now())?.views
                [&(device.clone(), lab.network.clone())]
                .bandwidth)
        })
    };
    assert_eq!(
        bandwidth()?,
        BandwidthLimit {
            rx_bps: Some(4096),
            tx_bps: Some(2048)
        }
    );
    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET rx_bps=16384 WHERE tenant=? AND id=?",
            params![tenant, device],
        )?;
        Ok(())
    })?;
    assert_eq!(
        bandwidth()?,
        BandwidthLimit {
            rx_bps: Some(16384),
            tx_bps: Some(2048)
        }
    );
    Ok(())
}

#[tokio::test]
async fn group_bandwidth_change_tracks_only_affected_members() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let session = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?;
    let http = remote.http()?;
    let path = format!(
        "{}/api/v1/tenants/{}/groups/team",
        remote.https, lab.admin.tenant
    );
    let update = |body: Value| http.put(&path).bearer_auth(&session.token).json(&body);
    update(json!({})).send().await?.error_for_status()?;
    let (_, first) = member(&lab, "first", &["team"])?;
    let (_, second) = member(&lab, "second", &["team"])?;
    member(&lab, "other", &[])?;
    let progress: Value = update(json!({"rx_bps":4096}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let targets = progress["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    for device in [first, second] {
        assert!(targets.iter().any(|target| {
            target["device_id"] == device && target["network_id"] == lab.network
        }));
    }
    Ok(())
}

#[tokio::test]
async fn bandwidth_edits_reach_the_same_signed_stream_and_track_delivery() -> Result<()> {
    use meshtern::{
        control::Snapshot,
        wire::{AgentFrame, Scope, agent_frame::Event, center_frame::Event as Received},
    };
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "setup")?, "edge")?;
    let device = profile.registration.device.as_ref().unwrap();
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let http = remote.http()?;
    let put = |path: &str, body: Value| {
        http.put(format!("{base}/{path}"))
            .bearer_auth(&token)
            .json(&body)
    };
    let posture = format!("devices/{device}/posture");
    let satellite = format!("satellites/{device}");
    let mut client = profile.channel().await?;
    let (tx, input) = tokio::sync::mpsc::channel(8);
    let mut stream = client
        .sync(tokio_stream::wrappers::ReceiverStream::new(input))
        .await?
        .into_inner();
    let welcome = timeout(Duration::from_secs(4), stream.message())
        .await??
        .unwrap();
    let scope = Scope {
        network_id: lab.network.clone(),
        ..welcome.scope.unwrap()
    };
    tx.send(AgentFrame {
        scope: Some(scope.clone()),
        event: Some(Event::Resume(Default::default())),
    })
    .await?;
    let mut next = async || -> Result<Snapshot> {
        let frame = timeout(Duration::from_secs(4), stream.message())
            .await??
            .unwrap();
        let Some(Received::Update(update)) = frame.event else {
            anyhow::bail!("expected a signed policy update")
        };
        Snapshot::verify(&update, &scope, &profile.registration.verify_key)
    };
    let initial = next().await?;
    assert!(initial.view.bandwidth.is_empty());
    for rate in [0, 500, 10_000_000_001u64] {
        let response = put(&posture, json!({"rx_bps":rate})).send().await?;
        assert_eq!(response.status(), 400);
    }
    assert_eq!(
        put("groups/team", json!({"tx_bps":500}))
            .send()
            .await?
            .status(),
        400
    );
    let progress: Value = put(&posture, json!({"rx_bps":1024,"tx_bps":10_000_000_000u64}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let limited = next().await?;
    assert_eq!(limited.rev, initial.rev + 1);
    assert_eq!(limited.view.bandwidth.rx_bps, Some(1024));
    assert_eq!(limited.view.bandwidth.tx_bps, Some(10_000_000_000));
    assert_eq!(progress["targets"][0]["device_id"], *device);
    assert_eq!(progress["operation_id"], limited.operations[0]);
    put(&posture, json!({"tags":["relay"],"rx_bps":null}))
        .send()
        .await?
        .error_for_status()?;
    let cleared = next().await?;
    assert_eq!(cleared.view.bandwidth.rx_bps, None);
    assert_eq!(cleared.view.bandwidth.tx_bps, Some(10_000_000_000));
    assert_eq!(
        put(&satellite, json!({"tx_bps":0})).send().await?.status(),
        400
    );
    let edit: Value = put(&satellite, json!({"tx_bps":null,"rx_bps":4096}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let updated = next().await?;
    assert_eq!(updated.rev, cleared.rev + 1);
    assert!(
        updated
            .operations
            .iter()
            .any(|id| edit["operation_id"] == *id)
    );
    assert_eq!(updated.view.bandwidth.rx_bps, Some(4096));
    assert_eq!(updated.view.bandwidth.tx_bps, None);
    let list: Value = http
        .get(format!("{base}/satellites"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(list["satellites"][0]["rx_bps"], 4096);
    assert_eq!(list["satellites"][0]["tx_bps"], Value::Null);
    Ok(())
}

#[test]
fn p2p_satellite_requires_udp_to_serve_stun() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let device = lab
        .register(&lab.key(1, "setup")?, &Keys::generate()?, "satellite")?
        .device
        .unwrap();
    lab.store.change(|db| {
        db.execute(
            r#"UPDATE device SET tags='["p2p"]',transports='["tcp"]' WHERE tenant=? AND id=?"#,
            params![lab.admin.tenant, device],
        )?;
        let compiled = Policy::load(db, &lab.admin.tenant)?.compile(now())?;
        assert!(!compiled.views[&(device, lab.network.clone())].p2p_stun_enabled);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn lin_and_zhou_only_receive_permitted_cross_network_services() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let t = &lab.admin.tenant;
    let site = lab.store.change(|db| {
        for name in ["engineering", "staff", "contractor", "ops"] {
            db.execute(
                "INSERT INTO group_policy VALUES (?,?,'{}')",
                params![t, name],
            )?;
        }
        network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({"name":"branches","pool":{"cidr":"100.65.0.0/24"}}))?,
        )
    })?;
    let (_, lin) = member(&lab, "lin", &["engineering", "staff"])?;
    let (_, zhou) = member(&lab, "zhou", &["engineering", "contractor"])?;
    let key = lab.key(3, "setup")?;
    let mut gateways = Vec::new();
    for name in ["beijing", "backup", "shanghai"] {
        let device = lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap();
        lab.store.change(|db| {
            network::join(db, t, &site, &device, None)?;
            db.execute(
                "UPDATE device SET tags='[\"gateway\"]' WHERE tenant=? AND id=?",
                params![t, device],
            )?;
            Ok(())
        })?;
        gateways.push(device);
    }
    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET compliant=1 WHERE tenant=? AND id IN (?,?)",
            params![t, lin, zhou],
        )?;
        Ok(())
    })?;
    let at = now();
    let resource = |name: &str, group: &[String], mapped: &str| {
        json!({"action":"put_resource","resource":{
            "id":name,"name":name,"kind":"subnet","network":site,"executors":group,
            "mapped":mapped,"backend":"192.168.1.10/32","names":[format!("nas.{name}.example")]
        }})
    };
    let permit = |id: &str, target: &str, groups: &[&str], port: u16| {
        json!({"action":"put_rule","rule":{
            "id":id,"network":lab.network,"target":{"kind":"subnet","id":target},
            "subjects":{"all_groups":groups,"compliant":true,"minimum_version":env!("CARGO_PKG_VERSION"),"systems":["linux"]},
            "services":[{"protocol":"tcp","port":port}],"expires":at+6_000
        }})
    };
    let batch: Batch = serde_json::from_value(json!({"changes":[
        resource("bj",&gateways[..2],"10.201.1.10/32"), resource("sh",&gateways[2..],"10.201.2.10/32"),
        permit("web","bj",&["engineering"],443),permit("second","bj",&["staff"],443),
        permit("ssh","bj",&["staff","engineering"],22),permit("ops","sh",&["ops"],443)
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    assert_eq!(preview.gained.len(), 3);
    assert_eq!(preview.required_executors, 2);
    let result = changes::submit(
        &lab.store,
        &lab.admin,
        "apply",
        Mutation::Policy(batch, preview.base_policy_rev),
        at,
    )?;
    assert_eq!(result.state, "pending");
    let p = lab.store.read(|db| Policy::load(db, t))?;
    let current = p.compile(at)?;
    let lin_view = &current.views[&(lin.clone(), lab.network.clone())];
    let zhou_view = &current.views[&(zhou.clone(), lab.network.clone())];
    assert!(lin_view.incoming.is_empty());
    assert!(
        lin_view
            .outgoing
            .iter()
            .any(|v| v.grant.services.iter().any(|s| s.port == 22))
    );
    assert!(
        zhou_view
            .outgoing
            .iter()
            .all(|v| v.grant.services.iter().all(|s| s.port == 443))
    );
    for v in [lin_view, zhou_view] {
        let rendered = serde_json::to_string(v)?;
        assert!(!rendered.contains("192.168."));
        assert!(!rendered.contains(&gateways[2]));
        assert!(!rendered.contains("sh.example"));
    }
    assert_eq!(
        current
            .reasons
            .values()
            .filter(|entries| entries.len() == 2)
            .count(),
        1
    );
    assert!(p.compile(at + 6_000)?.reasons.is_empty());
    let remove = || -> Batch {
        serde_json::from_value(json!({"changes":[
            {"action":"remove_rule","rule_id":"ssh"},{"action":"remove_rule","rule_id":"web"}
        ]}))
        .unwrap()
    };
    let diff = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &remove()))?;
    assert_eq!((diff.lost.len(), diff.retained.len()), (2, 1));
    assert!(
        changes::submit(
            &lab.store,
            &lab.admin,
            "old",
            Mutation::Policy(remove(), preview.base_policy_rev),
            at
        )
        .is_err()
    );
    let change = || {
        changes::submit(
            &lab.store,
            &lab.admin,
            "remove",
            Mutation::Policy(remove(), p.rev),
            at,
        )
    };
    let first = change()?;
    assert_eq!(change()?.operation_id, first.operation_id);
    assert_eq!(first.required_executors, 2);
    assert_eq!(first.applied_executors, 0);
    assert!(first.targets.iter().all(|d| d.network_id == site));
    Ok(())
}

#[test]
fn mapped_ipv6_prefix_cannot_cover_the_local_virtual_address() -> Result<()> {
    let lab = Lab::new("100.70.0.0/24")?;
    let key = lab.key(2, "setup")?;
    let source = lab.register(&key, &Keys::generate()?, "source")?;
    let gateway = lab.register(&key, &Keys::generate()?, "gateway")?;
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_resource","resource":{
            "id":"site","name":"site","network":lab.network,"kind":"subnet",
            "executors":[gateway.device],"mapped":"fd77:4d54::/96","backend":"2001:db8::/96"
        }},
        {"action":"put_rule","rule":{
            "id":"access","network":lab.network,"target":{"kind":"subnet","id":"site"},"subjects":{"devices":[source.device]},
            "services":[{"protocol":"tcp","port":443}]
        }}
    ]}))?;
    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET tags='[\"gateway\"]' WHERE id=?",
            [&gateway.device],
        )?;
        Ok(())
    })?;
    let fault = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))
        .err()
        .unwrap();
    assert_eq!(fault.1, "LOCAL_ADDRESS_CONFLICT");
    Ok(())
}

#[test]
fn router_services_require_explicit_devices_and_exact_critical_services() -> Result<()> {
    let base = json!({
        "id":"manage", "network":"office", "grade":"critical",
        "subjects":{"devices":["phone"]},
        "target":{"kind":"device","device_id":"openwrt","network":"office","router_access":"virtual_and_lan"},
        "services":[{"protocol":"tcp","port":80},{"protocol":"tcp","port":443},{"protocol":"icmp","port":8},
            {"protocol":"tcp","port":22},{"protocol":"udp","port":443},{"protocol":"udp","port":65535}]
    });
    serde_json::from_value::<Rule>(base.clone())?.validate()?;
    for (path, value) in [
        ("/subjects", json!({})),
        ("/subjects", json!({"devices":["openwrt"]})),
        (
            "/subjects",
            json!({"devices":["phone"],"tags":["employee"]}),
        ),
        ("/grade", json!("ordinary")),
        ("/services", json!([{"protocol":"tcp","port":0}])),
        (
            "/services",
            json!(
                (1..=65)
                    .map(|port| json!({"protocol":"tcp","port":port}))
                    .collect::<Vec<_>>()
            ),
        ),
        (
            "/services",
            json!([{"protocol":"tcp","port":80,"last":443}]),
        ),
        ("/services", json!([{"protocol":"icmp","port":0}])),
        ("/services", json!([{"protocol":"udp","port":1,"last":2}])),
        ("/target/network", json!("guest")),
        ("/target", json!({"kind":"mesh","router_access":"virtual"})),
        ("/target/router_access", json!("lan")),
        ("/target/router_access", Value::Null),
    ] {
        let mut input = base.clone();
        *input.pointer_mut(path).unwrap() = value;
        assert!(
            !serde_json::from_value::<Rule>(input.clone()).is_ok_and(|r| r.validate().is_ok()),
            "{input}"
        );
    }
    for (key, value) in [
        ("grace_seconds", json!(1)),
        ("lease_seconds", json!(11)),
        ("bidirectional", json!(true)),
        ("host", json!("192.168.5.202")),
        (
            "via",
            json!({"hops":["relay"],"max_hops":1,"bytes_per_second":4096,"quota_bytes":8192}),
        ),
    ] {
        let mut input = base.clone();
        input[key] = value;
        assert!(
            serde_json::from_value::<Rule>(input)?.validate().is_err(),
            "{key}"
        );
    }
    let mut mapped = base;
    mapped["target"]["mapped"] = json!("192.168.5.202/32");
    assert!(serde_json::from_value::<Rule>(mapped)?.validate().is_err());
    Ok(())
}

#[test]
fn rules_without_via_prefer_an_addressable_relay_and_keep_direct_access() -> Result<()> {
    let lab = Lab::new("100.70.0.0/24")?;
    let key = lab.key(11, "setup")?;
    let register = |name: &str| -> Result<String> {
        Ok(lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap())
    };
    let source = register("source")?;
    let target = register("target")?;
    let mut relays = [register("relay-a")?, register("relay-b")?];
    relays.sort();
    let [first, second] = relays;
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"allow","network":lab.network,"target":{"kind":"device","device_id":target,"network":lab.network,"name":"service"},
            "subjects":{"devices":[source]},"services":[{"protocol":"tcp","port":443}]}}
    ]}))?;
    let rev = lab.store.change(|db| {
        db.execute(
            "UPDATE device SET tags='[\"relay\"]' WHERE id IN (?,?)",
            [&source, &target],
        )?;
        Ok(Policy::load(db, &lab.admin.tenant)?.rev)
    })?;
    changes::submit(
        &lab.store,
        &lab.admin,
        "allow",
        Mutation::Policy(batch, rev),
        now(),
    )?;
    let compile = || {
        lab.store
            .read(|db| Policy::load(db, &lab.admin.tenant)?.compile(now()))
    };
    let view = |device: &str| (device.to_owned(), lab.network.clone());
    assert!(
        compile()?.views[&view(&source)].outgoing[0]
            .grant
            .path
            .is_none()
    );

    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET tags='[\"relay\"]' WHERE id IN (?,?)",
            [&first, &second],
        )?;
        db.execute(
            "UPDATE device SET endpoint='192.0.2.1:443' WHERE id=?",
            [&second],
        )?;
        Ok(())
    })?;
    let compiled = compile()?;
    let outgoing = &compiled.views[&view(&source)].outgoing[0].grant;
    let incoming = &compiled.views[&view(&target)].incoming[0].grant;
    let path = outgoing.path.as_ref().unwrap();
    assert!(!path.required);
    assert_eq!(path.adjacent.device, second);
    assert_eq!(incoming.path, outgoing.path);
    assert_eq!(outgoing.candidates.len(), 1);
    let backup = &outgoing.candidates[0];
    assert_eq!(backup.adjacent.device, first);
    assert_ne!(backup.route, path.route);
    assert_eq!(incoming.candidates[0].route, backup.route);
    assert_eq!(compiled.views[&view(&first)].transit[0].route, backup.route);
    assert_eq!(compiled.views[&view(&source)].neighbors().count(), 3);
    let transit = &compiled.views[&view(&second)].transit;
    assert_eq!(transit.len(), 1);
    assert_eq!(transit[0].route, path.route);
    assert_eq!(transit[0].previous, incoming.peer);
    assert_eq!(transit[0].next, outgoing.peer);
    assert_eq!(transit[0].limit, outgoing.limit);
    assert_eq!(transit[0].bytes_per_second, 100 * 1024 * 1024);
    assert_eq!(transit[0].quota_bytes, 10 * 1024 * 1024 * 1024);

    for (rx, tx, expected) in [
        (None, Some(8192), 8192),
        (Some(4096), Some(8192), 4096),
        (Some(10_000_000_000u64), None, 100 * 1024 * 1024),
    ] {
        lab.store.change(|db| {
            db.execute(
                "UPDATE device SET rx_bps=?,tx_bps=? WHERE tenant=? AND id=?",
                params![rx, tx, lab.admin.tenant, second],
            )?;
            Ok(())
        })?;
        let capped = compile()?;
        let route = &capped.views[&view(&second)].transit[0];
        assert_eq!(route.bytes_per_second, expected);
        assert_eq!(route.route, path.route);
    }

    lab.store.change(|db| {
        db.execute("UPDATE device SET endpoint=NULL WHERE id=?", [&second])?;
        Ok(())
    })?;
    let tied = compile()?;
    assert_eq!(tied.views[&view(&first)].transit.len(), 1);
    assert_eq!(tied.views[&view(&second)].transit[0].route, path.route);
    assert_eq!(
        tied.views[&view(&source)].outgoing[0]
            .grant
            .path
            .as_ref()
            .unwrap()
            .adjacent
            .device,
        first
    );
    let mut eligible = vec![first, second];
    for i in 0..7 {
        eligible.push(register(&format!("extra-{i}"))?);
    }
    eligible.sort();
    lab.store.change(|db| {
        db.execute(r#"UPDATE device SET tags='["relay"]'"#, [])?;
        Ok(())
    })?;
    let capped = compile()?;
    let routes = capped.views[&view(&source)].outgoing[0]
        .grant
        .relay_paths()
        .map(|p| p.adjacent.device.clone())
        .collect::<Vec<_>>();
    assert_eq!(routes, eligible[..8]);
    assert_eq!(
        capped
            .views
            .values()
            .map(|v| v.transit.len())
            .sum::<usize>(),
        8
    );
    Ok(())
}

#[test]
fn scheduled_conflicts_withdraw_only_ambiguous_grants_and_can_be_repaired() -> Result<()> {
    let lab = Lab::new("100.70.0.0/24")?;
    let t = &lab.admin.tenant;
    let key = lab.key(5, "setup")?;
    let register = |name: &str| -> Result<String> {
        Ok(lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap())
    };
    let source = register("source")?;
    let target = register("target")?;
    let second = register("second")?;
    let third = register("third")?;
    let relay = register("relay")?;
    let rev = lab.store.change(|db| {
        db.execute("UPDATE device SET tags='[\"relay\"]' WHERE id=?", [&relay])?;
        Ok(Policy::load(db, t)?.rev)
    })?;
    let permit = |id: &str, device: &str, mapped: &str, start: i64| {
        json!({"action":"put_rule","rule":{
            "id":id,"network":lab.network,"target":{"kind":"device","network":lab.network,"device_id":device,"mapped":mapped},"starts":start,"subjects":{"devices":[source]},
            "services":[{"protocol":"tcp","port":443}],
            "via":{"hops":[relay],"max_hops":1,"bytes_per_second":1000,"quota_bytes":3000}
        }})
    };
    let at = now();
    let batch = |start| -> Batch {
        serde_json::from_value(json!({"changes":[
            permit("first",&target,"10.220.0.1/32",at-100), permit("second",&second,"10.220.0.1/32",start),
            permit("third",&third,"10.220.0.2/32",at-100)
        ]}))
        .unwrap()
    };
    let err = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch(at)))
        .err()
        .unwrap();
    assert_eq!(err.1, "AMBIGUOUS_DESTINATION");
    changes::submit(
        &lab.store,
        &lab.admin,
        "stage",
        Mutation::Policy(batch(at), rev),
        at - 1,
    )?;
    let p = lab.store.read(|db| Policy::load(db, t))?;
    let before = p.compile(at - 1)?;
    assert_eq!(before.transition, Some(at));
    assert_eq!(before.reasons.len(), 2);
    let during = p.compile(at)?;
    assert_eq!(during.reasons.len(), 1);
    assert_eq!(
        during.views[&(source, lab.network.clone())].outgoing[0]
            .grant
            .resource,
        format!("device:{}:{third}", lab.network)
    );
    assert!(
        during.views[&(target, lab.network.clone())]
            .incoming
            .is_empty()
    );
    assert!(
        during.views[&(second, lab.network.clone())]
            .incoming
            .is_empty()
    );
    assert_eq!(
        during.views[&(third, lab.network.clone())].incoming.len(),
        1
    );
    assert_eq!(during.views[&(relay, lab.network.clone())].transit.len(), 1);
    let remove =
        serde_json::from_value(json!({"changes":[{"action":"remove_rule","rule_id":"second"}]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &remove))?;
    assert_eq!(preview.gained.len(), 1);
    changes::submit(
        &lab.store,
        &lab.admin,
        "repair",
        Mutation::Policy(remove, preview.base_policy_rev),
        now(),
    )?;
    assert_eq!(
        lab.store
            .read(|db| Policy::load(db, t)?.compile(now()))?
            .reasons
            .len(),
        2
    );
    Ok(())
}

#[test]
fn exit_only_discloses_authorized_ranges_and_rejects_duplicate_cross_network_sources() -> Result<()>
{
    let lab = Lab::new("100.70.0.0/24")?;
    let t = &lab.admin.tenant;
    let key = lab.key(3, "setup")?;
    let device = |name| -> Result<String> {
        Ok(lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap())
    };
    let first = device("first")?;
    let other = device("other")?;
    let exit = device("exit")?;
    let second = lab.store.change(|db| {
        let network = network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({
                "name":"second","pool":{"cidr":"100.70.0.0/24"}
            }))?,
        )?;
        network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({
                "name":"private","pool":{"cidr":"10.99.0.0/16"}
            }))?,
        )?;
        network::leave(db, t, &lab.network, &other)?;
        network::join(db, t, &network, &other, None)?;
        db.execute(
            "UPDATE device SET tags='[\"exit\",\"gateway\"]' WHERE id=?",
            [&exit],
        )?;
        Ok(network)
    })?;
    let permit = |net: &str, id: &str| {
        json!({"action":"put_rule","rule":{
            "id":id,"network":net,"target":{"kind":"exit","id":"internet"},"subjects":{"devices":[id]},
            "services":[{"protocol":"tcp","port":443}]
        }})
    };
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_resource","resource":{"name":"secret","id":"secret","network":lab.network,
        "kind":"subnet","executors":[exit],"mapped":"10.91.0.1/32","backend":"10.92.0.1/32"}},
        {"action":"put_resource","resource":{"name":"internet","id":"internet","network":lab.network,
        "kind":"exit","executors":[exit],"mapped":"0.0.0.0/0"}},
        permit(&lab.network,&first)
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        "exit",
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    let compiled = lab.store.read(|db| Policy::load(db, t)?.compile(now()))?;
    let client = (first.clone(), lab.network.clone());
    let executor = (exit.clone(), lab.network.clone());
    let source = &compiled.views[&client];
    let gateway = &compiled.views[&executor];
    for private in ["10.99.0.0/16", "10.91.0.1/32", "10.92.0.1/32"] {
        assert!(!serde_json::to_string(source)?.contains(private));
        assert!(
            gateway.incoming[0]
                .grant
                .excluded
                .contains(&private.parse()?)
        );
    }
    let duplicate = serde_json::from_value(json!({"changes":[permit(&second,&other)]}))?;
    let err = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &duplicate))
        .err()
        .unwrap();
    assert_eq!(err.1, "AMBIGUOUS_SOURCE");
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES(?,'all',?)",
            params![t, r#"{"force_exit":"internet"}"#],
        )?;
        db.execute("UPDATE account SET groups_json='[\"all\"]'", [])?;
        Ok(())
    })?;
    let all_members = || {
        lab.store.read(|db| {
            let mut policy = Policy::load(db, t)?;
            policy.rules.get_mut(&first).unwrap().subjects = Default::default();
            policy.resources.get_mut("internet").unwrap().mandatory = true;
            Ok(policy)
        })
    };
    let active = all_members()?.compile(now())?;
    assert_eq!(
        active.views[&client].restrictions.force_exit.as_deref(),
        Some("internet")
    );
    assert!(
        active.views[&client]
            .enforced
            .contains(&"0.0.0.0/0".parse()?)
    );
    assert!(active.views[&executor].restrictions.force_exit.is_none());
    assert!(active.views[&executor].enforced.is_empty());
    lab.store.change(|db| {
        db.execute("UPDATE device SET os='windows' WHERE id=?", [&exit])?;
        Ok(())
    })?;
    let windows = all_members()?;
    for name in ["internet", "secret"] {
        assert_eq!(
            windows
                .check_resource(&windows.resources[name])
                .unwrap_err()
                .1,
            "UNSUPPORTED_EXECUTOR_PLATFORM"
        );
    }
    let unavailable = windows.compile(now())?;
    assert!(unavailable.views[&client].outgoing.is_empty());
    assert_eq!(
        unavailable.views[&client].enforced,
        active.views[&client].enforced
    );
    Ok(())
}

#[test]
fn dynamic_targets_deduplicate_pairs_and_keep_short_names_unambiguous() -> Result<()> {
    let lab = Lab::new("10.8.0.0/24")?;
    let key = lab.key(4, "setup")?;
    let register = |name: &str| -> Result<String> {
        Ok(lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap())
    };
    let phone = register("phone")?;
    let desktop = register("desktop")?;
    let nas = register("NAS")?;
    let (_, other) = member(&lab, "other", &[])?;
    let tenant = &lab.admin.tenant;
    let net = &lab.network;
    let base = lab.store.change(|db| {
        db.execute("UPDATE device SET tags='[\"tag:nas\"]' WHERE id=?", [&nas])?;
        Ok(Policy::load(db, tenant)?.rev)
    })?;
    let batch = serde_json::from_value(json!({"changes":[{"action":"put_rule","rule":{
        "id":"personal","network":net,"subjects":{},"target":{"kind":"self"},"bidirectional":true,
        "services":[{"protocol":"udp","port":443}],"grade":"sensitive"
    }}]}))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        &id(),
        Mutation::Policy(batch, base),
        now(),
    )?;
    let view = |d: &str| (d.to_owned(), net.clone());
    let initial = lab
        .store
        .read(|db| Policy::load(db, tenant)?.compile(now()))?;
    assert_eq!(initial.reasons.len(), 2);
    for d in [&other, &nas] {
        let v = &initial.views[&view(d)];
        assert!(v.incoming.is_empty() && v.outgoing.is_empty());
    }
    let first = &initial.views[&view(&phone)].outgoing;
    assert_eq!(first.len(), 1);
    assert!(first[0].same_owner);
    assert_eq!(
        first[0].names,
        ["desktop.mesh".to_owned(), format!("{desktop}.{net}.mesh")]
    );
    assert_eq!(first[0].grant.limit.seconds, 30);
    assert_eq!(
        first[0].grant.generation,
        initial.views[&view(&desktop)].incoming[0].grant.generation
    );
    let replacement = register("replacement")?;
    let mut policy = lab.store.change(|db| {
        db.execute(
            "UPDATE device SET name='Desktop' WHERE id=?",
            [&replacement],
        )?;
        Policy::load(db, tenant)
    })?;
    let pairs = policy.compile(now())?;
    assert_eq!(pairs.reasons.len(), 6);
    let outgoing = &pairs.views[&view(&phone)].outgoing;
    assert_eq!(outgoing.len(), 2);
    assert_ne!(outgoing[0].grant.generation, outgoing[1].grant.generation);
    assert!(
        outgoing
            .iter()
            .all(|o| o.names == [format!("{}.{net}.mesh", o.grant.peer.device)])
    );
    policy.rules.get_mut("personal").unwrap().target = meshtern::policy::RuleTarget::Mesh {};
    let mesh = policy.compile(now())?;
    assert_eq!(mesh.reasons.len(), 20);
    for v in mesh.views.values() {
        assert_eq!((v.outgoing.len(), v.incoming.len()), (4, 4));
        assert!(
            v.outgoing
                .iter()
                .all(|o| o.grant.peer.device != v.local.device)
        );
    }
    Ok(())
}

#[test]
fn cross_network_bidirectional_paths_reverse_hops_and_keep_mapping_on_the_target() -> Result<()> {
    let lab = Lab::new("10.8.0.0/24")?;
    let key = lab.key(5, "setup")?;
    let register = |name: &str| -> Result<String> {
        Ok(lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap())
    };
    let source = register("phone")?;
    let server = register("nas")?;
    let first = register("first")?;
    let last = register("last")?;
    let other = register("other")?;
    let tenant = &lab.admin.tenant;
    let net = &lab.network;
    let remote = lab.store.change(|db| {
        let network = network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({"name":"site","pool":{"cidr":"10.9.0.0/24"}}))?,
        )?;
        network::leave(db, tenant, net, &server)?;
        network::join(db, tenant, &network, &server, None)?;
        db.execute(
            "UPDATE device SET tags='[\"relay\"]' WHERE id IN (?,?)",
            [&first, &last],
        )?;
        Ok(network)
    })?;
    let batch = serde_json::from_value(json!({"changes":[{"action":"put_rule","rule":{
        "id":"share","network":net,"subjects":{"devices":[source]},
        "target":{"kind":"device","network":remote,"device_id":server,"mapped":"10.200.0.1/32","name":"Files","names":["files.example"]},
        "via":{"hops":[first,last],"max_hops":2,"bytes_per_second":1024,"quota_bytes":2048,"required":true},
        "bidirectional":true,"services":[{"protocol":"tcp","port":445}],"lease_seconds":60
    }}]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    assert_eq!((preview.gained.len(), preview.required_executors), (2, 4));
    changes::submit(
        &lab.store,
        &lab.admin,
        &id(),
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    let compiled = lab
        .store
        .read(|db| Policy::load(db, tenant)?.compile(now()))?;
    let client = &compiled.views[&(source.clone(), net.clone())];
    let forward = &client.outgoing[0];
    let reverse = &compiled.views[&(server.clone(), remote.clone())].outgoing[0];
    assert_eq!(forward.name, "Files");
    assert!(forward.names.contains(&"files.example".into()));
    assert_eq!(forward.grant.destination, "10.200.0.1/32".parse()?);
    assert_eq!(reverse.name, "phone");
    assert_eq!(reverse.grant.destination.addr(), client.local.ip(false));
    assert_eq!(reverse.grant.resource, format!("device:{net}:{source}"));
    assert_eq!(reverse.grant.limit.seconds, 60);
    assert!(forward.grant.candidates.is_empty());
    assert!(reverse.grant.candidates.is_empty());
    assert_eq!(forward.relay_name.as_deref(), Some("first"));
    assert_eq!(reverse.relay_name.as_deref(), Some("last"));
    assert_ne!(
        forward.grant.path.as_ref().unwrap().route,
        reverse.grant.path.as_ref().unwrap().route
    );
    for relay in [first, last] {
        assert_eq!(compiled.views[&(relay, net.clone())].transit.len(), 2);
    }
    let bystander = &compiled.views[&(other, net.clone())];
    assert!(
        bystander.incoming.is_empty()
            && bystander.outgoing.is_empty()
            && bystander.transit.is_empty()
    );
    Ok(())
}

#[test]
fn delegated_edits_check_both_old_and_new_scope() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let key = lab.key(2, "setup")?;
    let target = lab
        .register(&key, &Keys::generate()?, "private")?
        .device
        .unwrap();
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES(?,'developers','{}')",
            [&lab.admin.tenant],
        )?;
        Ok(())
    })?;
    let (_, managed) = member(&lab, "managed", &["developers"])?;
    lab.store.change(|db| {
        db.execute("UPDATE device SET subnet_router=1 WHERE id=?", [&managed])?;
        Ok(())
    })?;
    let base = lab
        .store
        .read(|db| Ok(Policy::load(db, &lab.admin.tenant)?.rev))?;
    let permit = |name: &str, subjects: Value| {
        json!({"action":"put_rule","rule":{"id":name,"network":lab.network,"target":{"kind":"device","network":lab.network,"device_id":managed},
        "subjects":subjects,"services":[{"protocol":"tcp","port":5432}]}})
    };
    let init: Batch = serde_json::from_value(json!({"changes":[
        permit("private",json!({})),
        {"action":"put_resource","resource":{"id":"lan","name":"lan","kind":"subnet",
            "network":lab.network,"executors":[managed],"backend":"192.168.1.0/24","mapped":"192.168.1.0/24"}}
    ]}))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        "create",
        Mutation::Policy(init, base),
        now(),
    )?;
    let mut actor = lab.admin.clone();
    actor.role = Role::GroupAdmin;
    actor.scope = vec![lab.network.clone(), "developers".into()];
    let batch = |key: &str| -> Batch {
        serde_json::from_value(
            json!({"changes":[permit(key,json!({"all_groups":["developers"]}))]}),
        )
        .unwrap()
    };
    let check = |actor: &Actor, name: &str| {
        lab.store
            .read(|db| changes::preview(db, actor, &batch(name)))
    };
    assert!(check(&actor, "new").is_ok());
    assert!(check(&actor, "private").is_err());
    let denied = |target: Value, bidirectional: bool| -> Result<()> {
        let mut change = permit("forbidden", json!({"all_groups":["developers"]}));
        change["rule"]["target"] = target;
        change["rule"]["bidirectional"] = json!(bidirectional);
        let batch = serde_json::from_value(json!({"changes":[change]}))?;
        assert_eq!(
            lab.store
                .read(|db| changes::preview(db, &actor, &batch))
                .err()
                .unwrap()
                .1,
            "DENIED"
        );
        Ok(())
    };
    denied(
        json!({"kind":"device","network":lab.network,"device_id":target}),
        false,
    )?;
    denied(
        json!({"kind":"device","network":lab.network,"device_id":managed}),
        true,
    )?;
    denied(json!({"kind":"mesh"}), false)?;
    denied(json!({"kind":"tag","tag":"tag:db"}), false)?;
    let mut ordinary = permit("through", json!({"all_groups":["developers"]}));
    ordinary["rule"]["target"] = json!({"kind":"subnet","id":"lan"});
    let batch = serde_json::from_value(json!({"changes":[ordinary]}))?;
    lab.store.read(|db| changes::preview(db, &actor, &batch))?;
    denied(
        json!({"kind":"subnet","id":"lan","include_gateway":true}),
        false,
    )?;
    actor.groups.push("developers".into());
    assert!(check(&actor, "new").is_err());
    actor.role = Role::Auditor;
    assert!(check(&actor, "new").is_err());
    Ok(())
}

#[test]
fn weekly_windows_follow_local_weekdays_and_repeated_hours() -> Result<()> {
    let window = |zone: &str, day: u8, start: u16, end: u16| -> Result<Rule> {
        let rule: Rule = serde_json::from_value(json!({
            "id":"hours","network":"staff","target":{"kind":"mesh"},"subjects":{},
            "services":[{"protocol":"tcp","port":443}],
            "schedule":{"zone":zone,"days":[day],"start_minute":start,"end_minute":end}
        }))?;
        rule.validate()?;
        Ok(rule)
    };
    let monday = window("Asia/Shanghai", 1, 0, 30)?;
    let start = chrono::DateTime::parse_from_rfc3339("2026-12-27T16:00:00Z")?.timestamp_millis();
    assert!(!monday.scheduled(start - 1));
    assert!(monday.scheduled(start));
    assert!(monday.scheduled(start + 30 * 60_000 - 1));
    assert!(!monday.scheduled(start + 30 * 60_000));
    assert!(!monday.scheduled(start + 86_400_000));
    assert!(monday.scheduled(start + 7 * 86_400_000));

    let sunday = window("America/New_York", 7, 60, 75)?;
    for utc in ["2026-11-01T05:00:00Z", "2026-11-01T06:00:00Z"] {
        let hour = chrono::DateTime::parse_from_rfc3339(utc)?.timestamp_millis();
        assert!(sunday.scheduled(hour));
        assert!(!sunday.scheduled(hour + 15 * 60_000));
    }
    Ok(())
}

#[test]
fn leases_and_paths_must_stay_within_the_issued_bounds() -> Result<()> {
    let mut value = json!({"id":"a","network":"net","target":{"kind":"mesh"},"subjects":{},"grade":"critical","grace_seconds":3,
        "services":[{"protocol":"udp","port":53}]});
    let valid = |v: &Value| {
        serde_json::from_value::<Rule>(v.clone())
            .unwrap()
            .validate()
            .is_ok()
    };
    assert!(!valid(&value));
    value["grace_seconds"] = json!(2);
    assert!(valid(&value));
    value["via"] =
        json!({"hops":["a","b"],"max_hops":1,"bytes_per_second":1000,"quota_bytes":3000});
    assert!(!valid(&value));
    Ok(())
}
