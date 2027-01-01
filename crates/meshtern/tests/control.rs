mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::{Context, Result, ensure};
use common::Lab;
use meshtern::{
    auth,
    changes::{self, Batch, Mutation},
    client::{self, Profile, State},
    lease::{Network, Time},
    network,
    policy::{CandidateKind, Grade, Limit, ObservedEndpoint},
    store::{advance, id, now},
    wire::{
        AgentFrame, Applied, CenterFrame, Confirmation, PeerSample, Probe, Resume, Scope,
        ViewUpdate, agent_frame::Event, applied::Result as Outcome,
        center_frame::Event as Received,
    },
};
use rusqlite::params;
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};
use tokio::{sync::mpsc, time::timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Streaming;

#[tokio::test]
async fn expired_confirmation_recovers_on_the_same_control_stream() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "setup")?, "mobile")?;
    let state = State::default();
    let mut stream = std::pin::pin!(client::sync(&profile, &state, |_| Ok(())));
    let online = || {
        state.read().by_id.values().any(|net| {
            net.current
                .as_ref()
                .is_some_and(|live| live.online(Time::sample()))
        })
    };
    for attempt in 0..2 {
        if attempt == 1 {
            // Stop polling only the client while the center and the transport stay up.
            tokio::time::sleep(Duration::from_millis(3100)).await;
            assert!(!online());
        }
        timeout(Duration::from_secs(5), async {
            while !online() {
                tokio::select! {
                    result = &mut stream => return result.context("Control stream ended"),
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
            Ok(())
        })
        .await??;
        assert!(online());
    }
    Ok(())
}

#[tokio::test]
async fn announce_budget_is_shared_by_connections_but_scoped_to_the_certificate() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let key = lab.key(2, "setup")?;
    let first = lab.profile(&remote, &key, "first")?;
    let second = lab.profile(&remote, &key, "second")?;
    let mut rpc = first.channel().await?;
    let endpoint = meshtern::wire::Endpoint {
        socket: "192.0.2.42:30001".into(),
    };
    for _ in 0..6 {
        rpc.announce(endpoint.clone()).await?;
    }
    let error = first
        .channel()
        .await?
        .announce(endpoint.clone())
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::ResourceExhausted);
    assert_eq!(error.message(), "RATE_LIMITED");
    second.channel().await?.announce(endpoint).await?;
    Ok(())
}

#[tokio::test]
async fn deleted_tenant_does_not_block_server_reissue() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let other = Lab::organization(lab.store.clone(), lab._dir.clone(), "Other", "10.1.0.0/24")?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let http = remote.http()?;
    let reissue = || {
        http.post(format!(
            "{}/api/v1/tenants/{}/settings/certificates/server/reissue",
            remote.https, lab.admin.tenant
        ))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
    };
    assert_eq!(reissue().await?.status(), 409);
    lab.store.change(|db| {
        db.execute(
            "UPDATE tenant SET status='deleted' WHERE id=?",
            [&other.admin.tenant],
        )?;
        Ok(())
    })?;
    reissue().await?.error_for_status()?;
    Ok(())
}

struct Stream {
    tx: mpsc::Sender<AgentFrame>,
    rx: Streaming<CenterFrame>,
    scope: Scope,
    networks: Vec<String>,
}

impl Stream {
    async fn connect(profile: &Profile) -> Result<Self> {
        let mut client = profile.channel().await?;
        let (tx, input) = mpsc::channel(8);
        let mut rx = client.sync(ReceiverStream::new(input)).await?.into_inner();
        let frame = timeout(Duration::from_secs(4), rx.message())
            .await??
            .context("No welcome")?;
        let Received::Welcome(w) = frame.event.unwrap() else {
            anyhow::bail!("No welcome")
        };
        assert_eq!(w.server_version, env!("CARGO_PKG_VERSION"));
        Ok(Self {
            tx,
            rx,
            scope: frame.scope.unwrap(),
            networks: w.networks,
        })
    }
    async fn event(&self, network: &str, event: Event) -> Result<()> {
        self.tx
            .send(AgentFrame {
                scope: Some(Scope {
                    network_id: network.into(),
                    ..self.scope.clone()
                }),
                event: Some(event),
            })
            .await?;
        Ok(())
    }
    async fn get(&mut self, last: &BTreeMap<String, u64>) -> Result<BTreeMap<String, ViewUpdate>> {
        self.get_with_capabilities(last, &[]).await
    }
    async fn get_with_capabilities(
        &mut self,
        last: &BTreeMap<String, u64>,
        capabilities: &[&str],
    ) -> Result<BTreeMap<String, ViewUpdate>> {
        let mut updates = BTreeMap::new();
        for n in &self.networks {
            self.event(
                n,
                Event::Resume(Resume {
                    capabilities: capabilities.iter().map(|v| v.to_string()).collect(),
                    client_version: "0.0.0-rc.1".into(),
                    last_applied_seq: *last.get(n).unwrap_or(&0),
                    ..Default::default()
                }),
            )
            .await?;
            let frame = timeout(Duration::from_secs(3), self.rx.message())
                .await??
                .unwrap();
            assert_eq!(&frame.scope.unwrap().network_id, n);
            let Received::Update(update) = frame.event.unwrap() else {
                unreachable!()
            };
            updates.insert(n.clone(), update);
        }
        Ok(updates)
    }
    async fn applied(&self, n: &str, u: &ViewUpdate, op: &str) -> Result<()> {
        self.event(
            n,
            Event::Applied(Applied {
                view_seq: u.view_seq,
                operation_id: op.into(),
                result: Outcome::Applied as i32,
                reason_code: String::new(),
            }),
        )
        .await
    }
}

async fn employee_fixture() -> Result<(Lab, Profile, String, String)> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let (target, hidden) = lab.store.change(|db| {
        let create = |name: &str, cidr: &str| {
            network::create(
                db,
                &lab.admin,
                serde_json::from_value(json!({"name":name,"pool":{"cidr":cidr}}))?,
            )
        };
        Ok((
            create("lab", "10.1.0.0/24")?,
            create("private", "10.2.0.0/24")?,
        ))
    })?;
    employee_policy(&lab, &target, json!({}))?;
    let member = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "role":"member","login":"member","password":id(),"groups":["staff"]
        }))?,
    )?;
    let key = lab.store.change(|db| {
        meshtern::enroll::issue_key(
            db,
            &member,
            &serde_json::from_value(json!({"kind":"employee","owner":member.id,
            "networks":[lab.network],"uses":1}))?,
        )
    })?;
    let profile = lab.profile(&remote, &key, "employee")?;
    Ok((lab, profile, target, hidden))
}

fn employee_policy(lab: &Lab, target: &str, mut rules: Value) -> Result<()> {
    rules["networks"] = json!([lab.network, target]);
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES (?,'staff',?)
            ON CONFLICT(tenant,name) DO UPDATE SET policy=excluded.policy",
            params![lab.admin.tenant, rules.to_string()],
        )?;
        advance(db, &lab.admin.tenant)
    })?;
    Ok(())
}

async fn denied(profile: &Profile, network: &str, reason: &str) -> Result<()> {
    let error = profile
        .switch_network(network)
        .await
        .unwrap_err()
        .downcast::<tonic::Status>()?;
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    assert_eq!(error.message(), reason);
    assert_eq!(
        profile.list_networks().await?.1,
        profile.registration.memberships[0].network
    );
    Ok(())
}

#[tokio::test]
async fn employee_switch_enforces_directory_and_admission() -> Result<()> {
    let (lab, profile, target, hidden) = employee_fixture().await?;
    denied(&profile, &hidden, "DENIED").await?;
    employee_policy(&lab, &target, json!({"approval":"deny"}))?;
    denied(&profile, &target, "DENIED").await?;
    employee_policy(&lab, &target, json!({"systems":["android"]}))?;
    denied(&profile, &target, "DENIED").await
}

#[tokio::test]
async fn employee_same_network_switch_is_authorized_and_read_only() -> Result<()> {
    let (lab, profile, target, _) = employee_fixture().await?;
    employee_policy(&lab, &target, json!({"approval":"manual"}))?;
    denied(&profile, &target, "APPROVAL_REQUIRED").await?;
    let counts = || {
        lab.store.read(|db| {
            Ok(db.query_row(
                "SELECT (SELECT count(*) FROM operation), (SELECT count(*) FROM reservation)",
                [],
                |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?)),
            )?)
        })
    };
    let before = counts()?;
    let changed = lab.store.changed.subscribe();
    assert_eq!(
        profile.switch_network(&lab.network).await?.2,
        profile.registration.memberships[0].address
    );
    assert_eq!(counts()?, before);
    assert!(!changed.has_changed()?);
    employee_policy(&lab, &target, json!({"force_exit":"corporate"}))?;
    denied(&profile, &lab.network, "MANAGED_EXIT").await
}

#[tokio::test]
async fn employee_directory_and_switch_budgets_are_independent_per_certificate() -> Result<()> {
    let (lab, profile, target, _) = employee_fixture().await?;
    for network in [&target, &lab.network, &target] {
        profile.switch_network(network).await?;
    }
    let error = profile
        .switch_network(&lab.network)
        .await
        .unwrap_err()
        .downcast::<tonic::Status>()?;
    assert_eq!(error.code(), tonic::Code::ResourceExhausted);
    assert_eq!(error.message(), "RATE_LIMITED");
    for _ in 0..10 {
        assert_eq!(profile.list_networks().await?.1, target);
    }
    let error = profile
        .list_networks()
        .await
        .unwrap_err()
        .downcast::<tonic::Status>()?;
    assert_eq!(error.code(), tonic::Code::ResourceExhausted);
    assert_eq!(error.message(), "RATE_LIMITED");
    let other = lab.profile(&profile.remote, &lab.key(1, "employee")?, "second")?;
    assert_eq!(other.list_networks().await?.1, lab.network);
    other.switch_network(&target).await?;
    Ok(())
}

#[tokio::test]
async fn employee_directory_rejects_promoted_and_multi_network_devices() -> Result<()> {
    let (lab, profile, target, _) = employee_fixture().await?;
    let other = lab.profile(&profile.remote, &lab.key(1, "employee")?, "second")?;
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO satellite_meta(tenant,device,updated_at) VALUES(?,?,?)",
            params![lab.admin.tenant, profile.registration.device, now()],
        )?;
        network::join(
            db,
            &lab.admin.tenant,
            &target,
            other.registration.device.as_ref().unwrap(),
            None,
        )?;
        advance(db, &lab.admin.tenant)
    })?;
    for device in [profile, other] {
        for error in [
            device.list_networks().await.unwrap_err(),
            device.switch_network(&target).await.unwrap_err(),
        ] {
            let status = error.downcast::<tonic::Status>()?;
            assert_eq!(status.code(), tonic::Code::PermissionDenied);
            assert_eq!(status.message(), "DENIED");
        }
    }
    Ok(())
}

#[tokio::test]
async fn employee_switch_reuses_identity_and_enforces_current_policy() -> Result<()> {
    let (lab, profile, target, _) = employee_fixture().await?;
    let tenant = &lab.admin.tenant;
    let device = profile.registration.device.as_ref().unwrap();
    let (available, current) = profile.list_networks().await?;
    assert_eq!(current, lab.network);
    assert_eq!(
        available,
        [
            (target.clone(), "lab".into()),
            (lab.network.clone(), "office".into())
        ]
    );
    employee_policy(&lab, &target, json!({"force_exit":"corporate"}))?;
    denied(&profile, &target, "MANAGED_EXIT").await?;
    employee_policy(&lab, &target, json!({"max_devices":1,"group_limit":1}))?;
    lab.store.change(|db| {
        db.execute(
            "UPDATE pool SET team='restricted' WHERE tenant=? AND network=?",
            params![tenant, target],
        )?;
        advance(db, tenant)
    })?;
    denied(&profile, &target, "POOL_EXHAUSTED_OR_RESERVED").await?;
    lab.store.change(|db| {
        let original = network::memberships(db, tenant, device)?;
        assert_eq!(original[0].id, profile.registration.memberships[0].id);
        db.execute(
            "UPDATE pool SET team='' WHERE tenant=? AND network=?",
            params![tenant, target],
        )?;
        advance(db, tenant)
    })?;

    let mut stream = Stream::connect(&profile).await?;
    stream.get(&BTreeMap::new()).await?;
    let (network, name, address) = profile.switch_network(&target).await?;
    assert_eq!(network, target);
    assert_eq!(name, "lab");
    assert_eq!(address.to_string(), "10.1.0.1");
    assert_eq!(profile.list_networks().await?.1, target);
    let frame = timeout(Duration::from_secs(3), stream.rx.message())
        .await??
        .unwrap();
    let Some(Received::Welcome(welcome)) = frame.event else {
        anyhow::bail!("Missing new membership")
    };
    assert_eq!(welcome.networks, std::slice::from_ref(&target));
    stream.networks = welcome.networks;
    let updates = stream.get(&BTreeMap::new()).await?;
    let snapshot = meshtern::control::Snapshot::verify(
        &updates[&target],
        &Scope {
            network_id: target.clone(),
            ..stream.scope.clone()
        },
        &profile.registration.verify_key,
    )?;
    assert_eq!(&snapshot.view.local.device, device);
    assert_eq!(snapshot.view.local.address, address);
    lab.store.read(|db| {
        let count: u32 = db.query_row(
            "SELECT count(*) FROM device WHERE tenant=?",
            [tenant],
            |r| r.get(0),
        )?;
        assert_eq!(count, 1);
        let members = network::memberships(db, tenant, device)?;
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].network, target);
        let audits: u32 = db.query_row(
            "SELECT count(*) FROM audit WHERE tenant=? AND actor=?
            AND action='device.network_switched' AND object=?",
            params![tenant, device, target],
            |r| r.get(0),
        )?;
        assert_eq!(audits, 1);
        Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn online_p2p_satellite_and_peer_candidates_reach_signed_views() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let key = lab.key(3, "setup")?;
    let source = lab.profile(&remote, &key, "client")?;
    let target = lab.profile(&remote, &key, "server")?;
    let satellite = lab.profile(&remote, &key, "satellite")?;
    let network = &lab.network;
    lab.store.change(|db| {
        db.execute(
            r#"UPDATE device SET tags='["p2p"]',endpoint='192.0.2.10:31000' WHERE tenant=? AND id=?"#,
            params![lab.admin.tenant, satellite.registration.device],
        )?;
        advance(db, &lab.admin.tenant)
    })?;
    let batch: Batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"read","network":network,"target":{"kind":"device","device_id":target.registration.device,"network":network,"name":"NAS"},
            "subjects":{"devices":[source.registration.device]},"services":[{"protocol":"tcp","port":443}]}}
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

    let next =
        async |stream: &mut Stream, profile: &Profile| -> Result<meshtern::control::Snapshot> {
            let frame = timeout(Duration::from_secs(3), stream.rx.message())
                .await??
                .context("stream closed")?;
            let Some(Received::Update(update)) = frame.event else {
                anyhow::bail!("missing update")
            };
            meshtern::control::Snapshot::verify(
                &update,
                &frame.scope.unwrap(),
                &profile.registration.verify_key,
            )
        };
    let mut client = Stream::connect(&source).await?;
    client
        .event(network, Event::Resume(Resume::default()))
        .await?;
    let initial = next(&mut client, &source).await?;
    assert!(initial.view.p2p_assistants.is_empty());
    assert!(!initial.view.p2p_stun_enabled);
    let mut server = Stream::connect(&satellite).await?;
    server
        .event(network, Event::Resume(Resume::default()))
        .await?;
    let own = next(&mut server, &satellite).await?;
    assert!(own.view.p2p_stun_enabled);
    assert!(own.view.p2p_assistants.is_empty());
    let assisted = next(&mut client, &source).await?;
    assert_eq!(
        assisted.view.p2p_assistants,
        ["192.0.2.10:31000".parse::<std::net::SocketAddr>()?]
    );

    let mut peer = Stream::connect(&target).await?;
    let update = peer.get(&BTreeMap::new()).await?.remove(network).unwrap();
    let mut report = Probe {
        nonce: vec![1; 16],
        last_applied_seq: update.view_seq,
        local_endpoints: [
            "bad",
            "127.0.0.1:2",
            "0.0.0.0:3",
            "169.254.1.1:9",
            "10.0.0.42:4",
            "[fd77:4d54::1]:5",
            "[fe80::1]:6",
            "192.168.1.1:0",
            "192.168.1.1:31000",
        ]
        .map(String::from)
        .to_vec(),
        reflected_endpoints: [
            "10.1.0.1:1",
            "192.168.5.2:2",
            "100.64.0.1:3",
            "[::ffff:127.0.0.1]:4",
            "[::]:5",
            "[fd00::1]:6",
            "[fe80::1]:7",
            "169.254.1.2:8",
        ]
        .map(String::from)
        .to_vec(),
        nat_symmetric: true,
        ..Default::default()
    };
    let local = (1..=10)
        .map(|i| format!("192.168.1.{i}:31000"))
        .collect::<Vec<_>>();
    let public = (1..=6)
        .map(|i| format!("203.0.113.1:3100{i}"))
        .collect::<Vec<_>>();
    report.local_endpoints.extend(local.clone());
    report.reflected_endpoints.extend(public.clone());
    peer.event(network, Event::Probe(report.clone())).await?;
    let updated = next(&mut client, &source).await?;
    assert!(updated.seq > assisted.seq);
    let mut reported = updated.view.outgoing[0].grant.peer.clone();
    assert_eq!(
        reported
            .local_endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        local[..8]
    );
    assert_eq!(
        reported
            .reflected_endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        public[..4]
    );
    assert!(reported.nat_symmetric);
    reported.endpoint = Some(reported.local_endpoints[0]);
    reported.observed = Some(ObservedEndpoint {
        source: "203.0.113.2".parse()?,
        udp_port: Some(40000),
    });
    let candidates = reported.direct_candidates();
    assert_eq!(candidates.len(), 13);
    assert_eq!(candidates[0].1, CandidateKind::Lan);
    assert_eq!(candidates[8].1, CandidateKind::Reflected);
    assert_eq!(candidates[12].1, CandidateKind::Observed);
    report.local_endpoints.clear();
    report.reflected_endpoints.clear();
    report.nat_symmetric = false;
    server.event(network, Event::Probe(report.clone())).await?;
    peer.event(network, Event::Probe(report)).await?;
    let cleared = next(&mut client, &source).await?;
    assert_eq!(cleared.view.outgoing, initial.view.outgoing);
    drop(server);
    assert!(
        next(&mut client, &source)
            .await?
            .view
            .p2p_assistants
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn automatic_relay_tracks_live_sessions_without_blocking_delivery() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let key = lab.key(4, "setup")?;
    let source = lab.profile(&remote, &key, "client")?;
    let target = lab.profile(&remote, &key, "server")?;
    let mut relays = [
        lab.profile(&remote, &key, "east")?,
        lab.profile(&remote, &key, "west")?,
    ];
    relays.sort_by_key(|r| r.registration.device.clone());
    let [low, high] = &relays;
    let promote = |relay: &Profile| {
        lab.store.change(|db| {
            db.execute(
                r#"UPDATE device SET tags='["relay"]',endpoint='127.0.0.1:31000' WHERE tenant=? AND id=?"#,
                params![lab.admin.tenant, relay.registration.device],
            )?;
            advance(db, &lab.admin.tenant)
        })
    };
    promote(low)?;
    let http = remote.http()?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let network = &lab.network;
    let changes = json!({"changes":[
        {"action":"put_rule","rule":{"id":"read","network":network,"target":{"kind":"device","device_id":target.registration.device,"network":network,"name":"NAS"},
            "subjects":{"devices":[source.registration.device]},"services":[{"protocol":"tcp","port":443}]}}
    ]});
    let post = |path: &str| {
        http.post(format!("{base}/policy/{path}"))
            .bearer_auth(&token)
            .json(&changes)
    };
    let preview: Value = post("preview")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(preview["required_executors"], 1);
    let operation: changes::Progress = post("changes")
        .header("If-Match", preview["base_policy_rev"].to_string())
        .header("Idempotency-Key", id())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(operation.required_executors, 1);
    let mut executor = Stream::connect(&target).await?;
    let pending = executor
        .get(&BTreeMap::new())
        .await?
        .remove(network)
        .unwrap();
    executor
        .applied(network, &pending, &operation.operation_id)
        .await?;
    let progress = async |op: &str| -> Result<changes::Progress> {
        Ok(http
            .get(format!("{base}/operations/{op}"))
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    };
    let wait_applied = async |op: &str| -> Result<()> {
        timeout(Duration::from_secs(3), async {
            loop {
                if progress(op).await?.state == "applied" {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?
    };
    wait_applied(&operation.operation_id).await?;
    drop(executor);

    promote(high)?;
    let higher = Stream::connect(high).await?;
    let mut stream = Stream::connect(&source).await?;
    stream
        .event(network, Event::Resume(Resume::default()))
        .await?;
    let mut expect_relay = async |expected: Option<&str>| -> Result<()> {
        let frame = timeout(Duration::from_secs(3), stream.rx.message())
            .await??
            .context("stream closed")?;
        let Some(Received::Update(update)) = frame.event else {
            anyhow::bail!("expected a refreshed source view")
        };
        let snapshot = meshtern::control::Snapshot::verify(
            &update,
            &frame.scope.unwrap(),
            &source.registration.verify_key,
        )?;
        let path = snapshot.view.outgoing[0].grant.path.as_ref();
        assert_eq!(path.map(|p| p.adjacent.device.as_str()), expected);
        Ok(())
    };
    expect_relay(high.registration.device.as_deref()).await?;
    let lower = Stream::connect(low).await?;
    expect_relay(low.registration.device.as_deref()).await?;
    drop(lower);
    expect_relay(high.registration.device.as_deref()).await?;
    drop(higher);
    expect_relay(None).await?;

    let mut higher = Stream::connect(high).await?;
    expect_relay(high.registration.device.as_deref()).await?;
    let mut executor = Stream::connect(&target).await?;
    let response = http
        .put(format!("{base}/devices/{}/status", stream.scope.device_id))
        .bearer_auth(&token)
        .json(&json!({"status":"disabled"}))
        .send()
        .await?
        .error_for_status()?;
    let op = response.headers()["x-operation-id"].to_str()?;
    let pending = progress(op).await?;
    let targets = |id: &str| pending.targets.iter().any(|d| d.device_id == id);
    assert!(targets(&higher.scope.device_id));
    assert!(!targets(low.registration.device.as_deref().unwrap()));
    assert_eq!(pending.required_executors, 2);
    for recipient in [&mut higher, &mut executor] {
        let updates = recipient.get(&BTreeMap::new()).await?;
        assert_eq!(updates[network].operation_ids, [op]);
        recipient.applied(network, &updates[network], op).await?;
    }
    wait_applied(op).await?;
    Ok(())
}

#[tokio::test]
async fn telemetry_samples_only_visible_networks_and_current_control_sessions() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let http = remote.http()?;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let key = lab.key(2, "setup")?;
    let edge = lab.profile(&remote, &key, "edge")?;
    let agent = lab.profile(&remote, &key, "agent")?;
    let id = edge.registration.device.as_deref().unwrap();
    http.post(format!("{base}/satellites/{id}/promote"))
        .bearer_auth(&token)
        .json(&json!({"capabilities":{"relay":true}}))
        .send()
        .await?
        .error_for_status()?;
    let role: Value = http
        .post(format!("{base}/roles"))
        .bearer_auth(&token)
        .json(&json!({"name":"Office","permissions":["satellites:read"],
            "resource_scopes":{"networks":[lab.network],"satellites":[id]}}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let ops = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "login":"ops", "role_id":role["id"], "password":meshtern::store::id()
        }))?,
    )?;
    let session = lab
        .store
        .write(|db| auth::issue_session(db, ops, "local", None))?;
    let mut streams = Vec::new();
    let before = now();
    for (profile, sample) in [
        (
            &edge,
            Some(PeerSample {
                p2p_peers: 3,
                relay_peers: 1,
                active_peers: 4,
                latency_ms: Some(17),
                load_pct: 12,
                relay_rx_bytes: 100,
                relay_tx_bytes: 200,
                qos_throttled: 0,
            }),
        ),
        (
            &agent,
            Some(PeerSample {
                relay_rx_bytes: 200,
                relay_tx_bytes: 100,
                ..Default::default()
            }),
        ),
    ] {
        let mut stream = Stream::connect(profile).await?;
        let view = stream
            .get(&BTreeMap::new())
            .await?
            .remove(&lab.network)
            .unwrap();
        stream.applied(&lab.network, &view, "").await?;
        stream
            .event(
                &lab.network,
                Event::Probe(Probe {
                    nonce: vec![5; 16],
                    last_applied_seq: view.view_seq,
                    telemetry: sample,
                    ..Default::default()
                }),
            )
            .await?;
        let ack = timeout(Duration::from_secs(3), stream.rx.message())
            .await??
            .unwrap();
        assert!(matches!(ack.event, Some(Received::Confirmation(_))));
        streams.push(stream);
    }
    let get = |path: &str| http.get(format!("{base}/{path}")).bearer_auth(&token);
    let inventory: Value = get("inventory")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let metrics: Value = http
        .post(format!("{base}/settings/metrics/token"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let text = http
        .get(format!("{}/metrics", remote.https))
        .bearer_auth(metrics["token"].as_str().unwrap())
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(text.contains("meshtern_relay_rx_bytes_total 100\n"));
    assert!(text.contains("meshtern_relay_tx_bytes_total 200\n"));
    assert!(text.contains("meshtern_p2p_ratio 0.75\n"));
    assert_eq!(inventory["summary"]["outdated_devices"], 2);
    for item in inventory["devices"]
        .as_array()
        .unwrap()
        .iter()
        .chain(inventory["satellites"].as_array().unwrap())
    {
        assert_eq!(item["outdated"], true);
        assert_eq!(item["client_version"], "0.0.0-rc.1");
    }
    assert_eq!(inventory["telemetry"]["fleet"]["online_devices"], 1);
    assert_eq!(inventory["telemetry"]["fleet"]["online_satellites"], 1);
    assert_eq!(inventory["telemetry"]["satellites"][id]["latency_ms"], 17.0);
    for range in ["24h", "7d", "30d"] {
        let data: Value = get(&format!("telemetry?range={range}"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(data["range"], range);
        let points = data["fleet"].as_array().unwrap();
        assert!((1..=289).contains(&points.len()));
        assert!(
            points
                .windows(2)
                .all(|w| w[0]["ts_ms"].as_i64() < w[1]["ts_ms"].as_i64())
        );
        let point = points.last().unwrap();
        assert!((before..=now()).contains(&point["ts_ms"].as_i64().unwrap()));
        assert_eq!(point["online_devices"], 1);
        assert_eq!(point["online_satellites"], 1);
        assert_eq!(point["p2p_peers"], 3);
        assert_eq!(point["relay_peers"], 1);
        assert_eq!(point["p2p_ratio"], 0.75);
        assert_eq!(point["avg_latency_ms"], 17.0);
        let series = data["satellites"][id].as_array().unwrap();
        assert!((1..=points.len()).contains(&series.len()));
        assert_eq!(
            *series.last().unwrap(),
            json!({"ts_ms":point["ts_ms"],"online":true,
            "latency_ms":17.0,"active_peers":4,"load_pct":12})
        );
    }
    assert_eq!(get("telemetry?range=1h").send().await?.status(), 400);
    let scoped: Value = http
        .get(format!("{base}/telemetry"))
        .bearer_auth(session.token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(
        scoped["fleet"].as_array().unwrap().last().unwrap()["online_devices"],
        0
    );
    assert_eq!(
        scoped["satellites"][id].as_array().unwrap().last().unwrap()["online"],
        true
    );
    let _replacement = Stream::connect(&edge).await?;
    let refreshed: Value = get("inventory")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(refreshed["telemetry"]["satellites"][id]["online"], false);
    assert_eq!(refreshed["telemetry"]["fleet"]["online_devices"], 1);
    lab.store.change(|db| {
        meshtern::enroll::set_status(db, &lab.admin, id, "disabled")?;
        meshtern::enroll::set_status(
            db,
            &lab.admin,
            agent.registration.device.as_deref().unwrap(),
            "revoked",
        )
    })?;
    let inactive: Value = get("inventory")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(inactive["summary"]["outdated_devices"], 0);
    assert_eq!(inactive["devices"].as_array().unwrap().len(), 2);
    for item in inactive["devices"]
        .as_array()
        .unwrap()
        .iter()
        .chain(inactive["satellites"].as_array().unwrap())
    {
        assert_eq!(item["client_version"], "0.0.0-rc.1");
        assert_eq!(item["outdated"], false);
    }
    Ok(())
}

#[tokio::test]
async fn repeated_announcement_preserves_policy_revision_and_fence() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "setup")?, "agent")?;
    let mut rpc = profile.channel().await?;
    let endpoint = meshtern::wire::Endpoint {
        socket: "192.0.2.12:30001".into(),
    };
    let revision = rpc
        .announce(endpoint.clone())
        .await?
        .into_inner()
        .policy_rev;
    let fence = lab._dir.path().join("authority");
    let before = std::fs::read(&fence)?;
    assert_eq!(
        rpc.announce(endpoint).await?.into_inner().policy_rev,
        revision
    );
    assert_eq!(std::fs::read(fence)?, before);
    let updated = rpc
        .announce(meshtern::wire::Endpoint {
            socket: "192.0.2.12:30002".into(),
        })
        .await?;
    assert_eq!(updated.into_inner().policy_rev, revision + 1);
    Ok(())
}

#[tokio::test]
async fn tag_identity_survives_owner_disable_until_removed_and_revokes_both_directions()
-> Result<()> {
    let (lab, profile, other, _) = employee_fixture().await?;
    let remote = &profile.remote;
    let source = lab.profile(remote, &lab.key(1, "setup")?, "laptop")?;
    let network = &lab.network;
    let server = profile.registration.device.as_ref().unwrap();
    let client = source.registration.device.as_ref().unwrap();
    let owner: String = lab.store.read(|db| {
        Ok(
            db.query_row("SELECT owner FROM device WHERE id=?", [server], |row| {
                row.get(0)
            })?,
        )
    })?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let http = remote.http()?;
    let update = |path: &str, body: Value| {
        http.put(format!("{base}/{path}"))
            .bearer_auth(&token)
            .json(&body)
    };
    let posture = format!("devices/{server}/posture");
    for invalid in [
        "tag:",
        "tag:UPPER",
        "tag:-nas",
        "tag:abc-",
        "tag:n.as",
        "nas",
    ] {
        assert_eq!(
            update(&posture, json!({"tags":[invalid]}))
                .send()
                .await?
                .status(),
            400
        );
    }
    let batch: Batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"nas","network":network,"subjects":{"devices":[client]},
            "target":{"kind":"tag","tag":"tag:nas"},"bidirectional":true,
            "services":[{"protocol":"tcp","port":443}],"grade":"critical","grace_seconds":2}},
        {"action":"put_rule","rule":{"id":"personal","network":network,"subjects":{"users":[owner],"all_groups":["staff"]},
            "target":{"kind":"device","network":network,"device_id":client},
            "services":[{"protocol":"tcp","port":22}]}}
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    assert_eq!(preview.gained.len(), 1);
    assert_eq!(preview.gained[0].service.port, 22);
    changes::submit(
        &lab.store,
        &lab.admin,
        &id(),
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    update(&posture, json!({"tags":["tag:nas"]}))
        .send()
        .await?
        .error_for_status()?;
    assert!(profile.list_networks().await.is_err());
    assert!(profile.switch_network(&other).await.is_err());
    update(
        &format!("accounts/{owner}"),
        json!({"active":false,"expires":1,"groups":[]}),
    )
    .send()
    .await?
    .error_for_status()?;
    let mut rpc = profile.channel().await?;
    rpc.announce(meshtern::wire::Endpoint {
        socket: "192.0.2.42:30001".into(),
    })
    .await?;
    let home = tempfile::tempdir()?;
    assert_eq!(
        profile.rotate(home.path()).await?.binding,
        profile.registration.binding + 1
    );
    let rotated = Profile::load(home.path())?;
    let mut infra = Stream::connect(&rotated).await?;
    let mut laptop = Stream::connect(&source).await?;
    for (stream, identity, peer) in [
        (&mut infra, &rotated, client),
        (&mut laptop, &source, server),
    ] {
        let views = stream.get(&BTreeMap::new()).await?;
        let scope = Scope {
            network_id: network.clone(),
            ..stream.scope.clone()
        };
        let snapshot = meshtern::control::Snapshot::verify(
            &views[network],
            &scope,
            &identity.registration.verify_key,
        )?;
        let v = snapshot.view;
        assert_eq!((v.incoming.len(), v.outgoing.len()), (1, 1));
        assert!(!v.outgoing[0].same_owner);
        let g = &v.outgoing[0].grant;
        assert_eq!(g.resource, format!("device:{network}:{peer}"));
        assert_eq!(g.services.first().unwrap().port, 443);
        assert_eq!(
            (g.limit.grade, g.limit.seconds, g.limit.grace),
            (Grade::Critical, 10, 2)
        );
        assert_ne!(g.generation, v.incoming[0].grant.generation);
        for op in snapshot.operations {
            stream.applied(network, &views[network], &op).await?;
        }
    }
    let result: Value = update(&posture, json!({"tags":[]}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(result["required_executors"], 2);
    let frame = timeout(Duration::from_secs(5), laptop.rx.message())
        .await??
        .context("missing withdrawal")?;
    let Some(Received::Update(update)) = frame.event else {
        anyhow::bail!("expected withdrawal")
    };
    let snapshot = meshtern::control::Snapshot::verify(
        &update,
        &frame.scope.unwrap(),
        &source.registration.verify_key,
    )?;
    assert!(snapshot.view.incoming.is_empty() && snapshot.view.outgoing.is_empty());
    let operation = result["operation_id"].as_str().unwrap();
    assert!(snapshot.operations.iter().any(|op| op == operation));
    laptop.applied(network, &update, operation).await?;
    let frame = timeout(Duration::from_secs(5), infra.rx.message())
        .await??
        .context("missing final infrastructure withdrawal")?;
    let Some(Received::Welcome(welcome)) = frame.event else {
        anyhow::bail!("expected removed membership")
    };
    assert!(welcome.networks.is_empty());
    assert_eq!(welcome.withdrawals.len(), 1);
    let withdrawal = &welcome.withdrawals[0];
    assert_eq!(withdrawal.network_id, *network);
    assert!(withdrawal.operation_ids.iter().any(|op| op == operation));
    assert!(Stream::connect(&rotated).await.is_err());
    for op in &withdrawal.operation_ids {
        infra
            .event(
                network,
                Event::Applied(Applied {
                    view_seq: withdrawal.view_seq,
                    operation_id: op.clone(),
                    result: Outcome::Applied.into(),
                    ..Default::default()
                }),
            )
            .await?;
    }
    let closed = timeout(Duration::from_secs(3), infra.rx.message())
        .await?
        .unwrap_err();
    assert_eq!(closed.code(), tonic::Code::PermissionDenied);
    let progress = lab
        .store
        .read(|db| changes::status(db, &lab.admin, operation))?;
    assert_eq!(progress.applied_executors, 2);
    assert!(
        progress
            .targets
            .iter()
            .all(|target| target.applied_at.unwrap() - progress.accepted_at < 5000)
    );
    Ok(())
}

#[tokio::test]
async fn owner_expiry_ends_active_sync_and_blocks_rotation_and_announcement() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "setup")?, "expired")?;
    let mut rpc = profile.channel().await?;
    let mut stream = Stream::connect(&profile).await?;
    let snapshot = stream.get(&BTreeMap::new()).await?;
    stream
        .applied(&lab.network, &snapshot[&lab.network], "")
        .await?;
    let expires = now() + 500;
    lab.store.change(|db| {
        db.execute(
            "UPDATE account SET expires=? WHERE id=?",
            params![expires, lab.admin.id],
        )?;
        advance(db, &lab.admin.tenant)?;
        Ok(())
    })?;
    let closed = timeout(Duration::from_secs(3), stream.rx.message())
        .await?
        .unwrap_err();
    assert_eq!(closed.code(), tonic::Code::PermissionDenied);
    assert!(now() >= expires);
    let err = rpc
        .announce(meshtern::wire::Endpoint {
            socket: "192.0.2.12:30001".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(profile.rotate(lab._dir.path()).await.is_err());
    lab.store.read(|db| {
        db.query_row(
            "SELECT 1 FROM device WHERE endpoint IS NULL AND binding=?",
            [profile.registration.binding],
            |_| Ok(()),
        )?;
        Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn a_concurrent_login_is_audited_and_rate_limited_per_certificate() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let key = lab.key(2, "setup")?;
    let profile = lab.profile(&remote, &key, "laptop")?;
    let other = lab.profile(&remote, &key, "other")?;
    let mut active = Stream::connect(&profile).await?;
    for _ in 1..6 {
        active = Stream::connect(&profile).await?;
    }
    let error = Stream::connect(&profile)
        .await
        .err()
        .context("unlimited Sync")?;
    assert_eq!(
        error.downcast_ref::<tonic::Status>().unwrap().code(),
        tonic::Code::ResourceExhausted
    );
    assert_eq!(active.get(&BTreeMap::new()).await?.len(), 1);
    let count = lab.store.read(|db| {
        Ok(db.query_row(
            "SELECT count(*) FROM audit WHERE tenant=? AND actor=? AND action='device.concurrent_login'",
            params![lab.admin.tenant, active.scope.device_id],
            |row| row.get::<_, usize>(0),
        )?)
    })?;
    assert_eq!(count, 5);
    Stream::connect(&other).await?;
    Ok(())
}

#[tokio::test]
async fn one_stream_isolates_memberships_and_individual_receipts() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let client = lab.profile(&remote, &lab.key(1, "setup")?, "multihomed")?;
    let t = &lab.admin.tenant;
    let d = client.registration.device.as_ref().unwrap();
    let n = &lab.network;
    let office = lab.store.change(|db| {
        let office = network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({"name":"second","pool":{"cidr":"10.1.0.0/24"}}))?,
        )?;
        network::join(db, t, &office, d, None)?;
        for op in ["a", "b"] {
            db.execute(
                "INSERT INTO operation VALUES(?,?,?,?,?,1,?)",
                params![t, op, lab.admin.id, id(), id(), now()],
            )?;
            db.execute(
                "INSERT INTO delivery(tenant,operation,device,network) VALUES(?,?,?,?)",
                params![t, op, d, n],
            )?;
        }
        Ok(office)
    })?;
    let mut first = Stream::connect(&client).await?;
    let updates = first.get(&BTreeMap::new()).await?;
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[n].operation_ids, ["a", "b"]);
    first.applied(&office, &updates[&office], "").await?;
    let query = || {
        lab.store.read(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM delivery WHERE applied IS NULL",
                [],
                |r| r.get::<_, u32>(0),
            )?)
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cursors = lab.store.read(|db| {
        Ok(db
            .prepare("SELECT network,applied FROM cursor")?
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?)))?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?)
    })?;
    assert_eq!((cursors[n], cursors[&office]), (0, 1));
    first
        .event(
            n,
            Event::Applied(Applied {
                view_seq: updates[n].view_seq,
                operation_id: "a".into(),
                result: Outcome::Failed as i32,
                reason_code: "network_installation_failed".into(),
            }),
        )
        .await?;
    let retry = timeout(Duration::from_secs(3), first.rx.message())
        .await??
        .unwrap();
    assert_eq!(retry.scope.unwrap().network_id, *n);
    let Received::Update(retry) = retry.event.unwrap() else {
        unreachable!()
    };
    assert!(retry.view_seq > updates[n].view_seq);
    assert_eq!(retry.operation_ids, ["a", "b"]);
    first
        .event(
            &office,
            Event::Probe(Probe {
                nonce: vec![7; 16],
                last_applied_seq: updates[&office].view_seq,
                ..Default::default()
            }),
        )
        .await?;
    let intact = timeout(Duration::from_secs(2), first.rx.message())
        .await??
        .unwrap();
    assert_eq!(intact.scope.unwrap().network_id, office);
    assert!(
        matches!(intact.event, Some(Received::Confirmation(c)) if c.required_seq == updates[&office].view_seq)
    );
    let mut second = Stream::connect(&client).await?;
    let refreshed = second.get(&cursors).await?;
    assert!(first.scope.session_epoch < second.scope.session_epoch);
    assert!(refreshed[n].view_seq > updates[n].view_seq);
    let _ = first.applied(n, &updates[n], "a").await;
    assert!(
        timeout(Duration::from_secs(3), first.rx.message())
            .await?
            .is_err()
    );
    assert_eq!(query()?, 2);
    for _ in 0..2 {
        second.applied(n, &refreshed[n], "a").await?;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(query()?, 1);
    second.applied(n, &refreshed[n], "b").await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(query()?, 0);
    lab.store.change(|db| {
        network::leave(db, t, &office, d)?;
        let rev = advance(db, t)?;
        db.execute(
            "INSERT INTO operation VALUES(?,?,?,?,?,?,?)",
            params![t, "leave", lab.admin.id, id(), id(), rev, now()],
        )?;
        db.execute(
            "INSERT INTO delivery(tenant,operation,device,network) VALUES(?,?,?,?)",
            params![t, "leave", d, office],
        )?;
        Ok(())
    })?;
    lab.store.change(|db| advance(db, t))?;
    let welcome = timeout(Duration::from_secs(3), second.rx.message())
        .await??
        .unwrap();
    assert_eq!(
        welcome.scope.unwrap().session_epoch,
        second.scope.session_epoch
    );
    let Some(Received::Welcome(w)) = welcome.event else {
        anyhow::bail!("Missing withdrawal")
    };
    assert_eq!(w.networks, std::slice::from_ref(n));
    assert_eq!(w.withdrawals.len(), 1);
    assert_eq!(w.withdrawals[0].network_id, office);
    assert_eq!(w.withdrawals[0].operation_ids, ["leave"]);
    second
        .event(
            &office,
            Event::Applied(Applied {
                view_seq: w.withdrawals[0].view_seq,
                operation_id: "leave".into(),
                result: Outcome::Applied as i32,
                reason_code: String::new(),
            }),
        )
        .await?;
    second
        .event(
            n,
            Event::Probe(Probe {
                nonce: vec![8; 16],
                last_applied_seq: refreshed[n].view_seq,
                ..Default::default()
            }),
        )
        .await?;
    let reply = timeout(Duration::from_secs(3), second.rx.message())
        .await??
        .unwrap();
    assert!(matches!(reply.event, Some(Received::Confirmation(_))));
    assert_eq!(query()?, 0);
    std::fs::rename(
        lab._dir.path().join("authority"),
        lab._dir.path().join("offline"),
    )?;
    assert!(
        timeout(Duration::from_secs(3), second.rx.message())
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn unchanged_views_renew_without_writes_and_reconnect_skips_reserved_sequences() -> Result<()>
{
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "invitation")?, "laptop")?;
    let mut stream = Stream::connect(&profile).await?;
    let n = &lab.network;
    let first = stream.get(&BTreeMap::new()).await?.remove(n).unwrap();
    stream.applied(n, &first, "").await?;
    let second = stream.get(&BTreeMap::new()).await?.remove(n).unwrap();
    assert_eq!(second.view_seq, first.view_seq + 1);
    let cursor = || {
        lab.store.read(|db| {
            Ok(db.query_row(
                "SELECT seq, applied, total_changes() FROM cursor",
                [],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, u64>(2)?,
                    ))
                },
            )?)
        })
    };
    let persisted = cursor()?;
    assert_eq!(persisted.1, first.view_seq);
    stream.applied(n, &second, "").await?;
    let third = stream.get(&BTreeMap::new()).await?.remove(n).unwrap();
    assert_eq!(third.view_seq, second.view_seq + 1);
    assert_eq!(cursor()?, persisted);
    let replacement = Stream::connect(&profile)
        .await?
        .get(&BTreeMap::new())
        .await?;
    assert!(replacement[n].view_seq > persisted.0);
    Ok(())
}

#[tokio::test]
async fn legacy_gateway_never_receives_router_services_as_ordinary_device_access() -> Result<()> {
    for (capabilities, expected) in [
        (vec![], vec![]),
        (vec!["router-input-v1"], vec![80]),
        (vec!["router-input-v1", "router-input-v2"], vec![80, 5353]),
    ] {
        gateway_capabilities(&capabilities, &expected).await?;
    }
    Ok(())
}

async fn gateway_capabilities(capabilities: &[&str], expected: &[u16]) -> Result<()> {
    let lab = Lab::new("100.78.0.0/24")?;
    let remote = lab.start().await?;
    let key = lab.key(2, "setup")?;
    let phone = lab.profile(&remote, &key, "phone")?;
    let gateway = lab.profile(&remote, &key, "router")?;
    let network = &lab.network;
    let batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"manage","network":network,"grade":"critical",
            "target":{"kind":"device","device_id":gateway.registration.device,"network":network,"router_access":"virtual"},
            "subjects":{"devices":[phone.registration.device]},"services":[{"protocol":"tcp","port":80},{"protocol":"udp","port":5353}]}},
        {"action":"put_rule","rule":{"id":"other","network":network,
            "target":{"kind":"device","device_id":gateway.registration.device,"network":network},
            "subjects":{"devices":[phone.registration.device]},"services":[{"protocol":"tcp","port":8080}]}}
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    let op = changes::submit(
        &lab.store,
        &lab.admin,
        &id(),
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    let mut stream = Stream::connect(&gateway).await?;
    let update = stream
        .get_with_capabilities(&BTreeMap::new(), capabilities)
        .await?
        .remove(network)
        .unwrap();
    let snapshot = meshtern::control::Snapshot::verify(
        &update,
        &Scope {
            network_id: network.clone(),
            ..stream.scope.clone()
        },
        &gateway.registration.verify_key,
    )?;
    let ports = |managed| {
        snapshot
            .view
            .incoming
            .iter()
            .filter(|entry| entry.router_access.is_some() == managed)
            .flat_map(|entry| entry.grant.services.iter().map(|s| s.port))
            .collect::<Vec<_>>()
    };
    assert_eq!(ports(false), vec![8080]);
    assert_eq!(ports(true), expected);
    stream.applied(network, &update, &op.operation_id).await?;
    stream
        .event(
            network,
            Event::Probe(Probe {
                nonce: vec![1; 16],
                last_applied_seq: update.view_seq,
                ..Default::default()
            }),
        )
        .await?;
    timeout(Duration::from_secs(3), stream.rx.message())
        .await??
        .context("missing probe confirmation")?;
    let receipt = lab
        .store
        .read(|db| changes::status(db, &lab.admin, &op.operation_id))?;
    let supported = capabilities.contains(&"router-input-v2");
    assert_eq!(receipt.applied_executors, usize::from(supported));
    assert_eq!(
        receipt.targets[0].reason.as_deref(),
        (!supported).then_some("ROUTER_UNSUPPORTED")
    );
    Ok(())
}

#[tokio::test]
async fn source_changes_use_reserved_sequences_and_keep_executor_receipts() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let key = lab.key(2, "setup")?;
    let source = lab.profile(&remote, &key, "laptop")?;
    let target = lab.profile(&remote, &key, "storage")?;
    let network = &lab.network;
    let mut stream = Stream::connect(&source).await?;
    let first = stream.get(&BTreeMap::new()).await?.remove(network).unwrap();
    stream.applied(network, &first, "").await?;
    stream
        .event(
            network,
            Event::Probe(Probe {
                nonce: vec![1; 16],
                last_applied_seq: first.view_seq,
                ..Default::default()
            }),
        )
        .await?;
    let confirmation = timeout(Duration::from_secs(3), stream.rx.message())
        .await??
        .unwrap();
    assert!(matches!(
        confirmation.event,
        Some(Received::Confirmation(_))
    ));

    let batch: Batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"read","network":network,"target":{"kind":"device","device_id":target.registration.device,"network":network,"name":"NAS"},
            "subjects":{"devices":[source.registration.device]},"services":[{"protocol":"tcp","port":443}]}}
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    let op = changes::submit(
        &lab.store,
        &lab.admin,
        &id(),
        Mutation::Policy(batch, preview.base_policy_rev),
        now(),
    )?;
    let frame = timeout(Duration::from_secs(3), stream.rx.message())
        .await??
        .unwrap();
    let update = match frame.event {
        Some(Received::Update(update)) => update,
        _ => anyhow::bail!("Expected the source policy update"),
    };
    assert_eq!(op.required_executors, 1);
    assert_eq!(update.view_seq, first.view_seq + 1);
    assert!(update.operation_ids.is_empty());
    stream.applied(network, &update, "").await?;

    let mut executor = Stream::connect(&target).await?;
    let pending = executor
        .get(&BTreeMap::new())
        .await?
        .remove(network)
        .unwrap();
    assert_eq!(pending.operation_ids, [op.operation_id]);
    Ok(())
}

#[tokio::test]
async fn signatures_heartbeats_and_hard_deadlines_survive_replay() -> Result<()> {
    let lab = Lab::new("10.0.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "invitation")?, "laptop")?;
    let mut stream = Stream::connect(&profile).await?;
    let u = stream
        .get(&BTreeMap::new())
        .await?
        .remove(&lab.network)
        .unwrap();
    let scope = Scope {
        network_id: lab.network,
        ..stream.scope
    };
    let key = &profile.registration.verify_key;
    let mut net = Network::default();
    net.enter(scope)?;
    let at = Time::sample();
    let signed = meshtern::control::Snapshot::verify(&u, &net.scope, key)?.issued;
    let mut tampered = u.clone();
    let signature = tampered
        .signed_view
        .rsplit_mut(|&b| b == b'.')
        .next()
        .unwrap();
    signature[0] = match signature[0] {
        b'A' => b'B',
        _ => b'A',
    };
    assert!(meshtern::control::Snapshot::verify(&tampered, &net.scope, key).is_err());
    let mut mismatched = u.clone();
    mismatched.view_seq += 1;
    assert!(meshtern::control::Snapshot::verify(&mismatched, &net.scope, key).is_err());
    assert_eq!(net.install(&u, key, at), Outcome::Failed);
    for skew in [-120_000, 120_000, 0] {
        let local = |ms| Time {
            tick: at.tick + ms,
            wall: signed + skew + ms,
        };
        let install = || -> Result<Network> {
            let mut network = Network::default();
            network.enter(net.scope.clone())?;
            let probe = network.probe(local(0));
            network.confirm(
                &Confirmation {
                    nonce: probe.nonce,
                    required_seq: 0,
                    server_time_ms: signed,
                },
                local(35),
            );
            assert_eq!(network.install(&u, key, local(50)), Outcome::Applied);
            Ok(network)
        };
        let mut adjusted = install()?;
        let limit = Limit {
            grade: Grade::Sensitive,
            seconds: 30,
            grace: 0,
            end: None,
        };
        let mut shifted = local(5_000);
        shifted.wall += 2_000;
        let nonce = adjusted.probe(shifted).nonce;
        adjusted.confirm(
            &Confirmation {
                nonce,
                required_seq: u.view_seq,
                server_time_ms: signed + 7_000,
            },
            shifted,
        );
        let view = adjusted.current.unwrap();
        // The same adjustment observed by both clocks consumes budget exactly once.
        assert_eq!(view.deadline(&limit, shifted), Some(at.tick + 28_000));
        assert_eq!(view.deadline(&limit, local(6_000)), Some(at.tick + 28_000));
        assert!(!view.valid(&limit, local(28_000)));
        let mut network = install()?;
        for grade in [Grade::Critical, Grade::Sensitive, Grade::Ordinary] {
            let limit = Limit {
                grade,
                seconds: grade.lifetime(),
                grace: 0,
                end: None,
            };
            let lifetime = i64::from(grade.lifetime()) * 1000;
            let probe = network.probe(local(lifetime - 100));
            network.confirm(
                &Confirmation {
                    nonce: probe.nonce,
                    required_seq: u.view_seq,
                    server_time_ms: signed + lifetime - 100,
                },
                local(lifetime - 90),
            );
            let live = network.current.as_ref().unwrap();
            assert_eq!(
                live.deadline(&limit, local(lifetime - 1)),
                Some(at.tick + lifetime)
            );
            assert!(!live.valid(&limit, local(lifetime)));
        }
    }
    let clock = |ms| Time {
        tick: at.tick + ms,
        wall: signed + ms,
    };
    let probe = net.probe(clock(0));
    net.confirm(
        &Confirmation {
            nonce: probe.nonce,
            required_seq: 0,
            server_time_ms: signed,
        },
        clock(0),
    );
    assert_eq!(net.install(&u, key, clock(0)), Outcome::Applied);
    let allow = |net: &Network, grade: Grade, grace: u8, ms: i64| {
        net.current.as_ref().unwrap().valid(
            &Limit {
                grade,
                grace,
                seconds: grade.lifetime(),
                end: None,
            },
            clock(ms),
        )
    };
    let confirm = |net: &mut Network, ms| {
        let nonce = net.probe(clock(ms)).nonce;
        net.confirm(
            &Confirmation {
                nonce,
                required_seq: u.view_seq,
                server_time_ms: signed + ms,
            },
            clock(ms + 1),
        );
    };
    confirm(&mut net, 1000);
    let old = net.probe(clock(1500));
    confirm(&mut net, 2000);
    net.confirm(
        &Confirmation {
            nonce: old.nonce,
            required_seq: u.view_seq,
            server_time_ms: signed + 4500,
        },
        clock(4500),
    );
    assert!(allow(&net, Grade::Critical, 0, 4999));
    assert!(!allow(&net, Grade::Critical, 0, 5000));
    for (disconnect, bound) in [(4000, 6000), (9000, 10000)] {
        confirm(&mut net, disconnect - 5);
        net.disconnect(clock(disconnect));
        assert!(!allow(&net, Grade::Critical, 0, disconnect));
        assert!(allow(&net, Grade::Critical, 2, bound - 1));
        assert!(!allow(&net, Grade::Critical, 2, bound));
        net.current.as_mut().unwrap().disconnected = None;
    }
    confirm(&mut net, 9900);
    assert!(!allow(&net, Grade::Critical, 0, 10000));
    net.disconnect(clock(22_000));
    assert_eq!(net.install(&u, key, clock(29_000)), Outcome::Applied);
    for (grade, cut, remaining) in [
        (Grade::Ordinary, 280_000, 20_000),
        (Grade::Sensitive, 22_000, 8_000),
    ] {
        net.current.as_mut().unwrap().disconnected = None;
        net.disconnect(clock(cut));
        let limit = Limit {
            grade,
            grace: 0,
            seconds: grade.lifetime(),
            end: None,
        };
        let deadline = net
            .current
            .as_ref()
            .unwrap()
            .deadline(&limit, clock(cut))
            .unwrap();
        assert_eq!(deadline - clock(cut).tick, remaining);
        let end = i64::from(grade.lifetime()) * 1000;
        assert!(allow(&net, grade, 0, end - 1));
        assert!(!allow(&net, grade, 0, end));
    }
    let live = net.current.as_ref().unwrap();
    let l = Limit {
        grade: Grade::Ordinary,
        seconds: 300,
        grace: 0,
        end: None,
    };
    assert!(live.valid(
        &l,
        Time {
            wall: at.wall + 25_072,
            tick: at.tick + 23_814
        }
    ));
    assert!(!live.valid(
        &l,
        Time {
            wall: at.wall - 1000,
            tick: at.tick + 5000
        }
    ));
    assert!(!live.valid(
        &l,
        Time {
            wall: at.wall + 310000,
            tick: at.tick + 1000
        }
    ));
    let mut tampered = u.clone();
    tampered.operation_ids.push("unsigned".into());
    assert_eq!(net.install(&tampered, key, at), Outcome::ResyncRequired);
    ensure!(net.current.unwrap().suspended);
    Ok(())
}

#[cfg(all(unix, feature = "engine"))]
#[tokio::test]
async fn direct_status_upgrades_tcp_to_udp_without_disconnect() -> Result<()> {
    use meshtern::engine::{Action, mobile::Tunnel};

    let lab = Lab::new("100.72.1.0/24")?;
    let mut remote = lab.start().await?;
    remote.grpc = remote.grpc.replace("localhost", "127.0.0.1");
    let key = lab.key(2, "setup")?;
    let source = lab.profile(&remote, &key, "source")?;
    let target = lab.profile(&remote, &key, "target")?;
    let set_transports = |protocols: &str| {
        lab.store.change(|db| {
            db.execute(
                "UPDATE device SET transports=? WHERE tenant=? AND id=?",
                params![protocols, lab.admin.tenant, source.registration.device],
            )?;
            advance(db, &lab.admin.tenant)
        })
    };
    set_transports(r#"["tcp"]"#)?;
    let batch: Batch = serde_json::from_value(json!({"changes":[
        {"action":"put_rule","rule":{"id":"read","network":lab.network,"target":{"kind":"device","device_id":target.registration.device,"network":lab.network,"name":"Files"},
            "subjects":{"devices":[source.registration.device]},"services":[{"protocol":"tcp","port":1,"last":65535}]}}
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
    let client_home = tempfile::tempdir()?;
    let server_home = tempfile::tempdir()?;
    source.save(client_home.path())?;
    target.save(server_home.path())?;
    let mut client = Tunnel::prepare(client_home.path(), Default::default()).await?;
    let server = Tunnel::prepare(server_home.path(), Default::default()).await?;
    timeout(Duration::from_secs(12), async {
        let mut upgrading = false;
        loop {
            let status = client.execute(Action::Status).await?;
            let service = &status["services"][0];
            if upgrading {
                assert_eq!(service["path"], "direct");
                if service["transport"] == "udp" {
                    assert!(matches!(
                        service["direct_kind"].as_str(),
                        Some("lan" | "public")
                    ));
                    return Ok::<_, anyhow::Error>(());
                }
            }
            if service["transport"] == "tcp" && !upgrading {
                assert_eq!(service["path"], "direct");
                set_transports(r#"["udp","tcp"]"#)?;
                upgrading = true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    let report = client
        .execute(Action::Diagnose {
            resource: Some(format!(
                "device:{}:{}",
                lab.network,
                target.registration.device.as_ref().unwrap()
            )),
        })
        .await?;
    assert_eq!(report["status"], "path_ready", "{report}");
    assert_eq!(report["target_probe"]["reason"], "ok");
    assert_eq!(report["target_probe"]["path"], "direct");
    assert_eq!(report["target_probe"]["transport"], "udp");
    assert!(report["target_probe"]["tcp_probe"].is_null());
    assert!(report["target_probe"]["tunnel_rtt_ms"].is_u64());
    assert_eq!(report["checks"].as_array().unwrap().len(), 4);
    assert_eq!(report["checks"][3]["status"], "ok");
    assert_eq!(report["netcheck"]["addresses"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["netcheck"]["local_transports"],
        json!(["udp", "tcp"])
    );
    assert_eq!(report["netcheck"]["relays"], json!([]));
    let denied = client
        .execute(Action::Diagnose {
            resource: Some("unlisted".into()),
        })
        .await?;
    assert_eq!(denied["target_probe"]["reason"], "not_authorized");
    assert_eq!(denied["target_probe"]["address"], "");
    let idle = client.execute(Action::Diagnose { resource: None }).await?;
    assert_eq!(idle["status"], "no_target");
    assert!(idle.get("target_probe").is_none());
    client.stop().await;
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn grace_reconnect_retries_with_old_proof_then_revoke_invalidates_both_slots() -> Result<()> {
    let (lab, original, _, _) = employee_fixture().await?;
    let home = tempfile::tempdir()?;
    original.rotate(home.path()).await?;
    let lost = Profile::load(home.path())?;
    let device = original.registration.device.as_deref().unwrap();
    lab.store
        .change(|db| meshtern::enroll::set_status(db, &lab.admin, device, "disabled"))?;
    let error = Stream::connect(&original)
        .await
        .err()
        .context("Disabled device connected")?;
    let status = error
        .downcast_ref::<tonic::Status>()
        .context("Missing gRPC status")?;
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(status.message(), "DEVICE_DISABLED");
    lab.store
        .change(|db| meshtern::enroll::set_status(db, &lab.admin, device, "active"))?;
    let mut grace = Stream::connect(&original).await?;
    original.list_networks().await?;
    let update = grace.get(&BTreeMap::new()).await?;
    let scope = Scope {
        network_id: lab.network.clone(),
        ..grace.scope.clone()
    };
    assert!(
        meshtern::lease::Snapshot::verify(
            &update[&lab.network],
            &scope,
            &original.registration.verify_key
        )?
        .rotate_requested
    );
    original.rotate(home.path()).await?;
    let current = Profile::load(home.path())?;
    assert!(Stream::connect(&lost).await.is_err());
    let _stream = Stream::connect(&current).await?;
    assert!(Stream::connect(&original).await.is_err());
    lab.store.read(|db| {
        assert!(db.query_row(
            "SELECT prev_fingerprint IS NULL AND prev_expires IS NULL AND prev_csr IS NULL
            AND prev_data_key IS NULL AND rotate_requested=0 FROM device",
            [],
            |r| r.get::<_, bool>(0)
        )?);
        Ok(())
    })?;
    current.rotate(home.path()).await?;
    let latest = Profile::load(home.path())?;
    lab.store.change(|db| {
        meshtern::enroll::set_status(
            db,
            &lab.admin,
            current.registration.device.as_deref().unwrap(),
            "revoked",
        )
    })?;
    assert!(Stream::connect(&current).await.is_err());
    assert!(Stream::connect(&latest).await.is_err());
    assert!(current.list_networks().await.is_err());
    Ok(())
}

#[cfg(all(unix, feature = "engine"))]
#[tokio::test]
async fn online_engine_obeys_center_rotation_policy_with_a_short_lived_certificate() -> Result<()> {
    use meshtern::engine::{Action, mobile::Tunnel};
    use rcgen::{CertificateParams, CertificateSigningRequestParams, KeyPair};

    let lab = Lab::new("10.12.0.0/24")?;
    let mut remote = lab.start().await?;
    // Rotation must use the existing mTLS channel even when HTTPS is unavailable.
    remote.https = "https://127.0.0.1:0".into();
    let mut profile = lab.profile(&remote, &lab.key(1, "setup")?, "short")?;
    let issuer: Value =
        serde_json::from_slice(&std::fs::read(lab._dir.path().join("issuer.json"))?)?;
    let key = KeyPair::from_pem(issuer["ca"].as_str().unwrap())?;
    let ca = CertificateParams::from_ca_cert_pem(&remote.ca)?.self_signed(&key)?;
    let mut request = CertificateSigningRequestParams::from_pem(&profile.intent.csr)?;
    request.params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(10);
    let short = request.signed_by(&ca, &key)?;
    let expiry = meshtern::identity::cert_metadata(&short.pem())?.not_after;
    profile.registration.certificate = Some(short.pem());
    assert!(profile.needs_rotation(now(), 30));
    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET cert=?,fingerprint=?,cert_not_after=?",
            params![short.pem(), meshtern::store::digest(short.der()), expiry],
        )?;
        db.execute("UPDATE settings SET auto_rotate_certs=0", [])?;
        Ok(())
    })?;
    let home = tempfile::tempdir()?;
    profile.save(home.path())?;
    let mut tunnel = Tunnel::prepare(home.path(), Default::default()).await?;
    for binding in [1, 2] {
        timeout(Duration::from_secs(10), async {
            loop {
                let status = tunnel.execute(Action::Status).await?;
                if status["control_online"] == true
                    && Profile::load(home.path())?.registration.binding == binding
                {
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await??;
        if binding == 1 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(Profile::load(home.path())?.registration.binding, 1);
            lab.store.change(|db| {
                db.execute("UPDATE settings SET auto_rotate_certs=1", [])?;
                Ok(())
            })?;
            tunnel.reconnect(Default::default());
        }
    }
    tunnel.stop().await;
    Ok(())
}

#[tokio::test]
async fn expired_grace_cannot_open_or_rotate_and_automatic_hints_obey_settings() -> Result<()> {
    let lab = Lab::new("10.12.0.0/24")?;
    let remote = lab.start().await?;
    let profile = lab.profile(&remote, &lab.key(1, "setup")?, "test")?;
    for enabled in [false, true] {
        lab.store.change(|db| {
            db.execute("UPDATE device SET cert_not_after=?", [now() + 1000])?;
            db.execute("UPDATE settings SET auto_rotate_certs=?", [enabled])?;
            Ok(())
        })?;
        let mut stream = Stream::connect(&profile).await?;
        let update = stream.get(&BTreeMap::new()).await?;
        let scope = Scope {
            network_id: lab.network.clone(),
            ..stream.scope.clone()
        };
        assert_eq!(
            meshtern::lease::Snapshot::verify(
                &update[&lab.network],
                &scope,
                &profile.registration.verify_key
            )?
            .rotate_requested,
            enabled
        );
    }
    let home = tempfile::tempdir()?;
    profile.rotate(home.path()).await?;
    lab.store.write(|db| {
        db.execute("UPDATE device SET prev_expires=?", [now()])?;
        Ok(())
    })?;
    assert!(Stream::connect(&profile).await.is_err());
    let before: i64 = lab
        .store
        .read(|db| Ok(db.query_row("SELECT count(*) FROM challenge", [], |r| r.get(0))?))?;
    assert_eq!(
        profile
            .channel()
            .await?
            .challenge(meshtern::wire::Empty {})
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    let after: i64 = lab
        .store
        .read(|db| Ok(db.query_row("SELECT count(*) FROM challenge", [], |r| r.get(0))?))?;
    assert_eq!(before, after);
    assert!(profile.rotate(home.path()).await.is_err());
    let _stream = Stream::connect(&Profile::load(home.path())?).await?;
    Ok(())
}

#[tokio::test]
async fn webhook_receives_committed_transitions_without_following_redirects() -> Result<()> {
    use axum::{
        Router,
        http::{HeaderMap, StatusCode},
        response::Redirect,
        routing::post,
    };
    use hmac::{Hmac, Mac};
    use meshtern::{enroll, identity::Keys};
    if std::env::var("MESHTERN_ALLOW_LOOPBACK_WEBHOOKS").as_deref() != Ok("1") {
        let child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "webhook_receives_committed_transitions_without_following_redirects",
                "--nocapture",
            ])
            .env("MESHTERN_ALLOW_LOOPBACK_WEBHOOKS", "1")
            .status()?;
        ensure!(child.success());
        return Ok(());
    }
    let lab = Lab::new("100.64.0.0/24")?;
    let (remote, center) = lab.start_with_center().await?;
    let http = remote.http()?;
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let tenant = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let base = format!("{tenant}/webhooks");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let destination = format!("http://{}", listener.local_addr()?);
    let (tx, mut rx) = mpsc::channel(32);
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let router = Router::new()
        .route(
            "/redirect",
            post(|| async { Redirect::temporary("/receive") }),
        )
        .route(
            "/receive",
            post(move |headers: HeaderMap, body: String| {
                let tx = tx.clone();
                let count = count.clone();
                async move {
                    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"secret").unwrap();
                    mac.update(body.as_bytes());
                    let signature = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
                    assert_eq!(
                        headers["x-meshtern-signature-256"],
                        format!("sha256={signature}")
                    );
                    let item: Value = serde_json::from_str(&body).unwrap();
                    tx.send(item["event"].as_str().unwrap().to_owned())
                        .await
                        .unwrap();
                    if item["event"] == "device.pending"
                        && count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0
                    {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    StatusCode::NO_CONTENT
                }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let input = |path: &str| {
        json!({"url":format!("{destination}/{path}?token=hidden"),"name":"local","secret":"secret",
        "events":["device.pending","device.revoked","satellite.offline","auth.failed_burst"]})
    };
    let hook: Value = http
        .post(&base)
        .bearer_auth(&token)
        .json(&input("redirect"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let item = format!("{base}/{}", hook["id"].as_str().unwrap());
    let test = async || -> Result<Value> {
        Ok(http
            .post(format!("{item}/test"))
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    };
    assert_eq!(
        test().await?,
        json!({"ok":false,"status":307,"error":"HTTP error"})
    );
    assert!(rx.try_recv().is_err());
    http.put(&item)
        .bearer_auth(&token)
        .json(&input("receive"))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(test().await?, json!({"ok":true,"status":204,"error":null}));
    let list: Value = http
        .get(&base)
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(list["webhooks"][0]["last_status"], 204);
    assert!(list["webhooks"][0]["last_sent_at"].is_i64());
    let mut expect = async |name: &str| -> Result<()> {
        assert_eq!(
            timeout(Duration::from_secs(5), rx.recv()).await?.unwrap(),
            name
        );
        Ok(())
    };
    expect("webhook.test").await?;
    let manual = lab.store.change(|db| {
        enroll::issue_key(
            db,
            &lab.admin,
            &enroll::KeyInput {
                owner: lab.admin.id.clone(),
                networks: [lab.network.clone()].into(),
                kind: "setup".into(),
                expires: Some(now() + 60_000),
                uses: 1,
                manual: true,
            },
        )
    })?;
    let keys = Keys::generate()?;
    for _ in 0..2 {
        assert_eq!(lab.register(&manual, &keys, "waiting")?.status, "pending");
    }
    expect("device.pending").await?;
    expect("device.pending").await?;
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    http.post(&base)
        .bearer_auth(&token)
        .json(
            &json!({"name":"slow","url":format!("http://{}/", slow.local_addr()?),
            "events":["satellite.offline"]}),
        )
        .send()
        .await?
        .error_for_status()?;
    let profile = lab.profile(&remote, &lab.key(1, "setup")?, "satellite")?;
    let device = profile.registration.device.as_ref().unwrap();
    lab.store.change(|db| {
        db.execute("UPDATE device SET tags='[\"relay\"]' WHERE id=?", [device])?;
        advance(db, &lab.admin.tenant)
    })?;
    let mut stream = Stream::connect(&profile).await?;
    let update = stream
        .get(&BTreeMap::new())
        .await?
        .remove(&lab.network)
        .unwrap();
    stream
        .event(
            &lab.network,
            Event::Probe(Probe {
                nonce: vec![1; 16],
                last_applied_seq: update.view_seq,
                ..Default::default()
            }),
        )
        .await?;
    let ack = timeout(Duration::from_secs(3), stream.rx.message())
        .await??
        .unwrap();
    assert!(matches!(ack.event, Some(Received::Confirmation(_))));
    center.record_telemetry()?;
    let _replacement = Stream::connect(&profile).await?;
    center.record_telemetry()?;
    center.record_telemetry()?;
    expect("satellite.offline").await?;
    let (mut stalled, _) = timeout(Duration::from_secs(2), slow.accept()).await??;
    let aborted: meshtern::error::Result<()> = lab.store.change(|db| {
        enroll::set_status(db, &lab.admin, device, "revoked")?;
        Err(meshtern::error::DENIED)
    });
    assert!(aborted.is_err());
    for _ in 0..2 {
        changes::submit(
            &lab.store,
            &lab.admin,
            "revoke-once",
            Mutation::Revoke(device.clone()),
            now(),
        )?;
    }
    // The next event must reach the healthy endpoint before the stalled request times out.
    timeout(Duration::from_secs(2), expect("device.revoked")).await??;
    tokio::io::AsyncWriteExt::write_all(&mut stalled, b"HTTP/1.1 204 No Content\r\n\r\n").await?;
    http.put(format!("{tenant}/settings"))
        .bearer_auth(&token)
        .json(&json!({"captcha_mode":"always","login_rate_per_min":5}))
        .send()
        .await?
        .error_for_status()?;
    for i in 0..7 {
        let result = http
            .post(format!("{}/api/v1/login", remote.https))
            .json(&json!({"login":"owner","password":"invalid"}))
            .send()
            .await?;
        assert_eq!(result.status(), if i < 5 { 401 } else { 429 });
    }
    expect("auth.failed_burst").await?;
    let metrics: Value = http
        .post(format!("{tenant}/settings/metrics/token"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let body = http
        .get(format!("{}/metrics", remote.https))
        .bearer_auth(metrics["token"].as_str().unwrap())
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(body.contains("meshtern_auth_denied_total 7\n"));
    assert!(
        timeout(Duration::from_millis(300), rx.recv())
            .await
            .is_err()
    );
    server.abort();
    Ok(())
}

#[cfg(all(unix, feature = "engine"))]
#[tokio::test]
async fn two_warm_relays_fail_over_prefer_direct_and_withdraw_in_five_seconds() -> Result<()> {
    use meshtern::engine::{Action, mobile::Tunnel};
    let lab = Lab::new("100.78.1.0/24")?;
    let mut remote = lab.start().await?;
    remote.grpc = remote.grpc.replace("localhost", "127.0.0.1");
    let key = lab.key(4, "setup")?;
    let source = lab.profile(&remote, &key, "client")?;
    let target = lab.profile(&remote, &key, "server")?;
    let east = lab.profile(&remote, &key, "east")?;
    let west = lab.profile(&remote, &key, "west")?;
    lab.store.change(|db| {
        db.execute(
            r#"UPDATE device SET tags='["relay"]' WHERE name IN ('east','west')"#,
            [],
        )?;
        db.execute(
            r#"UPDATE device SET transports='["tcp"]' WHERE name='client'"#,
            [],
        )?;
        db.execute(
            r#"UPDATE device SET transports='["udp"]' WHERE name='server'"#,
            [],
        )?;
        advance(db, &lab.admin.tenant)
    })?;
    let policy = |change: Value| -> Result<changes::Progress> {
        let batch = serde_json::from_value(json!({"changes":[change]}))?;
        let preview = lab
            .store
            .read(|db| changes::preview(db, &lab.admin, &batch))?;
        Ok(changes::submit(
            &lab.store,
            &lab.admin,
            &id(),
            Mutation::Policy(batch, preview.base_policy_rev),
            now(),
        )?)
    };
    policy(
        json!({"action":"put_rule","rule":{"id":"read","network":lab.network,
        "target":{"kind":"device","device_id":target.registration.device,"network":lab.network,"name":"NAS"},
        "subjects":{"devices":[source.registration.device]},"services":[{"protocol":"tcp","port":443}]}}),
    )?;
    let home = tempfile::tempdir()?;
    let start = async |profile: &Profile| -> Result<Tunnel> {
        let path = home.path().join(&profile.intent.name);
        std::fs::create_dir(&path)?;
        profile.save(&path)?;
        Tunnel::prepare(&path, Default::default()).await
    };
    let mut east_node = start(&east).await?;
    let mut west_node = start(&west).await?;
    let mut server = start(&target).await?;
    let mut client = start(&source).await?;
    let forwarded = async |node: &mut Tunnel| -> Result<u64> {
        Ok(
            node.execute(Action::Diagnose { resource: None }).await?["relay_forwarded"]
                .as_u64()
                .unwrap(),
        )
    };
    let pause = || tokio::time::sleep(Duration::from_millis(50));
    let selected = timeout(Duration::from_secs(15), async {
        loop {
            let status = client.execute(Action::Status).await?;
            let service = &status["services"][0];
            if service["path"] == "relay"
                && forwarded(&mut east_node).await? >= 4
                && forwarded(&mut west_node).await? >= 4
            {
                assert!(service["latency_ms"].is_i64());
                return Ok::<_, anyhow::Error>(service["relay_name"].as_str().unwrap().to_owned());
            }
            pause().await;
        }
    })
    .await??;
    let (primary, replacement) = match selected.as_str() {
        "east" => (&mut east_node, "west"),
        "west" => (&mut west_node, "east"),
        _ => anyhow::bail!("unexpected relay name"),
    };
    primary.execute(Action::Disconnect).await?;
    let wait_path = async |client: &mut Tunnel, path: &str, name: Option<&str>| -> Result<()> {
        loop {
            let status = client.execute(Action::Status).await?;
            let service = &status["services"][0];
            if service["path"] == path && service["relay_name"] == json!(name) {
                return Ok(());
            }
            pause().await;
        }
    };
    timeout(
        Duration::from_secs(5),
        wait_path(&mut client, "relay", Some(replacement)),
    )
    .await??;
    primary.execute(Action::Connect).await?;
    lab.store.change(|db| {
        db.execute(
            r#"UPDATE device SET transports='["udp","tcp"]' WHERE name='client'"#,
            [],
        )?;
        advance(db, &lab.admin.tenant)
    })?;
    timeout(
        Duration::from_secs(12),
        wait_path(&mut client, "direct", None),
    )
    .await??;
    let initial = [
        forwarded(&mut east_node).await?,
        forwarded(&mut west_node).await?,
    ];
    timeout(Duration::from_secs(12), async {
        while forwarded(&mut east_node).await? <= initial[0]
            || forwarded(&mut west_node).await? <= initial[1]
        {
            pause().await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let start = tokio::time::Instant::now();
    let revoke = policy(json!({"action":"remove_rule","rule_id":"read"}))?;
    assert_eq!(revoke.required_executors, 3);
    timeout(Duration::from_secs(5), async {
        for node in [&mut client, &mut server, &mut east_node, &mut west_node] {
            loop {
                let report = node.execute(Action::Diagnose { resource: None }).await?;
                if report["links"] == 0 && report["netcheck"]["relays"] == json!([]) {
                    break;
                }
                pause().await;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(start.elapsed() <= Duration::from_secs(5));
    for node in [client, server, east_node, west_node] {
        node.stop().await;
    }
    Ok(())
}
