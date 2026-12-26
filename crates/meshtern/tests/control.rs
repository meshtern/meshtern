mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::{Context, Result, ensure};
use common::Lab;
use meshtern::{
    changes::{self, Batch, Mutation},
    client::Profile,
    lease::{Network, Time},
    network,
    policy::{Grade, Limit},
    store::{id, now},
    wire::{
        AgentFrame, Applied, CenterFrame, Confirmation, Probe, Resume, Scope, ViewUpdate,
        agent_frame::Event, applied::Result as Outcome, center_frame::Event as Received,
    },
};
use rusqlite::params;
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};
use tokio::{sync::mpsc, time::timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Streaming;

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
        let mut updates = BTreeMap::new();
        for n in &self.networks {
            self.event(
                n,
                Event::Resume(Resume {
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
        {"action":"put_resource","resource":{"id":"nas","name":"NAS","network":network,
            "executors":[target.registration.device]}},
        {"action":"put_rule","rule":{"id":"read","network":network,"resource":"nas",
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
    assert_eq!(net.install(&u, key, at), Outcome::Applied);
    let signed = net.current.as_ref().unwrap().issued;
    let clock = |ms| Time {
        tick: at.tick + signed - at.wall + ms,
        wall: signed + ms,
    };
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
