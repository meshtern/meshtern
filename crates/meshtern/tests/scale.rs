//! Live single-tenant control-plane lab. Run explicitly with --ignored --nocapture.
mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::{Result, bail, ensure};
use common::Lab;
use meshtern::{
    changes::{self, Batch, Mutation},
    client::{self, Profile, State},
    lease::Time,
    policy::Policy,
    store::{id, now},
};
use serde_json::{Value, json};
use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{task::JoinHandle, time::sleep};

struct Subscriber {
    profile: Arc<Profile>,
    state: State,
    task: JoinHandle<Result<()>>,
}

fn connect(profile: Arc<Profile>, state: State) -> Subscriber {
    let p = profile.clone();
    let s = state.clone();
    let task = tokio::spawn(async move { client::sync(&p, &s, |_| Ok(())).await });
    Subscriber {
        profile,
        state,
        task,
    }
}

async fn ready(clients: &[Subscriber], session: u64, network: &str) -> Result<u128> {
    let start = Instant::now();
    loop {
        let at = Time::sample();
        let mut count = 0;
        for c in clients {
            ensure!(!c.task.is_finished(), "Stream ended during connection");
            let s = c.state.read();
            if s.session >= session
                && s.by_id
                    .get(network)
                    .and_then(|n| n.current.as_ref())
                    .is_some_and(|v| v.online(at))
            {
                count += 1
            }
        }
        if count == clients.len() {
            return Ok(start.elapsed().as_millis());
        }
        if start.elapsed() > Duration::from_secs(90) {
            bail!("Ready timeout: {count} online")
        }
        sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(target_os = "linux")]
fn metrics() -> Result<Value> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let cols: Vec<_> = stat.split_whitespace().collect();
    let writes = fs::read_to_string("/proc/self/io")?
        .lines()
        .find_map(|l| l.strip_prefix("write_bytes: ")?.parse::<u64>().ok());
    Ok(
        json!({"cpu_ticks":cols[13].parse::<u64>()?+cols[14].parse::<u64>()?,"rss_pages":cols[23].parse::<u64>()?,"write_bytes":writes}),
    )
}

#[cfg(not(target_os = "linux"))]
fn metrics() -> Result<Value> {
    Ok(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Runs a wall-clock mTLS control load with live renewals"]
async fn steady_sessions() -> Result<()> {
    let count: usize = std::env::var("MESHTERN_NODES")
        .unwrap_or("1000".into())
        .parse()?;
    let duration: u64 = std::env::var("MESHTERN_SECONDS")
        .unwrap_or("1800".into())
        .parse()?;
    ensure!(count >= 10);
    let lab = Lab::new("100.72.0.0/16")?;
    let remote = lab.start().await?;
    let separate = Lab::organization(
        lab.store.clone(),
        lab._dir.clone(),
        "Other",
        "100.72.0.0/16",
    )?;
    let isolated = separate.profile(&remote, &separate.key(1, "setup")?, "client-0")?;
    let key = lab.key(count as u32, "setup")?;
    let network = &lab.network;
    let profiles = (0..count)
        .map(|idx| {
            lab.profile(&remote, &key, &format!("client-{idx}"))
                .map(Arc::new)
        })
        .collect::<Result<Vec<_>>>()?;
    let device = |idx: usize| profiles[idx].registration.device.as_ref().unwrap();
    let mut actions = Vec::new();
    for i in 0..5 {
        let name = format!("peer-{i}");
        actions.push(json!({"action":"put_resource","resource":{"id":name,"name":name,"network":network,"executors":[device(i)]}}));
        actions.push(
            json!({"action":"put_rule","rule":{"id":name,"network":network,"resource":name,
            "subjects":{"devices":[device(5)]},"services":[{"protocol":"tcp","port":18443}]}}),
        );
    }
    let submit = |changes: Vec<Value>| -> Result<_> {
        let b: Batch = serde_json::from_value(json!({"changes":changes}))?;
        let started = Instant::now();
        let preview = lab.store.read(|db| changes::preview(db, &lab.admin, &b))?;
        let op = changes::submit(
            &lab.store,
            &lab.admin,
            &id(),
            Mutation::Policy(b, preview.base_policy_rev),
            now(),
        )?;
        let compiled = lab
            .store
            .read(|db| Policy::load(db, &lab.admin.tenant)?.compile(now()))?;
        let start = Instant::now();
        let views = lab
            .store
            .read(|db| Policy::load(db, &lab.admin.tenant)?.compile(now()))?;
        let micros = start.elapsed().as_micros();
        let bytes = views
            .views
            .values()
            .map(|v| serde_json::to_vec(v).unwrap().len())
            .sum::<usize>();
        println!(
            "{}",
            json!({"event":"compile","usec":micros,"all_view_bytes":bytes,"executors":op.required_executors,
            "txn_and_preview_ms":started.elapsed().as_millis(),"subjects":compiled.reasons.len()})
        );
        Ok((compiled, op))
    };
    let (sparse, _) = submit(actions)?;
    ensure!(
        sparse.views[&(device(5).clone(), network.clone())]
            .outgoing
            .len()
            == 5
    );
    ensure!(
        sparse.views[&(device(6).clone(), network.clone())]
            .outgoing
            .is_empty()
    );
    drop(sparse);
    let control = connect(Arc::new(isolated), State::default());
    ready(std::slice::from_ref(&control), 1, &separate.network).await?;
    let isolated_view = || {
        let state = control.state.read();
        let net = &state.by_id[&separate.network];
        let view = net.current.as_ref().unwrap();
        ensure!(net.scope.tenant_id == separate.admin.tenant && state.by_id.len() == 1);
        ensure!(
            view.view.outgoing.is_empty()
                && view.view.incoming.is_empty()
                && view.view.transit.is_empty()
        );
        ensure!(
            !control.task.is_finished() && view.online(Time::sample()),
            "Comparison tenant offline"
        );
        Ok::<_, anyhow::Error>(view.view.local.address)
    };
    let mut clients = Vec::new();
    for p in &profiles {
        clients.push(connect(p.clone(), State::default()));
        if clients.len() % 20 == 0 {
            sleep(Duration::from_millis(100)).await;
        }
    }
    let elapsed = ready(&clients, 1, network).await?;
    ensure!(
        isolated_view()?
            == clients[0].state.read().by_id[network]
                .current
                .as_ref()
                .unwrap()
                .view
                .local
                .address
    );
    let start = Instant::now();
    let mut next = 0;
    let mut failures = 0;
    let mut minimum = count;
    let mut stale = 0;
    let mut missed = 0;
    let mut comparison_writes = 0;
    println!(
        "{}",
        json!({"event":"ready","count":count,"comparison_clients":1,"same_address":true,"ready_tail_ms":elapsed,"time_ms":now()})
    );
    loop {
        if comparison_writes <= start.elapsed().as_secs() {
            separate.store.change(|db| {
                meshtern::store::advance(db, &separate.admin.tenant)?;
                Ok(())
            })?;
            comparison_writes += 1;
        }
        let mut active = 0;
        let mut probes = 0;
        let mut confirmations = 0;
        let mut in_flight = 0;
        let mut views = 0;
        let mut expired = 0;
        let mut first_gap = None;
        let at = Time::sample();
        for c in &clients {
            let state = c.state.read();
            let n = &state.by_id[network];
            let live = n.current.as_ref().unwrap();
            let available = live.online(Time::sample()) && !c.task.is_finished();
            if available {
                active += 1;
            }
            if !available && first_gap.is_none() {
                first_gap = Some(c);
            }
            if at.wall - live.issued >= 300_000 {
                expired += 1;
            }
            probes += n.probes;
            confirmations += n.confirmations;
            in_flight += n.probe_times.len();
            views += n.last_seq;
        }
        isolated_view()?;
        minimum = minimum.min(active);
        if let Some(gap) = first_gap
            && failures == 0
        {
            let state = gap.state.read();
            let live = state.by_id[network].current.as_ref().unwrap();
            println!(
                "{}",
                json!({"event":"gap","tick_delta":at.tick-live.received.tick,"wall_delta":at.wall-live.received.wall,
                "confirmed_age":live.last_confirmed.map(|v|at.tick-v),"suspended":live.suspended,
                "disconnected":live.disconnected,"stopped":gap.task.is_finished(),"active":active,
                "seq":live.seq,"elapsed_s":start.elapsed().as_secs()})
            );
        }
        failures += count - active;
        stale += expired;
        let elapsed = start.elapsed().as_secs();
        if elapsed >= next || elapsed >= duration {
            println!(
                "{}",
                json!({"event":"sample","elapsed_s":elapsed,"active":active,"probes":probes,
                "confirmations":confirmations,"in_flight":in_flight,"snapshots":views,
                "expired":expired,"process":metrics()?})
            );
            next += 10;
        }
        if elapsed >= duration {
            for c in &clients {
                let state = c.state.read();
                let n = &state.by_id[network];
                missed += n.probes - n.confirmations - n.probe_times.len() as u64;
            }
            break;
        }
        sleep(Duration::from_millis(250)).await;
    }
    println!(
        "{}",
        json!({"event":"steady","duration_s":duration,"min_online":minimum,"unavailable_observations":failures,
            "expired_snapshot_observations":stale,"unanswered":missed}),
    );
    let reconnect = count.min(100);
    for c in clients.iter_mut().take(reconnect) {
        c.task.abort();
    }
    for c in clients.iter_mut().take(reconnect) {
        let _ = (&mut c.task).await;
        c.state.write().disconnect(Time::sample());
        *c = connect(c.profile.clone(), c.state.clone());
    }
    let resume = ready(&clients[..reconnect], 2, network).await?;
    println!(
        "{}",
        json!({"event":"reconnect","count":reconnect,"resume_ms":resume})
    );
    let (dense, change) = submit(vec![
        json!({"action":"put_rule","rule":{"id":"peer-0","network":network,"resource":"peer-0",
        "subjects":{},"services":[{"protocol":"tcp","port":18443}]}}),
    ])?;
    let fanout = Instant::now();
    ensure!(change.required_executors == 1);
    let mut report_at = 0;
    loop {
        let mut matched = 0;
        let mut stopped = 0;
        for c in &clients {
            let state = c.state.read();
            let live = state.by_id[network].current.as_ref().unwrap();
            let v = &live.view;
            if live.online(Time::sample())
                && v == &dense.views[&(v.local.device.clone(), network.clone())]
            {
                matched += 1;
            }
            if c.task.is_finished() {
                stopped += 1;
            }
        }
        let elapsed = fanout.elapsed().as_millis();
        if elapsed >= report_at || stopped > 0 {
            println!(
                "{}",
                json!({"event":"fanout","elapsed_ms":elapsed,"matched":matched,"stopped":stopped})
            );
            report_at = elapsed + 1000;
        }
        if let Some(client) = clients.iter_mut().find(|c| c.task.is_finished()) {
            (&mut client.task).await??;
            bail!("Stream ended during fan-out");
        }
        if matched == count {
            let progress = lab
                .store
                .read(|db| changes::status(db, &lab.admin, &change.operation_id))?;
            if progress.applied_executors == change.required_executors {
                println!(
                    "{}",
                    json!({"event":"receipt","required":change.required_executors,
                    "applied":progress.applied_executors,"matched":matched,"ack_ms":progress.targets[0].applied_at.unwrap()-change.accepted_at})
                );
                break;
            }
        }
        ensure!(
            fanout.elapsed() < Duration::from_secs(45),
            "Dense view timeout"
        );
        sleep(Duration::from_millis(20)).await;
    }
    isolated_view()?;
    control.task.abort();
    println!(
        "{}",
        json!({"event":"result","comparison_clients":1,"comparison_grants":0,"comparison_writes":comparison_writes,"duration_s":duration,"min_online":minimum,"unavailable_observations":failures,
        "expired_snapshot_observations":stale,"unanswered":missed,"reconnected":reconnect,
        "resume_ms":resume,"fanout_ms":fanout.elapsed().as_millis(),"end_ms":now()})
    );
    for c in clients {
        c.task.abort();
    }
    ensure!(
        failures == 0 && stale == 0 && missed == 0,
        "Control stability counterexample"
    );
    Ok(())
}
