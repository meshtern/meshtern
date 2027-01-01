use super::{Catalog, Center, RouterObservation, RouterSupport, Subscription, session_revision};
use crate::{
    error::{DENIED, Result, UNAVAILABLE},
    policy::{Service, Transport},
    store::now,
    wire::{
        self, AgentFrame, CenterFrame, Confirmation, Scope, Welcome,
        agent_frame::Event as AgentEvent, applied::Result as Outcome,
        center_frame::Event as CenterEvent,
    },
};
use rusqlite::params;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tonic::{Status, Streaming};

type Output = mpsc::Sender<std::result::Result<CenterFrame, Status>>;

fn router_status(
    input: wire::RouterInput,
    catalog: &Catalog,
    sub: &Subscription,
    at: i64,
) -> Option<RouterObservation> {
    let valid_lan = |addresses: &[String]| {
        addresses.len() <= 32
            && addresses.iter().all(|s| {
                s.parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|ip| ip.is_private())
            })
    };
    if !matches!(
        input.state.as_str(),
        "disabled" | "ready" | "applied" | "blocked" | "no_lan" | "failed" | "manual"
    ) || input.services.len() > Service::MAX_ROUTER_SERVICES
        || input.policy_managed
            && (sub.router_input != RouterSupport::Ports || !input.services.is_empty())
        || !input.services.iter().all(|s| sub.router_input.accepts(s))
        || input
            .services
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != input.services.len()
        || !valid_lan(&input.lan_addresses)
        || sub.rev != catalog.rev
    {
        return None;
    }
    let summary = serde_json::json!({
        "state":input.state, "services":input.services, "lan_addresses":input.lan_addresses,
        "policy_managed":input.policy_managed
    });
    let mut expected: BTreeMap<_, _> = sub
        .view
        .as_ref()?
        .incoming
        .iter()
        .filter(|entry| entry.router_access.is_some())
        .flat_map(|entry| {
            entry.grant.services.iter().filter_map(move |service| {
                Some((
                    (entry.grant.generation.as_str(), service.router_service()?),
                    entry,
                ))
            })
        })
        .collect();
    let mut grants = BTreeMap::<String, Vec<_>>::new();
    for grant in &input.grants {
        let entry = expected.remove(&(grant.generation.as_str(), grant.service.clone()))?;
        let rule = catalog.compiled.router_rules.get(&grant.generation)?;
        if !matches!(
            grant.state.as_str(),
            "applied" | "no_lan" | "manual" | "blocked"
        ) || !valid_lan(&grant.lan_addresses)
            || !grant.lan_addresses.is_empty()
                && entry.router_access != Some(crate::policy::RouterAccess::VirtualAndLan)
            || !sub.router_input.accepts(&grant.service)
            || grant.state != "blocked"
                && !input.policy_managed
                && !input.services.contains(&grant.service)
        {
            return None;
        }
        grants
            .entry(rule.clone())
            .or_default()
            .push(serde_json::json!({
                "source":entry.grant.peer.device, "service":grant.service, "state":grant.state,
                "lan_addresses":grant.lan_addresses,
            }));
    }
    Some(RouterObservation {
        at,
        rev: sub.rev,
        summary,
        grants,
    })
}

async fn send(tx: &Output, s: &Scope, event: CenterEvent) -> Result<()> {
    tx.send(Ok(CenterFrame {
        scope: Some(s.clone()),
        event: Some(event),
    }))
    .await
    .map_err(|_| DENIED)
}

impl Center {
    pub(super) async fn serve_device(
        &self,
        s: Scope,
        csr: String,
        remote: Option<SocketAddr>,
        mut input: Streaming<AgentFrame>,
        tx: &Output,
    ) -> Result<()> {
        let mut tunnel_certificate = Some(
            self.ca
                .tunnel_certificate(&csr, &s.device_id)
                .map_err(|_| UNAVAILABLE)?,
        );
        let mut changed = self.store.changed.subscribe();
        let mut next_check = 0;
        let mut subscriptions = BTreeMap::<String, Subscription>::new();
        let mut withdrawals = Vec::new();
        let mut previous: Option<Vec<String>> = None;
        let mut refresh = true;
        let mut discover = None;
        let mut next_discovery = 0;
        loop {
            let frame = match refresh {
                true => None,
                false => tokio::select! {
                    incoming=input.message()=>Some(incoming.map_err(|_|DENIED)?.ok_or(DENIED)?),
                    _=tokio::time::sleep(Duration::from_millis((next_check-now()).max(0) as u64))=>None,
                    _=changed.changed()=>None,
                    _=tx.closed()=>return Ok(()),
                },
            };
            refresh = false;
            let at = now();
            let mut catalog = self.store.read(|db| self.catalog(db, &s, at))?;
            if previous.as_deref() != Some(catalog.memberships(&s.device_id)) {
                // Membership and every pending withdrawal must come from the same revision.
                (catalog, withdrawals) = self.store.write(|db| {
                    let current = self.catalog(db, &s, at)?;
                    let networks = current.memberships(&s.device_id);
                    let outstanding = db.prepare_cached(
                        "SELECT DISTINCT network FROM delivery WHERE tenant=? AND device=? AND applied IS NULL",
                    )?.query_map(params![s.tenant_id, s.device_id], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<String>>>()?;
                    let mut pending = Vec::new();
                    for network_id in outstanding {
                        if networks.contains(&network_id) {
                            continue;
                        }
                        let scope = Scope {
                            network_id,
                            ..s.clone()
                        };
                        let reservation = Self::reserve(db, &scope)?;
                        pending.push(wire::Withdrawal {
                            network_id: scope.network_id,
                            view_seq: reservation.seq,
                            operation_ids: reservation.operations,
                            router_operations: reservation.router_changes.into_keys().collect(),
                        });
                    }
                    Ok((current, pending))
                })?;
                let networks = catalog.memberships(&s.device_id).to_vec();
                subscriptions.retain(|n, _| networks.contains(n));
                for n in &networks {
                    subscriptions.entry(n.clone()).or_default();
                }
                send(
                    tx,
                    &s,
                    CenterEvent::Welcome(Welcome {
                        networks: networks.clone(),
                        tunnel_certificate: tunnel_certificate.take(),
                        withdrawals: withdrawals.clone(),
                        server_version: env!("CARGO_PKG_VERSION").into(),
                        router_input_v2: true,
                    }),
                )
                .await?;
                previous = Some(networks);
            }
            next_check = (at + 1250).min(catalog.compiled.transition.unwrap_or(i64::MAX));
            let mut probe = None;
            if let Some(frame) = frame {
                let scope = frame.scope.ok_or(DENIED)?;
                let n = scope.network_id.clone();
                if scope
                    != (Scope {
                        network_id: n.clone(),
                        ..s.clone()
                    })
                {
                    return Err(DENIED);
                }
                let Some(sub) = subscriptions.get_mut(&n) else {
                    if let Some(AgentEvent::Applied(ack)) = frame.event
                        && withdrawals.iter().any(|w| {
                            w.network_id == n
                                && w.view_seq == ack.view_seq
                                && w.operation_ids.contains(&ack.operation_id)
                        })
                    {
                        self.applied(&scope, &ack)?;
                    }
                    continue;
                };
                match frame.event.ok_or(DENIED)? {
                    AgentEvent::Resume(resume) => {
                        let version = &resume.client_version;
                        if version.len() > 64 || !version.bytes().all(|b| (32..=126).contains(&b)) {
                            return Err(DENIED);
                        }
                        if !resume.wireguard_public_key.is_empty() {
                            self.report_wireguard_key(&s, &resume.wireguard_public_key)?;
                        }
                        if !version.is_empty() {
                            self.store.write(|db| {
                                db.execute(
                                    "UPDATE device SET client_version=?1 WHERE tenant=?2 AND id=?3
                                    AND binding=?4 AND session=?5 AND client_version IS NOT ?1",
                                    params![
                                        version,
                                        s.tenant_id,
                                        s.device_id,
                                        s.binding_ver,
                                        s.session_epoch
                                    ],
                                )?;
                                Ok(())
                            })?;
                        }
                        discover.get_or_insert_with(|| {
                            let automatic =
                                resume.capabilities.iter().any(|c| c == "udp-discovery-v1");
                            self.discovery
                                .resume(&s, remote.filter(|_| automatic).map(|r| r.ip()));
                            automatic
                        });
                        let supports =
                            |capability| resume.capabilities.iter().any(|c| c == capability);
                        sub.router_input = match () {
                            _ if supports("router-input-v2") => RouterSupport::Ports,
                            _ if supports("router-input-v1") => RouterSupport::Presets,
                            _ => RouterSupport::None,
                        };
                        sub.subnet_gateway = supports("subnet-gateway-v1");
                        sub.resumed = true;
                        sub.renew = 0;
                    }
                    AgentEvent::Applied(mut ack) => {
                        if ack.view_seq != sub.seq {
                            continue;
                        }
                        if !ack.operation_id.is_empty()
                            && !sub.operations.contains(&ack.operation_id)
                        {
                            continue;
                        }
                        if ack.result() == Outcome::Applied
                            && sub.unsupported.contains(&ack.operation_id)
                        {
                            ack.result = Outcome::Failed.into();
                            ack.reason_code = "ROUTER_UNSUPPORTED".into();
                        }
                        if !sub.use_reserved {
                            self.applied(&scope, &ack)?;
                        }
                        if ack.result() == Outcome::Applied {
                            let mut probes = self.probes.lock();
                            let obs = probes
                                .entry((s.tenant_id.clone(), s.device_id.clone(), n))
                                .or_default();
                            obs.applied = obs.applied.max(ack.view_seq);
                            sub.operations.retain(|op| op != &ack.operation_id);
                            sub.acknowledged = sub.operations.is_empty();
                        }
                        match ack.result() {
                            Outcome::ResyncRequired => sub.renew = 0,
                            Outcome::Failed => sub.renew = at + 1_000,
                            _ => {}
                        }
                    }
                    AgentEvent::Probe(p) => {
                        if p.nonce.len() != 16 {
                            continue;
                        }
                        if !sub.resumed {
                            send(
                                tx,
                                &scope,
                                CenterEvent::Confirmation(Confirmation {
                                    nonce: p.nonce,
                                    required_seq: p.last_applied_seq,
                                    server_time_ms: at,
                                }),
                            )
                            .await?;
                            continue;
                        }
                        if p.last_applied_seq != sub.seq && at - sub.sent_at >= 2_000 {
                            sub.renew = 0
                        }
                        if let Some(session) = self
                            .sessions
                            .lock()
                            .get_mut(&s.tenant_id)
                            .and_then(|devices| devices.get_mut(&s.device_id))
                            && session.epoch == s.session_epoch
                        {
                            session.last_seen = at;
                        }
                        self.discovery.report(&scope, &p, &catalog.compiled.pools);
                        let mut probes = self.probes.lock();
                        let obs = probes
                            .entry((s.tenant_id.clone(), s.device_id.clone(), n))
                            .or_default();
                        if obs.session != s.session_epoch {
                            obs.router_input = None;
                        }
                        obs.session = s.session_epoch;
                        obs.probe = Some(at);
                        obs.telemetry = p.telemetry.filter(|sample| sample.load_pct <= 100);
                        if sub.router_input != RouterSupport::None
                            && p.last_applied_seq == sub.seq
                            && let Some(input) = p.router_input
                        {
                            obs.router_input = router_status(input, &catalog, sub, at);
                        }
                        probe = Some((scope, p.nonce));
                    }
                }
            }

            if self.discovery.publish(&s, Instant::now()) {
                self.store.changed.send_modify(|n| *n += 1);
            }
            for (network, sub) in subscriptions.iter_mut().filter(|(_, sub)| sub.resumed) {
                let scope = Scope {
                    network_id: network.clone(),
                    ..s.clone()
                };
                let view = &catalog.compiled.views[&(s.device_id.clone(), network.clone())];
                if discover == Some(true)
                    && at >= next_discovery
                    && view.local.transports.contains(&Transport::Udp)
                    && let Some(remote) = remote
                    && (view.p2p_stun_enabled
                        || view
                            .neighbors()
                            .any(|(p, _)| p.transports.contains(&Transport::Udp)))
                    && let Some(challenge) = self.discovery.issue(&s, remote.ip())
                {
                    send(tx, &scope, CenterEvent::UdpChallenge(challenge.to_vec())).await?;
                    next_discovery = at + 12_000;
                }
                let candidates = self
                    .discovery
                    .candidates(&scope, view, remote, &catalog.compiled);
                let pending = sub.rev != catalog.rev && self.store.read(|db| {
                    if session_revision(db, &scope)? != Some(catalog.rev) {
                        return Ok(true);
                    }
                    Ok(db.prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM delivery WHERE tenant=? AND device=? AND network=? AND applied IS NULL)"
                    )?.query_row(params![s.tenant_id, s.device_id, network], |r| r.get::<_, bool>(0))?)
                })?;
                if !pending
                    && sub.renew > at
                    && sub.view.as_ref() == Some(view)
                    && sub.candidates == candidates
                {
                    sub.rev = catalog.rev;
                    next_check = next_check.min(sub.renew);
                    continue;
                }
                sub.candidates = candidates;
                let update = match self.snapshot(&scope, &catalog, view, at, sub, pending) {
                    Ok(u) => u,
                    Err(e) if e.1 == "STALE_COMPILE" => {
                        refresh = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };
                sub.rev = catalog.rev;
                sub.acknowledged = false;
                sub.seq = update.view_seq;
                sub.sent_at = at;
                sub.operations = update.operation_ids.clone();
                sub.view = Some(view.clone());
                let spread = scope
                    .device_id
                    .bytes()
                    .fold(0u64, |sum, b| sum.wrapping_mul(31).wrapping_add(b as u64))
                    % 20;
                sub.renew = at + view.renew_in_ms() * (100 - spread as i64) / 100;
                #[cfg(all(feature = "lab", debug_assertions))]
                if std::env::var("MESHTERN_LAB_HOLD_RENEWAL")
                    .is_ok_and(|value| value == "*" || value == view.local.address.to_string())
                {
                    sub.renew = i64::MAX;
                }
                next_check = next_check.min(sub.renew);
                send(tx, &scope, CenterEvent::Update(update)).await?;
            }
            if let Some((scope, nonce)) = probe
                && !refresh
            {
                let required_seq = subscriptions[&scope.network_id].seq;
                send(
                    tx,
                    &scope,
                    CenterEvent::Confirmation(Confirmation {
                        nonce,
                        required_seq,
                        server_time_ms: at,
                    }),
                )
                .await?;
            }
        }
    }
}
