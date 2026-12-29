use super::{Created, Reply, Status, Tenant, operations};
use crate::{
    changes::{self, Mutation},
    control::Center,
    enroll::{self, KeyInput},
    error::{DENIED, Result, invalid},
    identity::Proof,
    network::{self, NetworkInput, PoolInput},
    policy::{BandwidthLimit, Transport, ensure_router_unused},
    satellites,
    store::{advance, audit, audit_event, audit_source_ip, changed, digest, now},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeSet, net::Ipv4Addr};

pub(super) async fn challenge(State(c): State<Center>) -> Reply {
    Ok(Json(json!(enroll::challenge(&c.store, &c.ca)?)))
}

pub(super) async fn enroll(State(c): State<Center>, Json(proof): Json<Proof>) -> Reply {
    Ok(Json(json!(enroll::register(&c.store, &c.ca, proof)?)))
}

pub(super) async fn key(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<KeyInput>,
) -> Created {
    let token = c.store.change(|db| enroll::issue_key(db, &a, &input))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"key":token,"id":digest(&token)})),
    ))
}

pub(super) async fn disable_key(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, k)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("devices:admin")?;
    c.store.change(|db| {
        changed(db.execute(
            "UPDATE enrollment_key SET disabled=1 WHERE tenant=? AND digest=?",
            params![t, k],
        )?)?;
        audit(db, &t, &a.id, "credential.disabled", &k)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn approve(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, request)): Path<(String, String)>,
) -> Created {
    let d = enroll::approve(&c.store, &c.ca, &a, &request)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"device_id":d,"request":request})),
    ))
}

pub(super) async fn reject(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, request)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("devices:admin")?;
    c.store.change(|db| {
        changed(db.execute(
            "UPDATE enrollment SET status='cancelled' WHERE tenant=? AND request=? AND status='pending'",
            params![t, request],
        )?)?;
        audit(db, &t, &a.id, "enrollment.rejected", &request)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn network(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<NetworkInput>,
) -> Created {
    let network = c.store.change(|db| network::create(db, &a, input))?;
    Ok((StatusCode::CREATED, Json(json!({"id":network}))))
}

pub(super) async fn pool(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, network)): Path<(String, String)>,
    Json(input): Json<PoolInput>,
) -> Reply {
    c.store
        .change(|db| network::pool(db, &a, &network, input))?;
    Ok(Json(json!({"network":network})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Join {
    address: Option<Ipv4Addr>,
}

type MembershipReply = Result<([(&'static str, String); 1], Json<network::Membership>)>;

pub(super) async fn join(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, n, d)): Path<(String, String, String)>,
    Json(body): Json<Join>,
) -> MembershipReply {
    a.require("networks:write")?;
    if !a.can_network(&n) {
        return Err(DENIED);
    }
    c.store.change(|db| {
        satellites::target(db, &a, &d)?;
        let online = c.online(&t, now());
        let (op, member) = changes::track_in_transaction(db, &a, Some(&online), |db, _| {
            let member = network::join(db, &t, &n, &d, body.address)?;
            advance(db, &t)?;
            audit(db, &t, &a.id, "member.joined", &member.id)?;
            Ok(member)
        })?;
        Ok(([("x-operation-id", op)], Json(member)))
    })
}

type Tracked = Result<(StatusCode, [(&'static str, String); 1])>;

pub(super) async fn leave(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, n, d)): Path<(String, String, String)>,
) -> Tracked {
    let online = c.online(&t, now());
    let progress = changes::track(&c.store, &a, Some(&online), |db| {
        a.require("networks:write")?;
        if !a.can_network(&n) {
            return Err(DENIED);
        }
        satellites::target(db, &a, &d)?;
        ensure_router_unused(db, &t, &d, Some(&n))?;
        network::leave(db, &t, &n, &d)?;
        advance(db, &t)?;
        audit(db, &t, &a.id, "member.left", &format!("{n}/{d}"))
    })?;
    Ok((
        StatusCode::NO_CONTENT,
        [("x-operation-id", progress.operation_id)],
    ))
}

#[derive(Deserialize)]
pub(super) struct Migration {
    address: Ipv4Addr,
    previous: String,
    replacement: String,
}

pub(super) async fn migrate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, n)): Path<(String, String)>,
    Json(body): Json<Migration>,
) -> MembershipReply {
    c.store.change(|db| {
        let online = c.online(&a.tenant, now());
        let (op, member) = changes::track_in_transaction(db, &a, Some(&online), |db, _| {
            network::migrate(db, &a, &n, body.address, &body.previous, &body.replacement)
        })?;
        Ok(([("x-operation-id", op)], Json(member)))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Posture {
    #[serde(default, deserialize_with = "satellites::rate")]
    rx_bps: Option<Option<u64>>,
    #[serde(default, deserialize_with = "satellites::rate")]
    tx_bps: Option<Option<u64>>,
    compliant: Option<bool>,
    tags: Option<Vec<String>>,
    transports: Option<BTreeSet<Transport>>,
    subnet_router: Option<bool>,
}

pub(super) async fn posture(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, d)): Path<(String, String)>,
    Json(mut input): Json<Posture>,
) -> Reply {
    let progress = satellites::track_device(&c, &a, &d, |db| {
        a.require("devices:write")?;
        let target = satellites::target(db, &a, &d)?;
        let bandwidth = BandwidthLimit {
            rx_bps: input.rx_bps.unwrap_or(target.bandwidth.rx_bps),
            tx_bps: input.tx_bps.unwrap_or(target.bandwidth.tx_bps),
        }
        .validate()?;
        if input.subnet_router.is_some()
            && (!matches!(target.os.as_str(), "linux" | "windows") || target.status != "active")
        {
            return Err(invalid("ACTIVE_LINUX_DEVICE_REQUIRED"));
        }
        if let Some(tags) = &mut input.tags {
            if tags.iter().any(|tag| {
                !matches!(tag.as_str(), "relay" | "p2p" | "gateway" | "exit")
                    && !crate::policy::identity_tag(tag)
            }) {
                return Err(invalid("INVALID_TAG"));
            }
            let old: BTreeSet<_> = target
                .tags
                .iter()
                .filter(|v| v.starts_with("tag:"))
                .collect();
            let new: BTreeSet<_> = tags.iter().filter(|v| v.starts_with("tag:")).collect();
            if old != new {
                a.require_global("devices:admin")?;
                if satellites::Capabilities::from_tags(tags) == satellites::Capabilities::default()
                {
                    tags.extend(
                        target
                            .tags
                            .iter()
                            .filter(|v| matches!(v.as_str(), "relay" | "p2p" | "gateway" | "exit"))
                            .cloned(),
                    );
                }
            }
        }
        let caps = satellites::Capabilities::from_tags(input.tags.as_ref().unwrap_or(&target.tags));
        let edits_posture = input.tags.is_some()
            || input.transports.is_some()
            || input.compliant.is_some()
            || input.rx_bps.is_some()
            || input.tx_bps.is_some();
        if !edits_posture && input.subnet_router.is_none() {
            return Err(invalid("EMPTY_POSTURE"));
        }
        if edits_posture && (target.satellite || caps != satellites::Capabilities::default()) {
            a.require("satellites:write")?;
            if !a.can_satellite(&d) {
                return Err(DENIED);
            }
            db.execute(
                "UPDATE satellite_meta SET p2p_assist=?,updated_at=? WHERE tenant=? AND device=?",
                params![caps.p2p, now(), t, d],
            )?;
        }
        if !input.subnet_router.unwrap_or(target.subnet_router)
            && !caps.gateway
            && (target.subnet_router || target.tags.iter().any(|tag| tag == "gateway"))
        {
            ensure_router_unused(db, &t, &d, None)?;
        }
        changed(db.execute(
            "UPDATE device SET compliant=coalesce(?,compliant),tags=coalesce(?,tags),
             transports=coalesce(?,transports),subnet_router=coalesce(?,subnet_router),rx_bps=?,tx_bps=?
             WHERE tenant=? AND id=? AND status='active'",
            params![
                    input.compliant,
                    input.tags.as_ref().map(serde_json::to_string).transpose()?,
                    input
                        .transports
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()?,
                    input.subnet_router,
                    bandwidth.rx_bps,
                    bandwidth.tx_bps,
                    t,
                    d
                ],
        )?)?;
        audit_event(
            db,
            &t,
            &a.id,
            "device.posture",
            &d,
            "ok",
            &audit_source_ip(),
            &json!({"before":target,"after":satellites::device(db, &t, &d)?.0}),
        )?;
        advance(db, &t)?;
        Ok(bandwidth != target.bandwidth)
    })?;
    Ok(Json(json!(c.progress(&t, progress))))
}

pub(super) async fn set_status(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, d)): Path<(String, String)>,
    Json(input): Json<Status>,
) -> Tracked {
    if input.status == "revoked" {
        return Err(invalid("USE_REVOKE_OPERATION"));
    }
    let online = c.online(&a.tenant, now());
    let progress = changes::track(&c.store, &a, Some(&online), |db| {
        enroll::set_status(db, &a, &d, &input.status)
    })?;
    Ok((
        StatusCode::NO_CONTENT,
        [("x-operation-id", progress.operation_id)],
    ))
}

pub(super) async fn revoke(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, d)): Path<(String, String)>,
    h: HeaderMap,
) -> Created {
    operations::submit_change(&c, &a, &h, Mutation::Revoke(d))
}
