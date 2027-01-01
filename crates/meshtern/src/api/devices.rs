use super::{Created, Reply, Status, Tenant, operations, sessions::Tls};
use crate::{
    changes::{self, Mutation},
    control::Center,
    enroll::{self, KeyInput},
    error::{DENIED, MISSING, Result, invalid},
    identity::Proof,
    network::{self, NetworkInput, PoolInput},
    policy::{BandwidthLimit, Transport, ensure_router_unused},
    satellites,
    store::{advance, audit, audit_event, audit_source_ip, changed, digest, now},
};
use axum::{
    Extension, Json,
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

pub(super) async fn rotate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, d)): Path<(String, String)>,
) -> Reply {
    a.require("devices:admin")?;
    c.store.change(|db| {
        let target = satellites::target(db, &a, &d)?;
        target.require_native()?;
        if target.satellite {
            a.require("satellites:admin")?;
        }
        if target.status != "active" {
            return Err(crate::error::conflict("DEVICE_NOT_ACTIVE"));
        }
        db.execute(
            "UPDATE device SET rotate_requested=1 WHERE tenant=? AND id=?",
            params![t, d],
        )?;
        let rev = advance(db, &t)?;
        audit(db, &t, &a.id, "device.rotate_requested", &d)?;
        // A pending delivery forces an immediate signed snapshot even if policy is unchanged.
        let op = crate::store::id();
        db.execute(
            "INSERT INTO operation VALUES(?1,?2,?3,?2,?4,?5,?6)",
            params![
                t,
                op,
                a.id,
                format!("audit:{}", db.last_insert_rowid()),
                rev,
                now()
            ],
        )?;
        db.execute(
            "INSERT INTO delivery(tenant,operation,device,network)
            SELECT tenant,?1,device,network FROM member WHERE tenant=?2 AND device=?3",
            params![op, t, d],
        )?;
        Ok(Json(json!({"ok":true,"rotate_requested":true})))
    })
}

pub(super) async fn diagnostics(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, d)): Path<(String, String)>,
) -> Reply {
    a.require("devices:read")?;
    c.store.read(|db| {
        let mut inventory = satellites::inventory(db,&c,&a)?;
        let device = inventory.devices.iter().find(|v|v["id"]==d).ok_or(MISSING)?;
        inventory.targets.retain(|target| target.id==d);
        let (_,counters) = c.telemetry_snapshot(&t,&inventory.targets);
        let qos = counters.get(&d).map_or(0,|v|v.qos_throttled);
        let relays = inventory.devices.iter().filter(|v| {
            v["id"]!=d && v["status"]=="active" && v["online"]==true &&
                v["tags"].as_array().unwrap().iter().any(|tag|tag=="relay")
        }).count();
        let (rev,endpoint): (u64,Option<String>) = db.query_row(
            "SELECT t.rev,d.endpoint FROM tenant t JOIN device d ON d.tenant=t.id WHERE t.id=? AND d.id=?",
            params![t,d],|r|Ok((r.get(0)?,r.get(1)?)),
        )?;
        let mut query = db.prepare_cached(
            "SELECT x.network,x.applied IS NOT NULL,x.reason,o.id,o.rev,o.accepted
             FROM delivery x JOIN operation o ON o.tenant=x.tenant AND o.id=x.operation
             WHERE x.tenant=? AND x.device=? ORDER BY o.accepted DESC,o.rev DESC,o.id,x.network",
        )?;
        let mut rows = query.query(params![t,d])?;
        let mut target_rev = 0;
        let mut applied = None;
        let mut pending = 0usize;
        let mut failed = Vec::new();
        while let Some(r) = rows.next()? {
            let network: String = r.get(0)?;
            if !a.can_network(&network) {
                continue;
            }
            let revision: u64 = r.get(4)?;
            target_rev = target_rev.max(revision);
            if r.get::<_,bool>(1)? {
                applied = Some(revision.max(applied.unwrap_or(0)));
                continue;
            }
            match r.get::<_,Option<String>>(2)? {
                Some(reason) if failed.len() < 10 => failed.push(json!({"operation_id":r.get::<_,String>(3)?,
                    "network_id":network,"rev":revision,"reason":reason,"at":r.get::<_,i64>(5)?})),
                Some(_) => (),
                None => pending+=1,
            }
        }
        let lag = target_rev.saturating_sub(applied.unwrap_or(0));
        let online = device["status"]=="active" && device["online"]==true;
        let compliant = device["compliant"]==1;
        let check = |id:&str,(status,code):(&str,&str)|json!({"id":id,"status":status,"code":code});
        let mut checks = vec![
            check("control",match device["status"].as_str() {
                Some("disabled") => ("warn","disabled"),
                Some("revoked") => ("fail","revoked"),
                _ if online => ("ok","online"),
                _ => ("fail","offline"),
            }),
            check("policy_sync",match () {
                _ if !failed.is_empty() => ("fail","failed"),
                _ if lag>0 || pending>0 => ("warn","behind"),
                _ => ("ok","synced"),
            }),
            check("transports",match device["transports"].as_array().is_some_and(Vec::is_empty) {
                true => ("fail","all_blocked"),
                false => ("ok","ready"),
            }),
            check("relay_fallback",match relays {
                0 => ("warn","none_online"),
                _ => ("ok","available"),
            }),
            check("compliance",match compliant {
                true => ("ok","compliant"),
                false => ("warn","non_compliant"),
            }),
        ];
        if device["wireguard"] == true {
            checks.retain(|check| check["id"] == "compliance");
        }
        let last = device["last_seen"].as_i64();
        Ok(Json(json!({"device_id":d,"name":device["name"],"status":device["status"],
            "online":online,"last_seen":last,"last_seen_age_ms":last.map(|at|(now()-at).max(0)),
            "policy_rev":rev,"target_rev":target_rev,"applied_rev":applied,"sync_lag":lag,"compliant":compliant,
            "transports":device["transports"],"endpoint":endpoint,"qos_throttled":qos,
            "online_relays":relays,"pending_deliveries":pending,"failed_deliveries":failed,"checks":checks})))
    })
}

pub(super) async fn enroll(
    State(c): State<Center>,
    Extension(tls): Extension<Tls>,
    Json(proof): Json<Proof>,
) -> Reply {
    let center = c.clone();
    let mut registration =
        super::spawn_blocking(move || enroll::register(&center.store, &center.ca, proof))
            .await
            .map_err(|_| crate::error::UNAVAILABLE)??;
    if tls.0 {
        registration.public_grpc = c.tenant_settings(&registration.tenant)?.grpc_address();
        registration.ca_pem = Some(c.ca.ca_pem.clone());
    }
    Ok(Json(json!(registration)))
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
    Path((_, request)): Path<(String, String)>,
) -> Result<StatusCode> {
    c.store.change(|db| enroll::reject(db, &a, &request))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn network(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<NetworkInput>,
) -> Created {
    let online = c.online(&a.tenant, now());
    let (_, network) = c.store.change(|db| {
        changes::track_in_transaction(db, &a, Some(&online), |db, _, _| {
            network::create(db, &a, input)
        })
    })?;
    Ok((StatusCode::CREATED, Json(json!({"id":network}))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rename {
    name: String,
}

impl Rename {
    fn validated(&self) -> Result<&str> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
            return Err(invalid("INVALID_NAME"));
        }
        Ok(name)
    }
}

pub(super) async fn rename_device(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
    Json(input): Json<Rename>,
) -> Reply {
    a.require("devices:write")?;
    let name = input.validated()?;
    let hostname = c.store.change(|db| satellites::rename(db, &a, &id, name))?;
    Ok(Json(json!({"id":id,"name":name,"hostname":hostname})))
}

pub(super) async fn rename_network(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, n)): Path<(String, String)>,
    Json(input): Json<Rename>,
) -> Reply {
    a.require("networks:write")?;
    if !a.can_network(&n) {
        return Err(DENIED);
    }
    let name = input.validated()?;
    c.store.change(|db| network::rename(db, &a, &n, name))?;
    Ok(Json(json!({"id":n,"name":name})))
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
        satellites::target(db, &a, &d)?.require_native()?;
        let online = c.online(&t, now());
        let (op, member) = changes::track_in_transaction(db, &a, Some(&online), |db, _, _| {
            let member = network::join(db, &t, &n, &d, body.address)?;
            advance(db, &t)?;
            audit_event(
                db,
                &t,
                &a.id,
                "member.joined",
                &member.id,
                "ok",
                &audit_source_ip(),
                &json!({"network":n,"device":d}),
            )?;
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
        satellites::target(db, &a, &d)?.require_native()?;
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
        let (op, member) = changes::track_in_transaction(db, &a, Some(&online), |db, _, _| {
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
            let mut seen = BTreeSet::new();
            tags.retain(|tag| seen.insert(tag.clone()));
            if tags.len() > 32 {
                return Err(invalid("INVALID_TAG"));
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
            if target.os != "linux" && caps != satellites::Capabilities::default() {
                return Err(invalid("ACTIVE_LINUX_DEVICE_REQUIRED"));
            }
            satellites::check_capabilities(
                db,
                &a,
                &d,
                &satellites::Capabilities::from_tags(&target.tags),
                &caps,
                false,
            )?;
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
