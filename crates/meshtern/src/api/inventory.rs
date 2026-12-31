use super::{Reply, Tenant, rows};
use crate::{
    auth::{self, Actor, Role},
    control::{Center, telemetry::Range},
    domain::settings::Settings,
    error::DENIED,
    network,
    policy::Policy,
    rbac, satellites,
    store::{digest, now},
};
use axum::{
    Json,
    extract::{Query, State},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

#[derive(serde::Deserialize)]
pub(super) struct Window {
    #[serde(default)]
    range: Range,
    satellite: Option<String>,
}

pub(super) async fn telemetry(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Query(query): Query<Window>,
) -> Reply {
    if !a.can("devices:read") && !a.can("satellites:read") {
        return Err(DENIED);
    }
    let mut inventory = c.store.read(|db| satellites::inventory(db, &c, &a))?;
    if let Some(id) = query.satellite {
        inventory
            .targets
            .retain(|target| target.satellite && target.id == id);
    }
    Ok(Json(c.telemetry_series(
        &a.tenant,
        &inventory.targets,
        query.range,
    )))
}

pub(super) async fn me(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    let settings = c.tenant_settings(&a.tenant)?;
    c.store.read(|db| {
        let networks = network::directory(db, &a)?;
        let organization: String =
            db.query_row("SELECT name FROM tenant WHERE id=?", [&a.tenant], |r| {
                r.get(0)
            })?;
        let invalidated = db.prepare_cached(
            "SELECT id FROM device WHERE tenant=? AND owner=? AND status IN ('revoked','deleted')"
        )?.query_map(params![a.tenant,a.id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(Json(
            json!({"actor":a,"organization":organization,"networks":networks,
                "recovery_epoch":c.store.epoch,"invalidated":invalidated,
                "max_enrollment_key_ttl_secs":settings.max_enrollment_key_ttl_secs}),
        ))
    })
}

pub(super) async fn inventory(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    if a.permissions.is_empty() && !a.delegated() {
        return Err(DENIED);
    }
    let settings = c.tenant_settings(&a.tenant)?;
    c.store.read(|db| inventory_payload(db, &c, &a, &settings))
}

fn inventory_payload(db: &Connection, c: &Center, a: &Actor, settings: &Settings) -> Reply {
    let t = &a.tenant;
    let p = Policy::load(db, t)?;
    let mut networks = rows(
        db,
        t,
        "SELECT json_object('id',id,'name',name) FROM network WHERE tenant=? ORDER BY name",
    )?;
    networks
        .retain(|v| a.can("networks:read") && v["id"].as_str().is_some_and(|id| a.can_network(id)));
    for net in &mut networks {
        let mut pools = network::pools(db, t, net["id"].as_str().unwrap_or_default())?;
        pools.retain(|p| p.group.is_empty() || a.can_group(&p.group));
        net["pools"] = json!(pools);
    }
    let hidden = satellites::hidden_devices(db, a)?;
    let mut groups = rows(
        db,
        t,
        "SELECT json_object('name',name,'policy',json(policy)) FROM group_policy WHERE tenant=? ORDER BY name",
    )?;
    let members = a.can("members:read") || a.delegated();
    groups.retain(|v| members && v["name"].as_str().is_some_and(|name| a.can_group(name)));
    for group in &mut groups {
        let policy = &mut group["policy"];
        if let Some(networks) = policy.get_mut("networks").and_then(Value::as_array_mut) {
            networks.retain(|v| v.as_str().is_some_and(|id| a.can_network(id)));
        }
        if let Some(exit) = policy["force_exit"].as_str()
            && !p
                .resources
                .get(exit)
                .is_some_and(|r| a.visible_resource(r, &hidden))
        {
            policy["force_exit"] = Value::Null;
        }
    }
    let mut inventory = satellites::inventory(db, c, a)?;
    let telemetry = inventory.attach_telemetry(c, t);
    let satellites::Inventory {
        devices,
        satellites,
        targets,
    } = inventory;
    let mut accounts=rows(db,t,"SELECT json_object('id',a.id,'login',login,'role',role,'groups',json(groups_json),'active',active,
            'role_id',coalesce(b.role_id,a.role),'resource_scopes',json(coalesce(b.resource_scopes,json_object('networks',json_array(),'groups',json_array(),'satellites',json_array()))),
            'scope',json(scope_json),'expires',expires,'mfa',totp IS NOT NULL,'oidc',issuer IS NOT NULL) FROM account a
            LEFT JOIN account_rbac b ON b.tenant=a.tenant AND b.account=a.id WHERE a.tenant=? ORDER BY login")?;
    accounts.retain_mut(|u| {
        if !members {
            return false;
        }
        if let Some(scope) = u["scope"].as_array_mut() {
            scope.retain(|v| {
                v.as_str()
                    .is_some_and(|id| a.can_network(id) && a.can_group(id))
            });
        }
        rbac::filter_scopes(a, &mut u["resource_scopes"]);
        let can_enroll = match (
            u["id"].as_str(),
            u["role_id"].as_str(),
            u["groups"].as_array(),
        ) {
            (Some(id), Some(role), Some(groups)) if groups.iter().all(Value::is_string) => {
                a.can_enroll(id, role, groups.iter().filter_map(Value::as_str))
            }
            _ => return false,
        };
        u["can_enroll"] = json!(can_enroll);
        u["groups"].as_array_mut().is_some_and(|groups| {
            groups.retain(|g| g.as_str().is_some_and(|name| a.can_group(name)));
            !a.group_scoped() || !groups.is_empty()
        })
    });
    let mut pending=rows(db,t,"SELECT json_object('id',e.request,'name',e.intent->>'name','os',e.intent->>'os','owner',k.owner,
            'networks',json(k.networks),'kind',k.kind,'fingerprint',e.intent->>'data_key')
            FROM enrollment e JOIN enrollment_key k ON e.tenant=k.tenant AND e.credential=k.digest
            WHERE e.tenant=? AND e.status='pending' AND k.disabled=0 AND k.remaining>0
            AND k.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)")?;
    pending.retain(|u| {
        a.can("devices:read")
            && u["networks"].as_array().is_some_and(|networks| {
                networks
                    .iter()
                    .all(|n| n.as_str().is_some_and(|id| a.can_network(id)))
            })
            && accounts.iter().any(|acc| {
                acc["id"] == u["owner"] && (acc["can_enroll"] == true || a.role == Role::Auditor)
            })
    });
    for item in &mut pending {
        item["fingerprint"] = json!(digest(item["fingerprint"].as_str().unwrap_or_default()));
    }
    let resources = p
        .resources
        .values()
        .filter(|r| a.can("resources:read") && a.visible_resource(r, &hidden))
        .collect::<Vec<_>>();
    let rules = db
        .prepare_cached("SELECT id FROM rule WHERE tenant=? ORDER BY rowid DESC")?
        .query_map([t], |r| r.get::<_, String>(0))?
        .map(|id| {
            id.and_then(|key| {
                p.rules
                    .get(&key)
                    .ok_or(rusqlite::Error::QueryReturnedNoRows)
            })
        })
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let rules = rules
        .into_iter()
        .filter(|r| a.can("policies:read") && a.visible_rule(r, &p, &hidden))
        .collect::<Vec<_>>();
    let organization: String =
        db.query_row("SELECT name FROM tenant WHERE id=?", [t], |r| r.get(0))?;
    let timestamp = now();
    let active = rules
        .iter()
        .filter(|r| r.scheduled(timestamp))
        .map(|r| &r.id)
        .collect::<Vec<_>>();
    let mut response = json!({"actor":a,"organization":organization,"scheduled_rules":active,"policy_rev":p.rev,"networks":networks,"accounts":accounts,
            "groups":groups,"devices":devices,"pending":pending,"rules":rules,"resources":resources,"edition":"community","tenant_limit":auth::COMMUNITY_TENANT_LIMIT});
    if rules.iter().any(|r| {
        matches!(
            r.target,
            crate::policy::RuleTarget::Device {
                router_access: Some(_),
                ..
            }
        )
    }) {
        response["router_grants"] = json!(c.router_grants(t, &targets, p.rev, &active));
    }
    response["version"] = json!(env!("CARGO_PKG_VERSION"));
    response["endpoints"] = settings.endpoints();
    response["endpoints"]["control_port"] = json!(c.control_port);
    response["settings"] = settings.defaults();
    let terminals = devices.iter().filter(|device| device["satellite"] == false);
    response["ca_fingerprint"] = json!(
        crate::identity::cert_metadata(&c.ca.ca_pem)
            .map_err(|_| crate::error::UNAVAILABLE)?
            .fingerprint
    );
    let expiring = devices
        .iter()
        .chain(&satellites)
        .filter(|item| {
            item["status"] == "active"
                && item["cert_not_after"]
                    .as_i64()
                    .is_some_and(|expiry| expiry < timestamp + 30 * 86_400_000_i64)
        })
        .filter_map(|item| item["id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    response["summary"] = json!({
        "outdated_devices":devices.iter().chain(&satellites).filter(|d|d["outdated"]==true)
            .filter_map(|d|d["id"].as_str()).collect::<std::collections::BTreeSet<_>>().len(),
        "expiring_certs":expiring.len()+usize::from(c.server_metadata()?.days_remaining<30),
        "satellites_total":satellites.len(),"satellites_online":satellites.iter().filter(|v|v["online"]==true).count(),
        "devices_total":terminals.clone().count(),"devices_online":terminals.filter(|v|v["online"]==true).count(),
        "pending_enrollments":pending.len(),"networks_total":networks.len(),"resources_total":resources.len(),"rules_total":rules.len()
    });
    response["satellites"] = json!(satellites);
    if a.can("devices:read") || a.can("satellites:read") {
        response["telemetry"] = telemetry;
    }
    response["permission_catalog"] = json!(rbac::catalog());
    if a.can("members:read") || a.can("members:admin") {
        response["roles"] = json!(rbac::roles(db, a)?);
    }
    if a.can("members:read") || a.can("settings:read") {
        response["token_profiles"] = json!(rbac::profiles(db, a)?);
    }
    if a.require_global("settings:read").is_ok() {
        response["settings"] = settings.payload(db, t)?;
        response["delegations"] = json!(rows(
            db,
            t,
            "SELECT json_object('id',id,'operator',operator,'scopes',json(scopes),
                'expires',expires,'revoked',revoked) FROM delegation WHERE tenant=?"
        )?);
    }
    if a.require_global("devices:read").is_ok() && (a.can("members:read") || a.can("devices:admin"))
    {
        response["credentials"]=json!(rows(db,t,"SELECT json_object('id',digest,'owner',owner,'networks',json(networks),
                'kind',kind,'remaining',remaining,'expires',expires,'disabled',disabled) FROM enrollment_key WHERE tenant=?")?);
    }
    Ok(Json(response))
}
