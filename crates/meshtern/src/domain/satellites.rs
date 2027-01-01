use crate::{
    api::{Reply, Tenant, rows},
    auth::{Actor, label},
    changes,
    control::{Center, telemetry::Target},
    enroll::{self, KeyInput},
    error::{DENIED, MISSING, Result, conflict, invalid},
    network,
    policy::{BandwidthLimit, Kind, Policy, Transport, ensure_router_unused},
    store::{advance, audit, audit_event, audit_source_ip, digest, json_column, now},
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::SocketAddr};

// Queries using this predicate alias the device as d. Its owner is retained for audit.
pub(crate) const INFRASTRUCTURE: &str = "(NOT EXISTS(SELECT 1 FROM wireguard_peer w WHERE w.tenant=d.tenant AND w.device=d.id) AND (EXISTS(
    SELECT 1 FROM json_each(d.tags) WHERE value GLOB 'tag:*' OR value IN ('relay','p2p','gateway','exit'))
    OR EXISTS(SELECT 1 FROM satellite_meta s WHERE s.tenant=d.tenant AND s.device=d.id)))";

#[derive(Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Capabilities {
    pub relay: bool,
    pub p2p: bool,
    pub gateway: bool,
    pub exit: bool,
}

impl Capabilities {
    pub(crate) fn from_tags(tags: &[String]) -> Self {
        let has = |tag: &str| tags.iter().any(|v| v == tag);
        Self {
            relay: has("relay"),
            p2p: has("p2p"),
            gateway: has("gateway"),
            exit: has("exit"),
        }
    }

    fn sync(&self, tags: &mut Vec<String>) {
        tags.retain(|v| !matches!(v.as_str(), "relay" | "p2p" | "gateway" | "exit"));
        for (tag, on) in [
            ("relay", self.relay),
            ("p2p", self.p2p),
            ("gateway", self.gateway),
            ("exit", self.exit),
        ] {
            if on {
                tags.push(tag.into())
            }
        }
    }
}

pub(crate) struct Inventory {
    pub devices: Vec<Value>,
    pub satellites: Vec<Value>,
    pub targets: Vec<Target>,
}

impl Inventory {
    pub(crate) fn attach_telemetry(&mut self, c: &Center, tenant: &str) -> Value {
        let (telemetry, counters) = c.telemetry_snapshot(tenant, &self.targets);
        for item in self.devices.iter_mut().chain(&mut self.satellites) {
            let latest = counters.get(item["id"].as_str().unwrap_or_default());
            item["relay_rx_bytes"] = json!(latest.map(|v| v.relay_rx_bytes));
            item["relay_tx_bytes"] = json!(latest.map(|v| v.relay_tx_bytes));
            item["qos_throttled"] = json!(latest.map(|v| v.qos_throttled));
        }
        telemetry
    }
}

fn visible(a: &Actor, id: &str, satellite: bool, groups: &[String], tags: &[String]) -> bool {
    if satellite && !a.can_satellite(id) {
        return false;
    }
    if a.group_scoped() {
        return !satellite
            && !tags.iter().any(|tag| tag.starts_with("tag:"))
            && groups.iter().any(|g| a.can_group(g));
    }
    true
}

pub(crate) fn hidden_devices(db: &Connection, a: &Actor) -> Result<BTreeSet<String>> {
    let mut hidden = BTreeSet::new();
    if a.resource_scopes.satellites.is_empty() && !a.group_scoped() {
        return Ok(hidden);
    }
    let mut query = db.prepare_cached(
        "SELECT d.id,d.tags,s.device IS NOT NULL,iif(u.role='admin','[]',u.groups_json) FROM device d
         JOIN account u ON u.tenant=d.tenant AND u.id=d.owner
         LEFT JOIN satellite_meta s ON s.tenant=d.tenant AND s.device=d.id WHERE d.tenant=?",
    )?;
    let mut rows = query.query([&a.tenant])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let tags: Vec<String> = json_column(row, 1)?;
        let satellite =
            row.get::<_, bool>(2)? || Capabilities::from_tags(&tags) != Capabilities::default();
        if !visible(
            a,
            &id,
            satellite,
            &json_column::<Vec<String>>(row, 3)?,
            &tags,
        ) {
            hidden.insert(id);
        }
    }
    Ok(hidden)
}

fn covers_scope(a: &Actor, groups: &[String], members: &[network::Membership]) -> bool {
    (!a.group_scoped() || !groups.is_empty() && groups.iter().all(|g| a.can_group(g)))
        && (!a.network_scoped()
            || !members.is_empty() && members.iter().all(|m| a.can_network(&m.network)))
}

pub(crate) fn inventory(db: &Connection, c: &Center, a: &Actor) -> Result<Inventory> {
    let t = &a.tenant;
    let mut result = Inventory {
        devices: vec![],
        satellites: vec![],
        targets: vec![],
    };
    if !a.can("devices:read") && !a.can("satellites:read") {
        return Ok(result);
    }
    let devices=rows(db,t,"SELECT json_object('id',d.id,'name',coalesce(d.display_name,d.name),'hostname',d.name,'owner',owner,'version',version,'os',os,'status',status,
        'client_version',d.client_version,'cert_not_after',d.cert_not_after,'rotate_requested',json(iif(d.rotate_requested,'true','false')),
        'tags',json(tags),'compliant',compliant,'transports',json(transports),'endpoint',endpoint,
        'subnet_router',json(iif(d.subnet_router,'true','false')),'rx_bps',d.rx_bps,'tx_bps',d.tx_bps,
        'wireguard',json(iif(w.device IS NOT NULL,'true','false')),'wireguard_gateway',w.gateway,
        'wireguard_endpoint',s.wireguard_endpoint,'wireguard_public_key',s.wireguard_public_key,
        'binding',binding,'session',session,'approver',log.actor,'region',s.region,'note',s.note,'groups',json(iif(u.role='admin','[]',u.groups_json)))
        FROM device d JOIN account u ON u.tenant=d.tenant AND u.id=d.owner
        LEFT JOIN satellite_meta s ON s.tenant=d.tenant AND s.device=d.id
        LEFT JOIN wireguard_peer w ON w.tenant=d.tenant AND w.device=d.id
        LEFT JOIN audit log ON log.tenant=d.tenant AND log.action='enrollment.approved' AND log.object=d.id
        WHERE d.tenant=? AND status!='deleted' ORDER BY coalesce(d.display_name,d.name),d.id")?;
    for mut d in devices {
        d["outdated"] = json!(
            d["status"] == "active"
                && d["client_version"]
                    .as_str()
                    .is_some_and(|v| crate::client::is_older_version(v, env!("CARGO_PKG_VERSION")))
        );
        let groups = serde_json::from_value::<Vec<String>>(
            d.as_object_mut()
                .and_then(|fields| fields.remove("groups"))
                .ok_or(invalid("INVALID_INPUT"))?,
        )?;
        let id = d["id"].as_str().ok_or(invalid("INVALID_INPUT"))?;
        let session = d["session"].as_u64().ok_or(invalid("INVALID_INPUT"))?;
        let tags = serde_json::from_value::<Vec<String>>(d["tags"].clone())?;
        let caps = Capabilities::from_tags(&tags);
        let satellite = !d["region"].is_null() || caps != Capabilities::default();
        if !visible(a, id, satellite, &groups, &tags) {
            continue;
        }
        let mut members = network::memberships(db, t, id)?;
        let can_rename = a.can("devices:write")
            && (!satellite || a.can("satellites:write"))
            && d["status"] == "active"
            && covers_scope(a, &groups, &members);
        members.retain(|m| a.can_network(&m.network));
        if a.network_scoped() && members.is_empty() {
            continue;
        }
        if satellite && a.can("satellites:read") || !satellite && a.can("devices:read") {
            result.targets.push(Target {
                id: id.to_owned(),
                satellite,
                session,
                networks: members.iter().map(|m| m.network.clone()).collect(),
            });
        }
        let last = members
            .iter()
            .filter_map(|m| c.last_probe(t, id, &m.network, session))
            .max();
        let mut memberships = json!(members);
        for (index, member) in members.iter().enumerate() {
            if let Some(status) = c.router_input(t, id, &member.network, session) {
                memberships[index]["router_input"] = status;
            }
        }
        d["online"] = json!(last.is_some_and(|time| time > now() - 3000));
        d["last_seen"] = json!(last);
        d["memberships"] = memberships;
        d["can_rename"] = json!(can_rename);
        if satellite && a.can("satellites:read") {
            let mut sat = d.clone();
            for field in ["owner", "binding", "session", "approver"] {
                if let Some(fields) = sat.as_object_mut() {
                    fields.remove(field);
                }
            }
            if sat["region"].is_null() {
                sat["region"] = json!("");
                sat["note"] = json!("")
            }
            sat["capabilities"] = json!(caps);
            sat["compliant"] = json!(d["compliant"] == 1);
            result.satellites.push(sat);
        }
        if a.can("devices:read") {
            d["satellite"] = json!(satellite);
            if d["wireguard_gateway"]
                .as_str()
                .is_some_and(|gateway| a.group_scoped() || !a.can_satellite(gateway))
            {
                d["wireguard_gateway"] = Value::Null;
            }
            for field in [
                "region",
                "note",
                "endpoint",
                "wireguard_endpoint",
                "wireguard_public_key",
            ] {
                if let Some(fields) = d.as_object_mut() {
                    fields.remove(field);
                }
            }
            result.devices.push(d);
        }
    }
    Ok(result)
}

pub(crate) async fn list(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    a.require("satellites:read")?;
    c.store.read(|db|{
        let mut result = inventory(db, &c, &a)?;
        result.attach_telemetry(&c, &a.tenant);
        let satellites = result.satellites;
        let mut summary=json!({"total":satellites.len(),"online":satellites.iter().filter(|s|s["online"]==true).count()});
        for field in ["relay","p2p","gateway","exit"] {
            summary[field]=json!(satellites.iter().filter(|s|s["capabilities"][field]==true).count());
        }
        Ok(Json(json!({"satellites":satellites,"summary":summary})))
    })
}

#[derive(Serialize)]
pub(crate) struct Device {
    pub bandwidth: BandwidthLimit,
    pub tags: Vec<String>,
    pub satellite: bool,
    pub os: String,
    pub status: String,
    pub subnet_router: bool,
    region: String,
    note: String,
    transports: BTreeSet<Transport>,
    compliant: bool,
}

impl Device {
    pub(crate) fn require_native(&self) -> Result<()> {
        if self.os == "wireguard" {
            return Err(conflict("WIREGUARD_NOT_SUPPORTED"));
        }
        Ok(())
    }
}

pub(crate) fn device(db: &Connection, tenant: &str, id: &str) -> Result<(Device, Vec<String>)> {
    Ok(db.query_row(
        "SELECT d.tags,d.os,d.status,d.transports,d.compliant,s.region,s.note,iif(u.role='admin','[]',u.groups_json),d.subnet_router,d.rx_bps,d.tx_bps
        FROM device d JOIN account u ON u.tenant=d.tenant AND u.id=d.owner
        LEFT JOIN satellite_meta s ON s.tenant=d.tenant AND s.device=d.id
        WHERE d.tenant=? AND d.id=? AND d.status!='deleted'",
        params![tenant, id],
        |r| {
            let tags: Vec<String> = json_column(r, 0)?;
            let region: Option<String> = r.get(5)?;
            let satellite =
                region.is_some() || Capabilities::from_tags(&tags) != Capabilities::default();
            Ok((
                Device {
                    bandwidth: BandwidthLimit {
                        rx_bps: r.get(9)?,
                        tx_bps: r.get(10)?,
                    },
                    tags,
                    satellite,
                    os: r.get(1)?,
                    status: r.get(2)?,
                    subnet_router: r.get(8)?,
                    transports: json_column(r, 3)?,
                    compliant: r.get(4)?,
                    region: region.unwrap_or_default(),
                    note: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                },
                json_column::<Vec<String>>(r, 7)?,
            ))
        },
    )?)
}

pub(crate) fn target(db: &Connection, a: &Actor, id: &str) -> Result<Device> {
    let (device, groups) = device(db, &a.tenant, id)?;
    if !visible(a, id, device.satellite, &groups, &device.tags) {
        return Err(DENIED);
    }
    let members = match a.network_scoped() {
        true => network::memberships(db, &a.tenant, id)?,
        false => Vec::new(),
    };
    if !covers_scope(a, &groups, &members) {
        return Err(DENIED);
    }
    Ok(device)
}

pub(crate) fn rename(db: &Connection, a: &Actor, id: &str, name: &str) -> Result<String> {
    let device = target(db, a, id)?;
    if device.satellite {
        a.require("satellites:write")?;
    }
    if device.status != "active" {
        return Err(conflict("DEVICE_NOT_ACTIVE"));
    }
    let (hostname, previous): (String, String) = db.query_row(
        "SELECT name,coalesce(display_name,name) FROM device WHERE tenant=? AND id=?",
        params![a.tenant, id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if previous == name {
        return Ok(hostname);
    }
    db.execute(
        "UPDATE device SET display_name=nullif(?,name) WHERE tenant=? AND id=?",
        params![name, a.tenant, id],
    )?;
    advance(db, &a.tenant)?;
    audit_event(
        db,
        &a.tenant,
        &a.id,
        "device.renamed",
        id,
        "ok",
        &audit_source_ip(),
        &json!({"from":previous,"to":name}),
    )?;
    Ok(hostname)
}

pub(crate) fn rate<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Option<u64>>, D::Error> {
    Option::deserialize(input).map(Some)
}

pub(crate) fn track_device(
    c: &Center,
    a: &Actor,
    id: &str,
    change: impl FnOnce(&Connection) -> Result<bool>,
) -> Result<changes::Progress> {
    let online = c.online(&a.tenant, now());
    c.store.change(|db| {
        let (operation, networks) =
            changes::track_in_transaction(db, a, Some(&online), |db, old, _| {
                let bandwidth_changed = change(db)?;
                if !bandwidth_changed {
                    return Ok(Vec::new());
                }
                Ok(old
                    .views
                    .keys()
                    .filter(|(device, _)| device == id)
                    .map(|(_, network)| network.clone())
                    .collect())
            })?;
        // An explicit override can change without changing the effective group rate.
        for network in networks {
            db.execute(
                "INSERT INTO delivery(tenant,operation,device,network) VALUES(?,?,?,?)
                 ON CONFLICT(tenant,operation,device,network) DO NOTHING",
                params![a.tenant, operation, id, network],
            )?;
        }
        changes::status(db, a, &operation)
    })
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    #[serde(
        default,
        deserialize_with = "rate",
        skip_serializing_if = "Option::is_none"
    )]
    rx_bps: Option<Option<u64>>,
    #[serde(
        default,
        deserialize_with = "rate",
        skip_serializing_if = "Option::is_none"
    )]
    tx_bps: Option<Option<u64>>,
    #[serde(
        default,
        deserialize_with = "optional_endpoint",
        skip_serializing_if = "Option::is_none"
    )]
    wireguard_endpoint: Option<Option<String>>,
    region: Option<String>,
    note: Option<String>,
    capabilities: Option<Capabilities>,
    transports: Option<BTreeSet<Transport>>,
    compliant: Option<bool>,
}

fn optional_endpoint<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Ok(Some(
        Option::<String>::deserialize(input)?.filter(|v| !v.is_empty()),
    ))
}

enum Action {
    Promote,
    Update,
    Demote,
}

pub(crate) fn check_capabilities(
    db: &Connection,
    actor: &Actor,
    id: &str,
    initial: &Capabilities,
    caps: &Capabilities,
    demote: bool,
) -> Result<()> {
    let gateway = initial.gateway && !caps.gateway;
    let relay = initial.relay && !caps.relay;
    let exit = initial.exit && !caps.exit;
    if demote || gateway || relay || exit || initial.p2p && !caps.p2p {
        actor.require("satellites:admin")?;
    }
    if demote || exit || relay {
        let policy = Policy::load(db, &actor.tenant)?;
        if policy.resources.values().any(|r| {
            (demote || exit && r.kind == Kind::Exit) && r.executors.iter().any(|d| d == id)
        }) {
            return Err(conflict("SATELLITE_RESOURCE_IN_USE"));
        }
        if (demote || relay)
            && policy.rules.values().any(|r| {
                !r.disabled
                    && r.expires.is_none_or(|end| end > now())
                    && r.via
                        .as_ref()
                        .is_some_and(|v| v.hops.iter().any(|d| d == id))
            })
        {
            return Err(conflict("SATELLITE_RELAY_IN_USE"));
        }
    }
    if (demote || gateway) && db.query_row(
        "SELECT EXISTS(SELECT 1 FROM wireguard_peer WHERE tenant=? AND gateway=? AND revoked_at IS NULL)",
        params![actor.tenant, id], |r| r.get::<_, bool>(0),
    )? {
        return Err(conflict("WIREGUARD_GATEWAY_IN_USE"));
    }
    Ok(())
}

fn apply(
    db: &Connection,
    actor: &Actor,
    id: &str,
    mut device: Device,
    input: Update,
    action: Action,
) -> Result<bool> {
    let t = &actor.tenant;
    let initial = Capabilities::from_tags(&device.tags);
    let caps = input.capabilities.unwrap_or_else(|| initial.clone());
    if !matches!(action, Action::Promote) && !device.satellite {
        return Err(MISSING);
    }
    let demote = matches!(action, Action::Demote);
    check_capabilities(db, actor, id, &initial, &caps, demote)?;
    if demote {
        db.execute(
            "DELETE FROM satellite_meta WHERE tenant=? AND device=?",
            params![t, id],
        )?;
    }
    if !demote {
        if initial.gateway && !caps.gateway && !device.subnet_router {
            ensure_router_unused(db, t, id, None)?;
        }
        if matches!(action, Action::Promote) && (device.os != "linux" || device.status != "active")
        {
            return Err(invalid("ACTIVE_LINUX_DEVICE_REQUIRED"));
        }
        db.execute("INSERT INTO satellite_meta(tenant,device,region,note,p2p_assist,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant,device) DO UPDATE SET
            region=excluded.region,note=excluded.note,p2p_assist=excluded.p2p_assist,updated_at=excluded.updated_at",
            params![t,id,input.region.unwrap_or(device.region),input.note.unwrap_or(device.note),caps.p2p,now()])?;
        if let Some(endpoint) = input.wireguard_endpoint {
            if let Some(value) = &endpoint {
                crate::domain::wireguard::validate_endpoint(value)?;
            }
            db.execute(
                "UPDATE satellite_meta SET wireguard_endpoint=? WHERE tenant=? AND device=?",
                params![endpoint, t, id],
            )?;
        }
    }
    let compliant = input.compliant.unwrap_or(device.compliant);
    let transports = input.transports.as_ref().unwrap_or(&device.transports);
    let bandwidth = BandwidthLimit {
        rx_bps: input.rx_bps.unwrap_or(device.bandwidth.rx_bps),
        tx_bps: input.tx_bps.unwrap_or(device.bandwidth.tx_bps),
    }
    .validate()?;
    if matches!(action, Action::Update)
        && initial == caps
        && compliant == device.compliant
        && transports == &device.transports
        && bandwidth == device.bandwidth
    {
        return Ok(false);
    }
    if initial != caps {
        caps.sync(&mut device.tags);
    }
    db.execute(
        "UPDATE device SET tags=?,transports=?,compliant=?,rx_bps=?,tx_bps=? WHERE tenant=? AND id=?",
        params![
            serde_json::to_string(&device.tags)?,
            serde_json::to_string(transports)?,
            compliant,
            bandwidth.rx_bps,
            bandwidth.tx_bps,
            t,
            id
        ],
    )?;
    Ok(true)
}

fn edit(c: &Center, a: Actor, id: String, input: Update, action: Action) -> Reply {
    let (permission, event) = match action {
        Action::Promote => ("satellites:write", "satellite.promoted"),
        Action::Update
            if input.wireguard_endpoint.is_some()
                && input.region.is_none()
                && input.note.is_none()
                && input.capabilities.is_none()
                && input.transports.is_none()
                && input.compliant.is_none()
                && input.rx_bps.is_none()
                && input.tx_bps.is_none() =>
        {
            ("satellites:admin", "satellite.updated")
        }
        Action::Update => ("satellites:write", "satellite.updated"),
        Action::Demote => ("satellites:admin", "satellite.demoted"),
    };
    a.require(permission)?;
    if permission == "satellites:write" && input.wireguard_endpoint.is_some() {
        a.require("satellites:admin")?;
    }
    if !a.can_satellite(&id) {
        return Err(DENIED);
    }
    let tracked = input.rx_bps.is_some()
        || input.tx_bps.is_some()
        || !matches!(action, Action::Update)
        || input.capabilities.is_some();
    let change = |db: &Connection| {
        let device = target(db, &a, &id)?;
        let bandwidth_changed = input.rx_bps.is_some_and(|rx| rx != device.bandwidth.rx_bps)
            || input.tx_bps.is_some_and(|tx| tx != device.bandwidth.tx_bps);
        let before = json!(device);
        if apply(db, &a, &id, device, input, action)? {
            advance(db, &a.tenant)?;
        }
        let (after, _) = self::device(db, &a.tenant, &id)?;
        audit_event(
            db,
            &a.tenant,
            &a.id,
            event,
            &id,
            "ok",
            &audit_source_ip(),
            &json!({"before":before,"after":after}),
        )?;
        Ok(bandwidth_changed)
    };
    if tracked {
        let progress = track_device(c, &a, &id, change)?;
        return Ok(Json(json!({"id":id,"operation_id":progress.operation_id})));
    }
    c.store.change(change)?;
    Ok(Json(json!({"id":id})))
}

pub(crate) async fn update(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
    Json(input): Json<Update>,
) -> Reply {
    edit(&c, a, id, input, Action::Update)
}

pub(crate) async fn promote(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
    Json(input): Json<Update>,
) -> Reply {
    edit(&c, a, id, input, Action::Promote)
}

pub(crate) async fn demote(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let _ = edit(
        &c,
        a,
        id,
        Update {
            capabilities: Some(Capabilities::default()),
            ..Default::default()
        },
        Action::Demote,
    )?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Deploy {
    name: String,
    #[serde(default)]
    region: String,
    network: String,
    #[serde(default)]
    capabilities: Capabilities,
    transports: Option<BTreeSet<Transport>>,
    server_url: Option<String>,
    grpc_url: Option<String>,
    listen: Option<SocketAddr>,
    advertise: Option<String>,
    #[serde(default)]
    create_key: bool,
    ttl_secs: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct EnrollmentPlan {
    name: String,
    settings: Update,
}

impl EnrollmentPlan {
    pub(crate) fn activate(
        self,
        db: &Connection,
        actor: &Actor,
        device: &str,
        name: &str,
    ) -> Result<()> {
        if self.name != name {
            return Err(invalid("SATELLITE_NAME_MISMATCH"));
        }
        let target = target(db, actor, device)?;
        apply(db, actor, device, target, self.settings, Action::Promote)?;
        audit(db, &actor.tenant, &actor.id, "satellite.promoted", device)
    }
}

pub fn https_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).map_err(|_| invalid("INVALID_SERVER_URL"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("INVALID_SERVER_URL"));
    }
    Ok(url)
}

pub(crate) fn valid_advertise(endpoint: &str) -> bool {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return !enroll::invalid_endpoint(addr);
    }
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    rustls::pki_types::DnsName::try_from(host).is_ok()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

pub(crate) async fn deploy(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(plan): Json<Deploy>,
) -> Reply {
    a.require("satellites:deploy")?;
    if !a.can_network(&plan.network)
        || !a.resource_scopes.satellites.is_empty()
        || a.group_scoped() && (a.groups.is_empty() || a.groups.iter().any(|g| !a.can_group(g)))
    {
        return Err(DENIED);
    }
    label(&plan.name)?;
    let listen = plan
        .listen
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 31000)));
    let port = listen.port();
    if port == 0
        || plan
            .advertise
            .as_deref()
            .is_some_and(|addr| !valid_advertise(addr))
    {
        return Err(invalid("INVALID_ENDPOINT"));
    }
    let mut agent = format!("meshtern agent --listen {listen}");
    if let Some(addr) = plan.advertise {
        agent.push_str(&format!(" --advertise {addr}"));
    }
    let defaults = c.tenant_settings(&a.tenant)?;
    let transports = plan
        .transports
        .unwrap_or_else(|| defaults.default_transports.clone());
    let server = match plan.server_url.as_deref() {
        Some(url) => https_url(url)?,
        None => defaults
            .public_url
            .clone()
            .unwrap_or_else(|| reqwest::Url::parse("https://localhost:3001").unwrap()),
    };
    let grpc = match plan
        .grpc_url
        .as_deref()
        .map(https_url)
        .transpose()?
        .or_else(|| defaults.public_grpc.clone())
    {
        Some(url) => url,
        None => {
            let mut url = server.clone();
            url.set_path("");
            url.set_port(Some(c.control_port))
                .map_err(|_| invalid("INVALID_SERVER_URL"))?;
            url
        }
    };
    let t = &a.tenant;
    let (key, expires) = c.store.change(|db| {
        db.query_row(
            "SELECT 1 FROM network WHERE tenant=? AND id=?",
            params![t, plan.network],
            |_| Ok(()),
        )?;
        if !plan.create_key {
            return Ok((None, None));
        }
        let ttl = plan
            .ttl_secs
            .unwrap_or(u64::from(defaults.max_enrollment_key_ttl_secs.min(3600)));
        let at = now();
        if ttl == 0 || ttl > ((i64::MAX - at) / 1000) as u64 {
            return Err(invalid("INVALID_TTL"));
        }
        let expires = at + ttl as i64 * 1000;
        let key = enroll::mint(
            db,
            &a,
            &KeyInput {
                owner: a.id.clone(),
                networks: [plan.network].into(),
                kind: "one_time".into(),
                expires: Some(expires),
                uses: 1,
                manual: false,
            },
        )?;
        let settings = Update {
            region: Some(plan.region),
            capabilities: Some(plan.capabilities),
            transports: Some(transports.clone()),
            ..Default::default()
        };
        let enrollment = EnrollmentPlan {
            name: plan.name.clone(),
            settings,
        };
        db.execute(
            "UPDATE enrollment_key SET satellite_plan=? WHERE tenant=? AND digest=?",
            params![serde_json::to_string(&enrollment)?, t, digest(&key)],
        )?;
        audit(db, t, &a.id, "satellite.deploy_plan", &plan.name)?;
        Ok((Some(key), Some(expires)))
    })?;
    let https_port = server.port_or_known_default();
    let grpc_port = grpc.port_or_known_default();
    let server = server.as_str().trim_end_matches('/');
    let grpc = grpc.as_str().trim_end_matches('/');
    let credential = key.as_deref().unwrap_or("REPLACE_WITH_ENROLLMENT_KEY");
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\"'\"'"));
    let command = format!(
        "MESHTERN_ENROLLMENT_KEY={} meshtern enroll --ca ./ca.pem --server {} --grpc {} --tenant {} --name={} && {agent}",
        quote(credential),
        quote(server),
        quote(grpc),
        quote(t),
        quote(&plan.name)
    );
    let yaml_string = |s: &str| json!(s.replace('$', "$$")).to_string();
    let compose = format!(
        r#"services:
  satellite:
    build:
      context: .
      dockerfile_inline: |
        FROM ghcr.io/meshtern/meshtern:{version}
        USER root
        RUN apk add --no-cache iproute2 nftables ca-certificates
    entrypoint: ["/bin/sh", "-ec"]
    command:
      - |
        if [ ! -f /var/lib/meshtern-agent/device.json ]; then
          meshtern enroll --tenant "$$MESHTERN_TENANT" --name="$$MESHTERN_NAME"
        fi
        unset MESHTERN_ENROLLMENT_KEY
        exec {agent}
    environment:
      MESHTERN_HOME: /var/lib/meshtern-agent
      MESHTERN_URL: {server}
      MESHTERN_GRPC: {grpc}
      MESHTERN_CA: /etc/meshtern/ca.pem
      MESHTERN_TENANT: {tenant}
      MESHTERN_NAME: {name}
      MESHTERN_ENROLLMENT_KEY: {credential}
    volumes:
      - state:/var/lib/meshtern-agent
      - ./ca.pem:/etc/meshtern/ca.pem:ro
    devices: ["/dev/net/tun:/dev/net/tun"]
    cap_drop: [ALL]
    cap_add: [NET_ADMIN, NET_RAW]
    security_opt: [no-new-privileges:true]
    read_only: true
    tmpfs: [/run, /tmp]
    ports: ["{port}:{port}/udp", "{port}:{port}/tcp"]
    restart: unless-stopped
volumes:
  state:
"#,
        version = env!("CARGO_PKG_VERSION"),
        server = yaml_string(server),
        grpc = yaml_string(grpc),
        tenant = yaml_string(t),
        name = yaml_string(&plan.name),
        credential = yaml_string(credential)
    );
    Ok(Json(
        json!({"compose_yaml":compose,"cli_command":command,"enrollment_key":key,"expires_at":expires,"transports":transports,
        "ports":{"http":3000,"https":https_port,"grpc":grpc_port,"discovery_udp":grpc_port,"agent":port}}),
    ))
}
