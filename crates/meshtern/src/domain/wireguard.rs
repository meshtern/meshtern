use crate::{
    auth::{self, Actor, Role},
    changes,
    control::Center,
    error::{DENIED, Result, conflict, invalid},
    identity::{wireguard_key, wireguard_public},
    network,
    policy::{Policy, identity_tag},
    satellites,
    store::{advance, audit, id, now, secret},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::Ipv4Addr};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Create {
    name: String,
    owner: String,
    network: String,
    gateway: String,
    #[serde(default)]
    tags: BTreeSet<String>,
    public_key: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rotate {
    public_key: Option<String>,
}

pub(crate) fn validate_endpoint(value: &str) -> Result<()> {
    if !satellites::valid_advertise(value) || value.chars().any(char::is_control) {
        return Err(invalid("INVALID_ENDPOINT"));
    }
    Ok(())
}

fn keypair(public: Option<String>) -> Result<(String, Option<String>)> {
    if let Some(key) = public {
        wireguard_key(&key).ok_or(invalid("INVALID_WIREGUARD_KEY"))?;
        return Ok((key, None));
    }
    let private = rand::random::<[u8; 32]>();
    Ok((wireguard_public(private), Some(STANDARD.encode(private))))
}

fn gateway(
    db: &Connection,
    a: &Actor,
    gateway: &str,
    network: &str,
    key: &str,
) -> Result<(String, String)> {
    if !a.can_network(network) || !a.can_satellite(gateway) {
        return Err(DENIED);
    }
    let target = satellites::target(db, a, gateway)?;
    if target.status != "active" || !target.tags.iter().any(|tag| tag == "gateway") {
        return Err(invalid("WIREGUARD_GATEWAY_REQUIRED"));
    }
    let (endpoint, public): (Option<String>, Option<String>) = db.query_row(
        "SELECT s.wireguard_endpoint,s.wireguard_public_key FROM satellite_meta s
         JOIN member m USING(tenant,device) WHERE tenant=? AND device=? AND m.network=?",
        params![a.tenant, gateway, network],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (endpoint, public) = endpoint
        .zip(public)
        .ok_or(invalid("WIREGUARD_GATEWAY_REQUIRED"))?;
    validate_endpoint(&endpoint)?;
    wireguard_key(&public).ok_or(invalid("INVALID_WIREGUARD_KEY"))?;
    let duplicate = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM wireguard_peer WHERE tenant=? AND gateway=? AND public_key=?)",
        params![a.tenant, gateway, key],
        |r| r.get::<_, bool>(0),
    )?;
    if key == public || duplicate {
        return Err(conflict("WIREGUARD_KEY_IN_USE"));
    }
    Ok((endpoint, public))
}

#[derive(Serialize)]
struct Metadata {
    device_id: String,
    name: String,
    address: Option<Ipv4Addr>,
    network: String,
    gateway: String,
    gateway_name: String,
    public_key: String,
    endpoint: Option<String>,
    allowed_ips: BTreeSet<String>,
    created_at: i64,
    rotated_at: i64,
    revoked_at: Option<i64>,
}

fn metadata(db: &Connection, a: &Actor, device: &str) -> Result<Metadata> {
    let mut peer = db.query_row(
        "SELECT coalesce(d.display_name,d.name),coalesce(m.address,(SELECT r.address FROM reservation r
            WHERE r.tenant=w.tenant AND r.network=w.network AND r.device=w.device
            ORDER BY r.until_ms DESC LIMIT 1)),w.network,w.gateway,coalesce(g.display_name,g.name),w.public_key,s.wireguard_endpoint,
         w.created_at,w.rotated_at,w.revoked_at FROM wireguard_peer w
         JOIN device d ON d.tenant=w.tenant AND d.id=w.device
         JOIN device g ON g.tenant=w.tenant AND g.id=w.gateway
         LEFT JOIN member m ON m.tenant=w.tenant AND m.device=w.device AND m.network=w.network
         LEFT JOIN satellite_meta s ON s.tenant=w.tenant AND s.device=w.gateway
         WHERE w.tenant=? AND w.device=?",
        params![a.tenant, device],
        |row| {
            Ok(Metadata {
                device_id: device.into(),
                name: row.get(0)?,
                address: row.get::<_, Option<u32>>(1)?.map(Ipv4Addr::from),
                network: row.get(2)?,
                gateway: row.get(3)?,
                gateway_name: row.get(4)?,
                public_key: row.get(5)?,
                endpoint: row.get(6)?,
                allowed_ips: BTreeSet::new(),
                created_at: row.get(7)?,
                rotated_at: row.get(8)?,
                revoked_at: row.get(9)?,
            })
        },
    )?;
    if !a.can_network(&peer.network) || a.group_scoped() || !a.can_satellite(&peer.gateway) {
        return Err(DENIED);
    }
    let policy = Policy::load(db, &a.tenant)?.compile(now())?;
    if let Some(client) = policy
        .views
        .get(&(peer.gateway.clone(), peer.network.clone()))
        .and_then(|v| v.wireguard_peers.iter().find(|p| p.device == device))
    {
        peer.allowed_ips
            .extend(client.outgoing.iter().map(|g| g.destination.to_string()));
    }
    if peer.allowed_ips.is_empty()
        && let Some(address) = peer.address
    {
        peer.allowed_ips.insert(format!("{address}/32"));
    }
    Ok(peer)
}

pub(crate) fn get(db: &Connection, a: &Actor, device: &str) -> Result<Value> {
    a.require("devices:read")?;
    if a.role == Role::Support {
        return Err(DENIED);
    }
    satellites::target(db, a, device)?;
    Ok(serde_json::to_value(metadata(db, a, device)?)?)
}

fn tracked<T>(c: &Center, a: &Actor, change: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    a.require("devices:admin")?;
    if a.role == Role::Support {
        return Err(DENIED);
    }
    let online = c.online(&a.tenant, now());
    c.store.change(|db| {
        let (_, result) =
            changes::track_in_transaction(db, a, Some(&online), |db, _, _| change(db))?;
        Ok(result)
    })
}

fn config(
    db: &Connection,
    a: &Actor,
    device: &str,
    private: Option<String>,
    server: (String, String),
) -> Result<Value> {
    let peer = metadata(db, a, device)?;
    let (endpoint, public) = server;
    let secret = private.as_deref().unwrap_or("<YOUR_PRIVATE_KEY>");
    let allowed = peer
        .allowed_ips
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let config = format!(
        "[Interface]\nPrivateKey = {secret}\nAddress = {}/32\nMTU = 1280\n\n[Peer]\nPublicKey = {public}\nEndpoint = {endpoint}\nAllowedIPs = {allowed}\nPersistentKeepalive = 25\n",
        peer.address.ok_or(crate::error::MISSING)?
    );
    let mut result = serde_json::to_value(peer)?;
    result["config"] = json!(config);
    result["private_key_included"] = json!(private.is_some());
    Ok(result)
}

pub(crate) fn create(c: &Center, a: &Actor, input: Create) -> Result<Value> {
    tracked(c, a, |db| {
        auth::label(&input.name)?;
        if !input.tags.is_empty() {
            a.require_global("devices:admin")?;
        }
        if !input.tags.iter().all(|tag| identity_tag(tag)) {
            return Err(invalid("INVALID_TAG"));
        }
        let t = &a.tenant;
        let owner = auth::account(db, t, &input.owner)?;
        if !a.can_enroll(
            &owner.id,
            &owner.role_id,
            owner.groups.iter().map(String::as_str),
        ) {
            return Err(DENIED);
        }
        crate::enroll::requires_approval(db, &owner, "wireguard", None)?;
        let (key, private) = keypair(input.public_key)?;
        let server = gateway(db, a, &input.gateway, &input.network, &key)?;
        let device = id();
        db.execute(
            "INSERT INTO device(tenant,id,owner,name,os,version,tags,transports,data_key,csr,cert,fingerprint)
             VALUES(?,?,?,?,'wireguard','',?,'[]',?,'','',?)",
            params![t, device, input.owner, input.name, serde_json::to_string(&input.tags)?, secret(), id()],
        )?;
        db.execute(
            "INSERT INTO wireguard_peer(tenant,device,gateway,network,public_key,created_at,rotated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?6)",
            params![t, device, input.gateway, input.network, key, now()],
        )?;
        network::join(db, t, &input.network, &device, None)?;
        satellites::target(db, a, &device)?;
        audit(db, t, &a.id, "wireguard.created", &device)?;
        advance(db, t)?;
        config(db, a, &device, private, server)
    })
}

fn peer_location(db: &Connection, a: &Actor, device: &str) -> Result<(String, String)> {
    Ok(db.query_row(
        "SELECT gateway,network FROM wireguard_peer WHERE tenant=? AND device=?",
        params![a.tenant, device],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

pub(crate) fn rotate(c: &Center, a: &Actor, device: &str, input: Rotate) -> Result<Value> {
    tracked(c, a, |db| {
        if satellites::target(db, a, device)?.status == "revoked" {
            return Err(DENIED);
        }
        let (gw, network) = peer_location(db, a, device)?;
        let (key, private) = keypair(input.public_key)?;
        let server = gateway(db, a, &gw, &network, &key)?;
        db.execute(
            "UPDATE wireguard_peer SET public_key=?,rotated_at=?,revoked_at=NULL WHERE tenant=? AND device=?",
            params![key, now(), a.tenant, device],
        )?;
        audit(db, &a.tenant, &a.id, "wireguard.rotated", device)?;
        advance(db, &a.tenant)?;
        config(db, a, device, private, server)
    })
}

pub(crate) fn revoke(c: &Center, a: &Actor, device: &str) -> Result<()> {
    tracked(c, a, |db| {
        let (gateway, network) = peer_location(db, a, device)?;
        if !a.can_network(&network) || !a.can_satellite(&gateway) {
            return Err(DENIED);
        }
        crate::enroll::set_status(db, a, device, "revoked")?;
        audit(db, &a.tenant, &a.id, "wireguard.revoked", device)
    })
}
