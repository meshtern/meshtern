pub use crate::client::Registration;
use crate::{
    auth::{Actor, Approval, Role, account, group_policies, label},
    error::{DENIED, MISSING, Result, UNAUTHENTICATED, conflict, invalid},
    identity::{Challenge, Intent, Issuer, Proof},
    network,
    store::{Store, advance, audit, digest, id, json_column, now, secret},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::SocketAddr};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyInput {
    pub owner: String,
    pub networks: BTreeSet<String>,
    pub kind: String,
    pub expires: Option<i64>,
    pub uses: u32,
    #[serde(default)]
    pub manual: bool,
}

pub fn issue_key(db: &Connection, actor: &Actor, k: &KeyInput) -> Result<String> {
    let t = &actor.tenant;
    let self_service = k.kind == "employee" && actor.id == k.owner;
    let valid_expiry = match k.expires {
        Some(expires) => expires > now(),
        None => self_service,
    };
    if !valid_expiry
        || k.networks.is_empty()
        || k.uses == 0
        || !matches!(
            k.kind.as_str(),
            "setup" | "invitation" | "one_time" | "employee"
        )
        || (k.kind != "setup" && k.uses != 1)
    {
        return Err(invalid("INVALID_CREDENTIAL_SCOPE"));
    }
    let owner = account(db, t, &k.owner)?;
    if owner.role == Role::Auditor {
        return Err(DENIED);
    }
    let allowed = group_policies(db, &owner)?
        .into_iter()
        .flat_map(|p| p.networks)
        .collect::<BTreeSet<_>>();
    for n in &k.networks {
        let administrative =
            actor.delegated() || actor.can("devices:deploy") || actor.can("devices:admin");
        if !actor.can_network(n) || !(administrative || self_service && allowed.contains(n)) {
            return Err(DENIED);
        }
        db.query_row(
            "SELECT 1 FROM network WHERE tenant=? AND id=?",
            params![t, n],
            |_| Ok(()),
        )?;
    }
    if !self_service
        && !actor.can_enroll(
            &owner.id,
            &owner.role_id,
            owner.groups.iter().map(String::as_str),
        )
    {
        return Err(DENIED);
    }
    mint(db, actor, k)
}

pub(crate) fn mint(db: &Connection, actor: &Actor, k: &KeyInput) -> Result<String> {
    let t = &actor.tenant;
    let limit: i64 = db.query_row(
        "SELECT max_enrollment_key_ttl_secs FROM settings WHERE tenant=?",
        [t],
        |row| row.get(0),
    )?;
    let issued = now();
    let expires = k.expires.unwrap_or(issued + limit.min(300) * 1000);
    if expires > issued + limit * 1000 {
        return Err(invalid("INVALID_TTL"));
    }
    let key = secret();
    db.execute(
        "INSERT INTO enrollment_key(tenant,digest,owner,networks,kind,expires,remaining,manual)
        VALUES(?,?,?,?,?,?,?,?)",
        params![
            t,
            digest(&key),
            k.owner,
            serde_json::to_string(&k.networks)?,
            k.kind,
            expires,
            k.uses,
            k.manual
        ],
    )?;
    audit(db, t, &actor.id, "credential.issued", &k.owner)?;
    Ok(key)
}

pub fn challenge(store: &Store, issuer: &Issuer) -> Result<Challenge> {
    let nonce = secret();
    store.write(|db| {
        db.execute("DELETE FROM challenge WHERE expires<=?", [now()])?;
        db.execute(
            "INSERT INTO challenge VALUES(?,?)",
            params![nonce, now() + 60_000],
        )?;
        Ok(())
    })?;
    Ok(Challenge {
        nonce,
        public: issuer.public.clone(),
        epoch: store.epoch,
    })
}

fn consume_nonce(db: &Connection, proof: &Proof, epoch: u64) -> Result<()> {
    if proof.epoch != epoch
        || db.execute(
            "DELETE FROM challenge WHERE nonce=? AND expires>?",
            params![proof.nonce, now()],
        )? != 1
    {
        return Err(UNAUTHENTICATED);
    }
    Ok(())
}

impl Intent {
    fn resolved_tenant(&self) -> &str {
        self.tenant
            .as_deref()
            .expect("tenant bound during enrollment")
    }
}

fn result(
    db: &Connection,
    issuer: &Issuer,
    epoch: u64,
    intent: &Intent,
    device: Option<String>,
) -> Result<Registration> {
    let mut state = Registration {
        public_grpc: None,
        ca_pem: None,
        tenant: intent.resolved_tenant().to_owned(),
        request: intent.request.clone(),
        status: "pending".into(),
        device: device.clone(),
        certificate: None,
        binding: 0,
        epoch,
        verify_key: issuer.verify_key.clone(),
        memberships: vec![],
    };
    if let Some(d) = device {
        let (cert,binding)=db.query_row(
            "SELECT cert,binding FROM device WHERE tenant=? AND id=? AND data_key=? AND csr=? AND status='active'",
            params![intent.tenant,d,intent.data_key,intent.csr],|r|Ok((r.get(0)?,r.get(1)?)))
            .optional()?.ok_or(DENIED)?;
        state.certificate = Some(cert);
        state.status = "active".into();
        state.binding = binding;
        state.memberships = network::memberships(db, &state.tenant, &d)?;
    }
    Ok(state)
}

struct Credential {
    kind: String,
    owner: String,
    networks: Vec<String>,
    manual: bool,
    plan: Option<crate::satellites::EnrollmentPlan>,
}

fn credential(
    db: &Connection,
    i: &Intent,
    hash: &str,
    approver: Option<&Actor>,
) -> Result<(Credential, Actor)> {
    let k=db.query_row("SELECT k.owner,k.networks,k.manual,k.kind,k.satellite_plan FROM enrollment_key k
        JOIN tenant t ON t.id=k.tenant WHERE t.id=? AND t.status='active' AND k.digest=? AND k.expires>?
        AND k.remaining>0 AND k.disabled=0",params![i.tenant,hash,now()],|r| Ok(Credential {
            owner:r.get(0)?,networks:json_column(r,1)?,manual:r.get(2)?,kind:r.get(3)?,plan:r.get::<_,Option<String>>(4)?.map(|_|json_column(r,4)).transpose()?
        })).optional()?.ok_or(match approver {
            Some(_) => MISSING,
            None => UNAUTHENTICATED,
        })?;
    let actor = account(db, i.resolved_tenant(), &k.owner)?;
    if let Some(a) = approver
        && (!a.can_enroll(
            &actor.id,
            &actor.role_id,
            actor.groups.iter().map(String::as_str),
        ) || k.networks.iter().any(|n| !a.can_network(n)))
    {
        return Err(MISSING);
    }
    Ok((k, actor))
}

fn eligible(
    db: &Connection,
    i: &Intent,
    hash: &str,
    approver: Option<&Actor>,
) -> Result<Credential> {
    let (mut k, actor) = credential(db, i, hash, approver)?;
    if k.kind == "employee" && actor.role != Role::Admin {
        let allowed = group_policies(db, &actor)?
            .into_iter()
            .flat_map(|p| p.networks)
            .collect::<BTreeSet<_>>();
        if k.networks.iter().any(|n| !allowed.contains(n)) {
            return Err(DENIED);
        }
    }
    k.manual |= requires_approval(db, &actor, &i.os, None)?;
    k.manual |= db.query_row("SELECT EXISTS(SELECT 1 FROM device WHERE tenant=? AND owner=? AND name=? AND status='revoked')",
        params![i.tenant,k.owner,i.name],|r|r.get::<_,bool>(0))?;
    Ok(k)
}

pub(crate) fn requires_approval(
    db: &Connection,
    actor: &Actor,
    os: &str,
    existing_device: Option<&str>,
) -> Result<bool> {
    let count: u32 = db.query_row(
        &format!(
            "SELECT count(*) FROM device d WHERE tenant=? AND owner=? AND id IS NOT ?
         AND status IN ('active','disabled') AND NOT {}",
            crate::satellites::INFRASTRUCTURE
        ),
        params![actor.tenant, actor.id, existing_device],
        |r| r.get(0),
    )?;
    let mut manual = false;
    for (name, p) in actor.groups.iter().zip(group_policies(db, actor)?) {
        if p.approval == Approval::Deny
            || (!p.systems.is_empty() && !p.systems.iter().any(|system| system == os))
        {
            return Err(DENIED);
        }
        if p.max_devices.is_some_and(|max| count >= max) {
            return Err(conflict("DEVICE_LIMIT"));
        }
        if let Some(limit) = p.group_limit {
            let total: u32 = db.query_row(
                &format!("SELECT count(*) FROM device d JOIN account a ON a.tenant=d.tenant AND a.id=d.owner
                 WHERE d.tenant=? AND d.id IS NOT ? AND d.status IN ('active','disabled')
                 AND EXISTS(SELECT 1 FROM json_each(a.groups_json) WHERE value=?) AND NOT {}",crate::satellites::INFRASTRUCTURE),
                params![actor.tenant, existing_device, name],
                |r| r.get(0),
            )?;
            if total >= limit {
                return Err(conflict("GROUP_DEVICE_LIMIT"));
            }
        }
        manual |= p.approval == Approval::Manual;
    }
    Ok(manual)
}

struct Issued {
    id: String,
    cert: String,
    fingerprint: String,
    not_after: i64,
}

fn signed(issuer: &Issuer, i: &Intent, device: String) -> Result<Issued> {
    let (cert, fingerprint) = issuer
        .issue(&i.csr, &device)
        .map_err(|_| invalid("INVALID_CSR"))?;
    Ok(Issued {
        id: device,
        not_after: crate::identity::cert_metadata(&cert)
            .map_err(|_| crate::error::UNAVAILABLE)?
            .not_after,
        cert,
        fingerprint,
    })
}

fn activate(
    db: &Connection,
    i: &Intent,
    hash: &str,
    k: Credential,
    issuer: Issued,
    approver: &str,
) -> Result<String> {
    let t = i.resolved_tenant();
    let d = issuer.id;
    if db.execute("UPDATE enrollment_key SET remaining=remaining-1 WHERE tenant=? AND digest=? AND remaining>0",
        params![t,hash])?!=1 {return Err(conflict("CREDENTIAL_USED"))}
    db.execute(
        "INSERT INTO device(tenant,id,owner,name,os,version,data_key,csr,cert,fingerprint,cert_not_after,endpoint,transports)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,(SELECT default_transports FROM settings WHERE tenant=?1))",
        params![
            t,
            d,
            k.owner,
            i.name,
            i.os,
            i.version,
            i.data_key,
            i.csr,
            issuer.cert,
            issuer.fingerprint,
            issuer.not_after,
            i.endpoint.map(|addr| addr.to_string())
        ],
    )?;
    for n in k.networks {
        network::join(db, t, &n, &d, None)?;
    }
    if let Some(plan) = k.plan {
        plan.activate(db, &account(db, t, &k.owner)?, &d, &i.name)?;
    }
    db.execute(
        "UPDATE enrollment SET status='active',device=? WHERE tenant=? AND request=?",
        params![d, t, i.request],
    )?;
    audit(db, t, approver, "enrollment.approved", &d)?;
    advance(db, t)?;
    Ok(d)
}

pub(crate) fn invalid_endpoint(addr: SocketAddr) -> bool {
    addr.ip().is_unspecified() || addr.ip().is_multicast() || addr.port() == 0
}

pub fn register(store: &Store, ca: &Issuer, mut proof: Proof) -> Result<Registration> {
    let i = &proof.intent;
    label(&i.request)?;
    label(&i.name)?;
    label(&i.os)?;
    label(&i.version)?;
    if i.endpoint.is_some_and(invalid_endpoint) {
        return Err(invalid("INVALID_ENDPOINT"));
    }
    if i.rotation.is_some() {
        return Err(DENIED);
    }
    ca.verify(&proof, None).map_err(|_| UNAUTHENTICATED)?;
    let hash = digest(proof.credential.trim());
    store.change(|db| {
        consume_nonce(db,&proof,store.epoch)?;
        // Verify the exact signed intent before binding an omitted tenant.
        if proof.intent.tenant.is_none() {
            proof.intent.tenant = Some(crate::auth::default_tenant(db)?);
        }
        let i = &proof.intent;
        let original=db.query_row("SELECT credential,intent,device,status FROM enrollment WHERE tenant=? AND request=?",
            params![i.tenant,i.request],|r|Ok((r.get::<_,String>(0)?,json_column::<Intent>(r,1)?,r.get(2)?,r.get::<_,String>(3)?))).optional()?;
        if let Some((key,intent,device,status))=original {
            if key!=hash || intent!=*i {return Err(conflict("IDEMPOTENCY_CONFLICT"))}
            if status=="cancelled" {return Err(DENIED)}
            if status=="pending" { eligible(db,i,&hash,None)?; }
            return result(db,ca,store.epoch,i,device)
        }
        let k=eligible(db,i,&hash,None)?;
        db.execute("INSERT INTO enrollment(tenant,request,credential,intent,status) VALUES(?,?,?,?,'pending')",
            params![i.tenant,i.request,hash,serde_json::to_string(i)?])?;
        if k.manual {
            audit(db,i.resolved_tenant(),&k.owner,"enrollment.requested",&i.request)?;
            db.execute("INSERT INTO alerts VALUES(?,'device.pending',?)",params![i.tenant,i.request])?;
            return result(db,ca,store.epoch,i,None)
        }
        let cert = signed(ca, i, id())?;
        let d=activate(db,i,&hash,k,cert,"auto")?;
        result(db,ca,store.epoch,i,Some(d))
    })
}

fn pending(db: &Connection, actor: &Actor, request: &str) -> Result<(Intent, String)> {
    Ok(db.query_row(
        "SELECT intent,credential FROM enrollment WHERE tenant=? AND request=? AND status='pending'",
        params![actor.tenant,request],|r|Ok((json_column(r,0)?,r.get(1)?)))?)
}

pub(crate) fn reject(db: &Connection, actor: &Actor, request: &str) -> Result<()> {
    let (intent, hash) = pending(db, actor, request)?;
    credential(db, &intent, &hash, Some(actor))?;
    crate::store::changed(db.execute(
        "UPDATE enrollment SET status='cancelled' WHERE tenant=? AND request=? AND status='pending'",
        params![actor.tenant, request],
    )?)?;
    audit(db, &actor.tenant, &actor.id, "enrollment.rejected", request)
}

pub fn approve(store: &Store, ca: &Issuer, actor: &Actor, request: &str) -> Result<String> {
    store.change(|db| {
        let (i,hash) = pending(db,actor,request)?;
        let k = eligible(db, &i, &hash, Some(actor))?;
        let cert = signed(ca, &i, id())?;
        if db.execute("UPDATE enrollment SET status='approving' WHERE tenant=? AND request=? AND status='pending'",
            params![actor.tenant,request])?!=1 {return Err(conflict("ALREADY_DECIDED"))}
        activate(db,&i,&hash,k,cert,&actor.id)
    })
}

pub(crate) fn authorize_device(
    db: &Connection,
    fingerprint: &str,
) -> rusqlite::Result<(String, u64, Option<String>)> {
    db.query_row(
        &format!(
            "SELECT d.tenant,t.rev,d.endpoint FROM device d JOIN tenant t ON t.id=d.tenant
        JOIN account a ON a.tenant=t.id AND a.id=d.owner
        WHERE (d.fingerprint=?1 OR (d.prev_fingerprint=?1 AND d.prev_expires>?2)) AND d.status='active' AND t.status='active'
        AND ({} OR (a.active=1 AND a.role!='auditor' AND (a.expires IS NULL OR a.expires>?2)))",
            crate::satellites::INFRASTRUCTURE
        ),
        params![fingerprint, now()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
}

pub fn rotate(store: &Store, ca: &Issuer, proof: Proof, peer_cert: &str) -> Result<Registration> {
    let i = &proof.intent;
    let device = i.rotation.as_deref().ok_or(MISSING)?;
    let tenant = i.tenant.as_deref().ok_or(MISSING)?;
    let (old_csr, old_key, binding, reused): (String, String, u64, bool) = store.read(|db| {
        Ok(db.query_row(
            "SELECT iif(fingerprint=?3,csr,prev_csr),iif(fingerprint=?3,data_key,prev_data_key),
                binding,csr=?5 OR data_key=?6
         FROM device WHERE tenant=?1 AND id=?2 AND status='active'
         AND (fingerprint=?3 OR (prev_fingerprint=?3 AND prev_expires>?4))",
            params![tenant, device, peer_cert, now(), i.csr, i.data_key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?)
    })?;
    if reused || i.csr == old_csr || i.data_key == old_key {
        return Err(conflict("KEY_REUSE"));
    }
    ca.verify(&proof, Some((&old_csr, &old_key)))
        .map_err(|_| UNAUTHENTICATED)?;
    let cert = signed(ca, i, device.into())?;
    store.change(|db| {
        consume_nonce(db, &proof, store.epoch)?;
        authorize_device(db, peer_cert)?;
        crate::store::changed(db.execute(
            "UPDATE device SET csr=?1,cert=?2,fingerprint=?3,data_key=?4,cert_not_after=?5,
             prev_fingerprint=?6,prev_csr=?7,prev_data_key=?8,prev_expires=iif(fingerprint=?6, ?9+86400000, prev_expires),
             rotate_requested=0,binding=binding+1,session=session+1
             WHERE tenant=?10 AND id=?11 AND binding=?12 AND status='active'
             AND (fingerprint=?6 OR (prev_fingerprint=?6 AND prev_expires>?9))",
            params![
                i.csr,
                cert.cert,
                cert.fingerprint,
                i.data_key,
                cert.not_after,
                peer_cert,
                old_csr,
                old_key,
                now(),
                tenant,
                device,
                binding
            ],
        )?)?;
        audit(db, tenant, device, "binding.rotated", device)?;
        advance(db, tenant)?;
        result(db, ca, store.epoch, i, Some(device.into()))
    })
}

pub fn set_status(db: &Connection, a: &Actor, d: &str, status: &str) -> Result<()> {
    a.require("devices:admin")?;
    let target = crate::satellites::target(db, a, d)?;
    if target.satellite {
        a.require("satellites:admin")?;
    }
    if !matches!(status, "deleted" | "revoked" | "active" | "disabled") {
        return Err(invalid("INVALID_DEVICE_STATE"));
    }
    let t = &a.tenant;
    if matches!(status, "disabled" | "deleted") {
        crate::policy::ensure_router_unused(db, t, d, None)?;
    }
    if db.execute("UPDATE device SET status=?1,session=session+1,binding=binding+(?1 IN ('revoked','deleted'))
        WHERE tenant=?2 AND id=?3 AND status!='deleted' AND (status!='revoked' OR ?1='deleted')",
        params![status,t,d])?!=1 {return Err(MISSING)}
    if matches!(status, "revoked" | "deleted") {
        db.execute("UPDATE device SET prev_fingerprint=NULL,prev_expires=NULL,prev_csr=NULL,prev_data_key=NULL,
            rotate_requested=0 WHERE tenant=? AND id=?",params![t,d])?;
        if target.os == "wireguard" {
            db.execute("UPDATE wireguard_peer SET revoked_at=coalesce(revoked_at,?) WHERE tenant=? AND device=?", params![now(),t,d])?;
        }
        for member in network::memberships(db, t, d)? {
            network::leave(db, t, &member.network, d)?;
        }
    }
    if status == "revoked" {
        db.execute(
            "INSERT INTO alerts VALUES(?,'device.revoked',?)",
            params![t, d],
        )?;
    }
    advance(db, t)?;
    audit(db, t, &a.id, "device.status", &format!("{d}/{status}"))
}
