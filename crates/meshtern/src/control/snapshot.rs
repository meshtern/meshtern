use super::{Catalog, Center, Subscription, check};
use crate::{
    error::{Result, UNAVAILABLE, invalid},
    identity::Issuer,
    policy::{ObservedEndpoint, View},
    store::{digest, now},
    wire::{Applied, Scope, ViewUpdate, applied::Result as Outcome},
};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, encode};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PURPOSE: &str = "meshtern.control.v1.snapshot";
const SEQUENCE_BLOCK: u64 = 128;

#[derive(Serialize, Deserialize, Debug)]
pub struct Snapshot {
    pub scope: Scope,
    pub seq: u64,
    pub rev: u64,
    pub operations: Vec<String>,
    pub issued: i64,
    pub view: View,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observed_endpoints: BTreeMap<String, ObservedEndpoint>,
    purpose: String,
    issuer: String,
}

impl Snapshot {
    fn issue(self, ca: &Issuer) -> Result<ViewUpdate> {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.issuer.clone());
        let signed_view = encode(&header, &self, &ca.signer)
            .map_err(|_| UNAVAILABLE)?
            .into_bytes();
        Ok(ViewUpdate {
            base_seq: 0,
            view_seq: self.seq,
            policy_rev: self.rev,
            full_snapshot: true,
            operation_ids: self.operations,
            signed_view,
        })
    }

    pub fn verify(update: &ViewUpdate, scope: &Scope, key: &str) -> anyhow::Result<Self> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        let token = decode::<Self>(
            std::str::from_utf8(&update.signed_view)?,
            &DecodingKey::from_ed_pem(key.as_bytes())?,
            &validation,
        )?;
        let s = token.claims;
        anyhow::ensure!(
            s.purpose == PURPOSE
                && s.issuer == digest(key)
                && token.header.kid.as_ref() == Some(&s.issuer)
                && &s.scope == scope
                && s.seq == update.view_seq
                && s.rev == update.policy_rev
                && update.full_snapshot
                && update.base_seq == 0
                && s.operations == update.operation_ids
                && s.view.local.device == scope.device_id
                && s.view.local.network == scope.network_id
                && s.view.local.binding == scope.binding_ver,
            "Snapshot does not match its signed audience or version"
        );
        Ok(s)
    }
}

impl Center {
    pub(super) fn reserve(db: &Connection, s: &Scope) -> Result<(u64, Vec<String>)> {
        let reserved = db.query_row(
                "INSERT INTO cursor(tenant,network,device,seq) VALUES(?,?,?,?)
                ON CONFLICT(tenant,network,device) DO UPDATE SET seq=seq+excluded.seq RETURNING seq",
                params![s.tenant_id, s.network_id, s.device_id, SEQUENCE_BLOCK],
                |r| r.get::<_, u64>(0),
            )?;
        let seq = reserved - SEQUENCE_BLOCK + 1;
        let mut operations = db
            .prepare_cached(
                "UPDATE delivery SET epoch=?,binding=?,session=?,seq=?,reason=NULL
                WHERE tenant=? AND device=? AND network=? AND applied IS NULL RETURNING operation",
            )?
            .query_map(
                params![
                    s.recovery_epoch,
                    s.binding_ver,
                    s.session_epoch,
                    seq,
                    s.tenant_id,
                    s.device_id,
                    s.network_id
                ],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        operations.sort();
        Ok((seq, operations))
    }

    pub(super) fn snapshot(
        &self,
        scope: &Scope,
        catalog: &Catalog,
        view: &View,
        at: i64,
        sub: &mut Subscription,
        pending: bool,
    ) -> Result<ViewUpdate> {
        let s = scope;
        // Source-only changes can use the session's durable reservation. Executor
        // changes and pending deliveries must still bind receipts in SQLite.
        sub.use_reserved = !pending
            && sub.acknowledged
            && sub.seq < sub.reserved
            && sub
                .view
                .as_ref()
                .is_some_and(|old| old.incoming == view.incoming && old.transit == view.transit);
        let (seq, operations) = match sub.use_reserved {
            true => (sub.seq + 1, Vec::new()),
            false => {
                let (seq, operations) = self.store.write(|db| {
                    if check(db, s)? != catalog.rev {
                        return Err(invalid("STALE_COMPILE"));
                    }
                    Self::reserve(db, s)
                })?;
                sub.reserved = seq + SEQUENCE_BLOCK - 1;
                (seq, operations)
            }
        };
        Snapshot {
            scope: scope.clone(),
            seq,
            rev: catalog.rev,
            operations,
            issued: at,
            view: view.clone(),
            observed_endpoints: sub.observed_endpoints.clone(),
            purpose: PURPOSE.into(),
            issuer: digest(&self.ca.verify_key),
        }
        .issue(&self.ca)
    }

    pub(super) fn applied(&self, s: &Scope, ack: &Applied) -> Result<()> {
        self.store.write(|db|{
            check(db,s)?;
            if ack.result()!=Outcome::Applied {
                db.execute("UPDATE delivery SET reason=? WHERE tenant=? AND device=? AND network=?
                    AND session=? AND seq=? AND applied IS NULL",
                    params![ack.result().as_str_name(),s.tenant_id,s.device_id,s.network_id,s.session_epoch,ack.view_seq])?;
                return Ok(())
            }
            db.execute("UPDATE cursor SET applied=?1 WHERE tenant=?2 AND device=?3 AND network=?4 AND seq>=?1 AND applied<?1",
                params![ack.view_seq,s.tenant_id,s.device_id,s.network_id])?;
            if !ack.operation_id.is_empty(){
                db.execute("UPDATE delivery SET applied=?,reason=NULL WHERE tenant=? AND device=? AND network=?
                    AND operation=? AND epoch=? AND binding=? AND session=? AND seq=? AND applied IS NULL",
                    params![now(),s.tenant_id,s.device_id,s.network_id,ack.operation_id,s.recovery_epoch,
                        s.binding_ver,s.session_epoch,ack.view_seq])?;
            }
            Ok(())
        })
    }
}
