use super::{Catalog, Center, Subscription, session_revision};
use crate::{
    error::{Result, UNAVAILABLE, invalid},
    identity::Issuer,
    lease::{PURPOSE, Snapshot},
    policy::View,
    store::{digest, now},
    wire::{Applied, Scope, ViewUpdate, applied::Result as Outcome},
};
use jsonwebtoken::{Algorithm, Header, encode};
use rusqlite::{Connection, params};

const SEQUENCE_BLOCK: u64 = 128;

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
            && sub.view.as_ref().is_some_and(|old| {
                old.incoming == view.incoming
                    && old.wireguard_peers == view.wireguard_peers
                    && old.transit == view.transit
            });
        let (seq, operations) = match sub.use_reserved {
            true => (sub.seq + 1, Vec::new()),
            false => {
                let (seq, operations) = self.store.write(|db| {
                    if session_revision(db, s)? != Some(catalog.rev) {
                        return Err(invalid("STALE_COMPILE"));
                    }
                    Self::reserve(db, s)
                })?;
                sub.reserved = seq + SEQUENCE_BLOCK - 1;
                (seq, operations)
            }
        };
        let rotate_requested = self.store.read(|db| {
            let mut query = db.prepare_cached(
                "SELECT d.rotate_requested OR (s.auto_rotate_certs AND coalesce(d.cert_not_after<?3,0))
                 FROM device d JOIN settings s USING(tenant) WHERE d.tenant=?1 AND d.id=?2"
            )?;
            Ok(query.query_row(params![s.tenant_id, s.device_id, at+30*86_400_000_i64], |r| r.get(0))?)
        })?;
        Snapshot {
            rotate_requested,
            scope: scope.clone(),
            seq,
            rev: catalog.rev,
            operations,
            issued: at,
            view: sub.candidates.apply(view.clone()),
            observed_endpoints: sub.candidates.observed.clone(),
            purpose: PURPOSE.into(),
            issuer: digest(&self.ca.verify_key),
        }
        .issue(&self.ca)
    }

    pub(super) fn applied(&self, s: &Scope, ack: &Applied) -> Result<()> {
        self.store.write(|db|{
            session_revision(db,s)?;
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
