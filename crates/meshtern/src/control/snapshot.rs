use super::{Catalog, Center, RouterSupport, Subscription, session_revision};
use crate::{
    error::{Result, UNAVAILABLE, invalid},
    identity::Issuer,
    lease::{PURPOSE, RouterServiceChanges, Snapshot},
    policy::View,
    store::{digest, json_column, now},
    wire::{Applied, Scope, ViewUpdate, applied::Result as Outcome},
};
use jsonwebtoken::{Algorithm, Header, encode};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;

const SEQUENCE_BLOCK: u64 = 128;

#[derive(Default)]
pub(super) struct Reservation {
    pub seq: u64,
    pub operations: Vec<String>,
    pub(super) router_changes: BTreeMap<String, RouterServiceChanges>,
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
}

impl Center {
    pub(super) fn reserve(db: &Connection, s: &Scope) -> Result<Reservation> {
        let reserved = db.query_row(
                "INSERT INTO cursor(tenant,network,device,seq) VALUES(?,?,?,?)
                ON CONFLICT(tenant,network,device) DO UPDATE SET seq=seq+excluded.seq RETURNING seq",
                params![s.tenant_id, s.network_id, s.device_id, SEQUENCE_BLOCK],
                |r| r.get::<_, u64>(0),
            )?;
        let mut reservation = Reservation {
            seq: reserved - SEQUENCE_BLOCK + 1,
            ..Default::default()
        };
        let mut statement = db
            .prepare_cached(
                "UPDATE delivery SET epoch=?,binding=?,session=?,seq=?,
                reason=CASE WHEN reason LIKE 'ROUTER_%' THEN reason END
                WHERE tenant=? AND device=? AND network=? AND applied IS NULL RETURNING operation,router_changes",
            )?;
        let mut rows = statement.query(params![
            s.recovery_epoch,
            s.binding_ver,
            s.session_epoch,
            reservation.seq,
            s.tenant_id,
            s.device_id,
            s.network_id
        ])?;
        while let Some(row) = rows.next()? {
            let operation: String = row.get(0)?;
            if !matches!(row.get_ref(1)?, rusqlite::types::ValueRef::Null) {
                reservation
                    .router_changes
                    .insert(operation.clone(), json_column(row, 1)?);
            }
            reservation.operations.push(operation);
        }
        reservation.operations.sort();
        Ok(reservation)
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
        let Reservation {
            seq,
            operations,
            mut router_changes,
        } = match sub.use_reserved {
            true => Reservation {
                seq: sub.seq + 1,
                ..Default::default()
            },
            false => {
                let reservation = self.store.write(|db| {
                    if session_revision(db, s)? != Some(catalog.rev) {
                        return Err(invalid("STALE_COMPILE"));
                    }
                    Self::reserve(db, s)
                })?;
                sub.reserved = reservation.seq + SEQUENCE_BLOCK - 1;
                reservation
            }
        };
        let rotate_requested = self.store.read(|db| {
            let mut query = db.prepare_cached(
                "SELECT d.rotate_requested OR (s.auto_rotate_certs AND coalesce(d.cert_not_after<?3,0))
                 FROM device d JOIN settings s USING(tenant) WHERE d.tenant=?1 AND d.id=?2"
            )?;
            Ok(query.query_row(params![s.tenant_id, s.device_id, at+30*86_400_000_i64], |r| r.get(0))?)
        })?;
        let mut view = sub.candidates.apply(view.clone());
        sub.unsupported.clear();
        if !sub.subnet_gateway {
            for entry in view.incoming.iter_mut().filter(|i| i.include_gateway) {
                entry.include_gateway = false;
                for (operation, changes) in &router_changes {
                    if changes.contains_key(&entry.grant.generation) {
                        sub.unsupported.insert(operation.clone());
                    }
                }
            }
        }
        if sub.router_input != RouterSupport::Ports {
            // A legacy agent must never interpret a managed service as ordinary device access.
            view.incoming.retain_mut(|entry| {
                if sub.router_input == RouterSupport::None && !sub.subnet_gateway {
                    entry.lan_gateway = false;
                }
                if entry.router_access.is_none() {
                    return true;
                }
                let generation = &entry.grant.generation;
                entry.grant.services.retain(|service| {
                    let id = service.router_service().unwrap_or_default();
                    if sub.router_input.accepts(&id) {
                        return true;
                    }
                    for (operation, changes) in &router_changes {
                        if changes.get(generation).is_some_and(|set| set.contains(&id)) {
                            sub.unsupported.insert(operation.clone());
                        }
                    }
                    false
                });
                !entry.grant.services.is_empty()
            });
            if sub.router_input == RouterSupport::None && !sub.subnet_gateway {
                router_changes.clear();
            }
        }
        Snapshot {
            rotate_requested,
            scope: scope.clone(),
            seq,
            rev: catalog.rev,
            operations,
            router_changes,
            issued: at,
            view,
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
                let reason = match ack.reason_code.as_str() {
                    code @ ("ROUTER_UNSUPPORTED" | "ROUTER_DISABLED" | "ROUTER_SERVICE_DENIED"
                    | "ROUTER_LAN_UNAVAILABLE" | "ROUTER_FIREWALL_FAILED" | "ROUTER_MANUAL_RULE")
                        if ack.result() == Outcome::Failed => code,
                    _ => ack.result().as_str_name(),
                };
                db.execute("UPDATE delivery SET reason=? WHERE tenant=? AND device=? AND network=?
                    AND session=? AND seq=? AND applied IS NULL AND (?7='' OR operation=?7)",
                    params![reason,s.tenant_id,s.device_id,s.network_id,s.session_epoch,ack.view_seq,ack.operation_id])?;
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
