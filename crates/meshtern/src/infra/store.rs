#[cfg(feature = "center")]
use crate::error::{Result, UNAVAILABLE, conflict};
#[cfg(feature = "center")]
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(feature = "center")]
use parking_lot::Mutex;
#[cfg(feature = "center")]
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
#[cfg(feature = "center")]
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(feature = "center")]
use std::{path::PathBuf, sync::Arc};
#[cfg(feature = "center")]
use tokio::sync::watch;
use uuid::Uuid;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_millis() as i64
}

pub fn id() -> String {
    Uuid::new_v4().to_string()
}

pub fn secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub fn digest(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(data))
}

#[cfg(feature = "center")]
pub fn json_column<T: DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    idx: usize,
) -> rusqlite::Result<T> {
    let value = row.get_ref(idx)?.as_str()?;
    serde_json::from_str(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(err))
    })
}

pub fn directory(home: &Path) -> anyhow::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(home)?;
    Ok(())
}

pub fn write_file(path: &Path, data: impl AsRef<[u8]>) -> anyhow::Result<()> {
    let tmp = path.with_extension(id());
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(data.as_ref())?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)?;
    Ok(())
}

#[cfg(feature = "center")]
struct Inner {
    db: Connection,
    fence: String,
    alerts: Option<tokio::sync::mpsc::WeakSender<crate::domain::webhooks::Event>>,
}

#[cfg(feature = "center")]
#[derive(Clone)]
pub struct Store {
    inner: Arc<Mutex<Inner>>,
    pub epoch: u64,
    pub(crate) home: PathBuf,
    pub changed: watch::Sender<u64>,
}

#[cfg(feature = "center")]
fn path(home: &Path) -> PathBuf {
    home.join("meshtern.sqlite")
}

#[cfg(feature = "center")]
fn metadata(db: &Connection) -> rusqlite::Result<(u64, String)> {
    db.prepare_cached("SELECT epoch,fence FROM authority WHERE singleton=1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
}

#[cfg(feature = "center")]
impl Store {
    pub fn create(home: &Path) -> anyhow::Result<Self> {
        directory(home)?;
        ensure!(
            !path(home).exists() && !home.join("authority").exists(),
            "Deployment already initialized"
        );
        let db = Connection::open(path(home))?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;",
        )?;
        db.execute_batch(include_str!("schema.sql"))?;
        let fence = secret();
        db.execute("INSERT INTO authority VALUES (1,1,?)", [&fence])?;
        write_file(&home.join("authority"), &fence)?;
        drop(db);
        Self::open(home)
    }

    pub fn open(home: &Path) -> anyhow::Result<Self> {
        let mut db = Connection::open_with_flags(path(home), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, fence) = metadata(&tx)?;
        ensure!(
            fs::read_to_string(home.join("authority"))? == fence,
            "Stale or incomplete authority. Recover offline and reapprove devices."
        );
        let version = tx.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?;
        if version == 1 || version == 2 {
            if version == 1 {
                tx.execute_batch("ALTER TABLE delivery ADD COLUMN lease_not_after INTEGER;")?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO reservation
                 SELECT m.tenant,network,address,device,? FROM member m JOIN device d
                 ON d.tenant=m.tenant AND d.id=m.device WHERE d.status IN ('revoked','deleted')",
                [now() + 300_000],
            )?;
            tx.execute_batch(
                r#"DELETE FROM member WHERE (tenant,device) IN
                   (SELECT tenant,id FROM device WHERE status IN ('revoked','deleted'));
                   ALTER TABLE device ADD COLUMN transports TEXT NOT NULL DEFAULT '["udp","tcp"]';
                   UPDATE device SET transports='["udp","tcp","wss"]';"#,
            )?;
        }
        if version < 6 {
            if !tx.column_exists(None, "enrollment_key", "satellite_plan")? {
                tx.execute_batch("ALTER TABLE enrollment_key ADD COLUMN satellite_plan TEXT;")?;
            }
            if !tx.column_exists(None, "device", "subnet_router")? {
                tx.execute_batch(
                    "ALTER TABLE device ADD COLUMN subnet_router INTEGER NOT NULL DEFAULT 0;",
                )?;
            }
            if version >= 3 {
                tx.execute_batch(
                    r#"ALTER TABLE device RENAME COLUMN transports TO previous_transports;
                       ALTER TABLE device ADD COLUMN transports TEXT NOT NULL DEFAULT '["udp","tcp"]';
                       UPDATE device SET transports=previous_transports;
                       ALTER TABLE device DROP COLUMN previous_transports;"#,
                )?;
            }
            tx.execute_batch(include_str!("schema.sql"))?;
            tx.execute(
                "INSERT OR IGNORE INTO settings(tenant,updated_at) SELECT id,0 FROM tenant WHERE status!='deleted'",
                [],
            )?;
        }
        if version < 5 {
            let mut tenants = tx.prepare("SELECT id FROM tenant WHERE status!='deleted'")?;
            for tenant in tenants.query_map([], |row| row.get::<_, String>(0))? {
                crate::rbac::seed(&tx, &tenant?)?;
            }
        }
        if version == 6 {
            tx.execute_batch(
                "ALTER TABLE settings ADD COLUMN default_timezone TEXT NOT NULL DEFAULT 'UTC';
                 ALTER TABLE settings ADD COLUMN max_enrollment_key_ttl_secs INTEGER NOT NULL DEFAULT 604800;
                 ALTER TABLE settings ADD COLUMN login_rate_per_min INTEGER NOT NULL DEFAULT 20;
                 PRAGMA user_version=7;",
            )?;
        }
        if version < 8 {
            if !tx.column_exists(None, "device", "rx_bps")? {
                tx.execute_batch("ALTER TABLE device ADD COLUMN rx_bps INTEGER;")?;
            }
            if !tx.column_exists(None, "device", "tx_bps")? {
                tx.execute_batch("ALTER TABLE device ADD COLUMN tx_bps INTEGER;")?;
            }
            if !tx.column_exists(None, "audit", "result")? {
                tx.execute_batch(
                    "ALTER TABLE audit ADD COLUMN result TEXT NOT NULL DEFAULT 'ok';",
                )?;
            }
            if !tx.column_exists(None, "audit", "source_ip")? {
                tx.execute_batch(
                    "ALTER TABLE audit ADD COLUMN source_ip TEXT NOT NULL DEFAULT '';",
                )?;
            }
            if !tx.column_exists(None, "audit", "detail_json")? {
                tx.execute_batch(
                    "ALTER TABLE audit ADD COLUMN detail_json TEXT NOT NULL DEFAULT '{}';",
                )?;
            }
            if !tx.column_exists(None, "settings", "audit_retention_days")? {
                tx.execute_batch(
                    "ALTER TABLE settings ADD COLUMN audit_retention_days INTEGER NOT NULL DEFAULT 90;",
                )?;
            }
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS audit_time ON audit(tenant,at_ms);
                 CREATE INDEX IF NOT EXISTS audit_action ON audit(tenant,action,at_ms);
                 PRAGMA user_version=8;",
            )?;
        }
        if version < 9 {
            tx.execute_batch(include_str!("policy_v9.sql"))?;
        }
        if version < 10 {
            for (table, column, definition) in [
                ("device", "cert_not_after", "INTEGER"),
                ("device", "prev_fingerprint", "TEXT"),
                ("device", "prev_expires", "INTEGER"),
                ("device", "prev_csr", "TEXT"),
                ("device", "prev_data_key", "TEXT"),
                ("device", "rotate_requested", "INTEGER NOT NULL DEFAULT 0"),
                (
                    "settings",
                    "auto_rotate_certs",
                    "INTEGER NOT NULL DEFAULT 1",
                ),
            ] {
                if !tx.column_exists(None, table, column)? {
                    tx.execute_batch(&format!(
                        "ALTER TABLE {table} ADD COLUMN {column} {definition}"
                    ))?;
                }
            }
            let mut devices = tx.prepare("SELECT rowid,cert FROM device")?;
            let mut update = tx.prepare("UPDATE device SET cert_not_after=? WHERE rowid=?")?;
            let mut rows = devices.query([])?;
            while let Some(row) = rows.next()? {
                let cert: String = row.get(1)?;
                let meta = crate::identity::cert_metadata(&cert)?;
                update.execute(params![meta.not_after, row.get::<_, i64>(0)?])?;
            }
        }
        if version < 11 {
            if !tx.column_exists(None, "device", "client_version")? {
                tx.execute_batch("ALTER TABLE device ADD COLUMN client_version TEXT;")?;
            }
            if !tx.column_exists(None, "settings", "metrics_token_hash")? {
                tx.execute_batch("ALTER TABLE settings ADD COLUMN metrics_token_hash TEXT;")?;
            }
        }
        if version < 12 {
            for column in ["wireguard_endpoint", "wireguard_public_key"] {
                if !tx.column_exists(None, "satellite_meta", column)? {
                    tx.execute_batch(&format!(
                        "ALTER TABLE satellite_meta ADD COLUMN {column} TEXT"
                    ))?;
                }
            }
            tx.execute_batch(include_str!("schema.sql"))?;
        }
        if version < 13 && !tx.column_exists(None, "delivery", "router_changes")? {
            tx.execute_batch("ALTER TABLE delivery ADD COLUMN router_changes TEXT;")?;
        }
        if version < 14 {
            if !tx.column_exists(None, "device", "display_name")? {
                tx.execute_batch("ALTER TABLE device ADD COLUMN display_name TEXT;")?;
            }
            tx.pragma_update(None, "user_version", 14)?;
        }
        tx.execute_batch("CREATE TEMP TABLE alerts(tenant TEXT, event TEXT, object TEXT)")?;
        tx.commit()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                db,
                fence,
                alerts: None,
            })),
            epoch,
            home: home.into(),
            changed: watch::channel(0).0,
        })
    }

    pub(crate) fn subscribe_alerts(
        &self,
        tx: &tokio::sync::mpsc::Sender<crate::domain::webhooks::Event>,
    ) {
        self.inner.lock().alerts = Some(tx.downgrade());
    }

    fn disk_fence(&self) -> Result<String> {
        if !path(&self.home).is_file() {
            return Err(UNAVAILABLE);
        }
        fs::read_to_string(self.home.join("authority")).map_err(|_| UNAVAILABLE)
    }

    fn available(&self, inner: &Inner, fence: &str) -> Result<()> {
        if fence != inner.fence || metadata(&inner.db)? != (self.epoch, inner.fence.clone()) {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }

    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut fence = self.disk_fence()?;
        let inner = self.inner.lock();
        // A writer may have advanced the fence while this reader waited for SQLite.
        if inner.fence != fence {
            fence = self.disk_fence()?;
        }
        self.available(&inner, &fence)?;
        f(&inner.db)
    }

    pub fn write<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.commit(false, f)
    }

    pub fn change<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.commit(true, f)
    }

    fn commit<T>(
        &self,
        authoritative: bool,
        f: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let mut inner = self.inner.lock();
        self.available(&inner, &self.disk_fence()?)?;
        let tx = inner
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let before = tx.total_changes();
        let value = f(&tx)?;
        if !authoritative || tx.total_changes() == before {
            tx.commit()?;
            return Ok(value);
        }
        // TEMP rows participate in rollback, including failed batches. Publish only after commit.
        let alerts = {
            tx.prepare_cached("DELETE FROM alerts RETURNING tenant,event,object")?
                .query_map([], |row| {
                    Ok(crate::domain::webhooks::Event {
                        tenant: row.get(0)?,
                        event: row.get(1)?,
                        object: row.get(2)?,
                        timestamp: now(),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        // An older SQLite backup must never match the live deployment's write fence.
        let fence = secret();
        tx.execute("UPDATE authority SET fence=?", [&fence])?;
        let authority = self.home.join("authority");
        write_file(&authority, &fence).map_err(|_| UNAVAILABLE)?;
        if let Err(error) = tx.commit() {
            // Only undo our own fence after SQLite confirms the old state.
            let previous = inner.fence.clone();
            let guard = inner
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            if metadata(&guard)? == (self.epoch, previous.clone())
                && fs::read_to_string(&authority).map_err(|_| UNAVAILABLE)? == fence
            {
                write_file(&authority, previous).map_err(|_| UNAVAILABLE)?;
            }
            return Err(error.into());
        }
        inner.fence = fence;
        if let Some(tx) = inner.alerts.as_ref().and_then(|s| s.upgrade()) {
            for alert in alerts {
                let _ = tx.try_send(alert);
            }
        }
        self.changed.send_modify(|n| *n += 1);
        Ok(value)
    }

    pub fn backup(&self, destination: &Path) -> anyhow::Result<()> {
        ensure!(!destination.exists(), "Refusing to replace existing backup");
        let mut source =
            Connection::open_with_flags(path(&self.home), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let snapshot = source.transaction()?;
        {
            // Pin the WAL snapshot while the fence and database agree. The
            // writer can resume before the potentially long copy starts.
            let mut inner = self.inner.lock();
            let guard = inner
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure!(
                metadata(&snapshot)?
                    == (self.epoch, fs::read_to_string(self.home.join("authority"))?),
                "Cannot back up a stale authority"
            );
            guard.commit()?;
        }
        snapshot.backup(rusqlite::MAIN_DB, destination, None)?;
        #[cfg(unix)]
        fs::set_permissions(
            destination,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        Ok(())
    }

    pub fn recover(home: &Path, backup: &Path) -> anyhow::Result<()> {
        let source = Connection::open_with_flags(backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let prior = metadata(&source)?.0;
        directory(home)?;
        let previous = path(home);
        let current = match previous.try_exists()? {
            false => None,
            true => {
                ensure!(
                    previous.canonicalize()? != backup.canonicalize()?,
                    "Use a separate backup file"
                );
                let db = Connection::open_with_flags(&previous, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
                match metadata(&db) {
                    Ok((epoch, _)) => Some(epoch),
                    Err(_) if previous.metadata()?.len() == 0 => None,
                    Err(err)
                        if matches!(
                            err.sqlite_error_code(),
                            Some(
                                rusqlite::ErrorCode::DatabaseCorrupt
                                    | rusqlite::ErrorCode::NotADatabase
                            )
                        ) =>
                    {
                        None
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        };
        let recovery = home.join("recovered.sqlite");
        ensure!(
            !recovery.exists(),
            "Inspect recovered.sqlite before retrying recovery"
        );
        source.backup(rusqlite::MAIN_DB, &recovery, None)?;
        let mut restored = Connection::open(&recovery)?;
        let fence = secret();
        let tx = restored.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.table_exists(None, "mfa_challenge")? {
            tx.execute("DELETE FROM mfa_challenge", [])?;
        }
        if tx.column_exists(None, "device", "prev_fingerprint")? {
            tx.execute_batch("UPDATE device SET prev_fingerprint=NULL,prev_expires=NULL,prev_csr=NULL,prev_data_key=NULL,rotate_requested=0")?;
        }
        tx.execute_batch(
            "DELETE FROM session; DELETE FROM challenge; DELETE FROM oidc_flow;
            DELETE FROM delivery; DELETE FROM operation; DELETE FROM cursor; DELETE FROM rule;
            UPDATE delegation SET revoked=1; UPDATE enrollment_key SET disabled=1;
            UPDATE enrollment SET status='cancelled'; UPDATE account SET active=0;
            UPDATE device SET status='revoked', binding=binding+1, session=session+1;
            UPDATE tenant SET rev=rev+1;",
        )?;
        tx.execute(
            "UPDATE authority SET epoch=?,fence=?",
            params![
                current.unwrap_or_else(|| now() as u64).max(prior) + 1,
                &fence
            ],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO reservation SELECT tenant,network,address,device,? FROM member",
            [now() + 300_000],
        )?;
        tx.execute("DELETE FROM member", [])?;
        tx.commit()?;
        restored.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(restored);
        let old = format!("pre-recovery-{}.sqlite", id());
        write_file(&home.join("authority"), &fence)?;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let file = home.join(format!("meshtern.sqlite{suffix}"));
            if file.try_exists()? {
                fs::rename(file, home.join(format!("{old}{suffix}")))
                    .context("move prior authority")?;
            }
        }
        fs::rename(recovery, previous)?;
        Ok(())
    }
}

#[cfg(feature = "center")]
tokio::task_local! {
    pub(crate) static AUDIT_IP: std::net::IpAddr;
}

#[cfg(feature = "center")]
pub(crate) fn audit_source_ip() -> String {
    AUDIT_IP.try_with(ToString::to_string).unwrap_or_default()
}

#[cfg(feature = "center")]
pub fn audit(db: &Connection, tenant: &str, actor: &str, action: &str, object: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit(tenant,actor,action,object,at_ms,source_ip) VALUES(?,?,?,?,?,?)",
        params![tenant, actor, action, object, now(), audit_source_ip()],
    )?;
    Ok(())
}

#[cfg(feature = "center")]
#[allow(clippy::too_many_arguments)]
pub fn audit_event(
    db: &Connection,
    tenant: &str,
    actor: &str,
    action: &str,
    object: &str,
    result: &str,
    source_ip: &str,
    detail: &serde_json::Value,
) -> Result<()> {
    let encoded = serde_json::to_string(detail)?;
    db.execute(
        "INSERT INTO audit(tenant,actor,action,object,at_ms,result,source_ip,detail_json) VALUES(?,?,?,?,?,?,?,?)",
        params![tenant, actor, action, object, now(), result, source_ip, encoded],
    )?;
    Ok(())
}

#[cfg(feature = "center")]
pub fn advance(db: &Connection, tenant: &str) -> Result<u64> {
    let rev = db.query_row(
        "UPDATE tenant SET rev=rev+1 WHERE id=? AND status='active' RETURNING rev",
        [tenant],
        |r| r.get(0),
    )?;
    Ok(rev)
}

#[cfg(feature = "center")]
pub fn changed(count: usize) -> Result<()> {
    if count == 0 {
        return Err(conflict("STALE_STATE"));
    }
    Ok(())
}
