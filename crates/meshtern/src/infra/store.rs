use crate::error::{Result, UNAVAILABLE, conflict};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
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

struct Inner {
    db: Connection,
    fence: String,
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<Mutex<Inner>>,
    pub epoch: u64,
    home: PathBuf,
    pub changed: watch::Sender<u64>,
}

fn path(home: &Path) -> PathBuf {
    home.join("meshtern.sqlite")
}

fn metadata(db: &Connection) -> rusqlite::Result<(u64, String)> {
    db.prepare_cached("SELECT epoch,fence FROM authority WHERE singleton=1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
}

impl Store {
    pub fn create(home: &Path) -> anyhow::Result<Self> {
        directory(home)?;
        ensure!(
            !path(home).exists() && !home.join("authority").exists(),
            "Deployment already initialized"
        );
        let db = Connection::open(path(home))?;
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
                   ALTER TABLE device ADD COLUMN transports TEXT NOT NULL DEFAULT '["udp","tcp","wss"]';"#,
            )?;
        }
        if version < 4 {
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS audit_object ON audit(tenant,action,object,actor);
                 CREATE INDEX IF NOT EXISTS audit_feed ON audit(tenant,id);
                 PRAGMA user_version = 4;",
            )?;
        }
        if version < 5 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS rbac_role(
                    tenant TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '', builtin INTEGER NOT NULL DEFAULT 0,
                    permissions TEXT NOT NULL, resource_scopes TEXT NOT NULL, updated_at INTEGER NOT NULL,
                    PRIMARY KEY(tenant,id), UNIQUE(tenant,name));
                 CREATE TABLE IF NOT EXISTS account_rbac(
                    tenant TEXT NOT NULL, account TEXT NOT NULL, role_id TEXT NOT NULL,
                    resource_scopes TEXT NOT NULL, PRIMARY KEY(tenant,account));
                 CREATE TABLE IF NOT EXISTS api_token_profile(
                    tenant TEXT NOT NULL,id TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL DEFAULT '',
                    permissions TEXT NOT NULL,resource_scopes TEXT NOT NULL,max_ttl_secs INTEGER NOT NULL,
                    created_by TEXT NOT NULL,created_at INTEGER NOT NULL,
                    PRIMARY KEY(tenant,id), UNIQUE(tenant,name));
                 CREATE TABLE IF NOT EXISTS satellite_meta(
                    tenant TEXT NOT NULL,device TEXT NOT NULL,region TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',p2p_assist INTEGER NOT NULL DEFAULT 1,
                    updated_at INTEGER NOT NULL,PRIMARY KEY(tenant,device));
                 PRAGMA user_version=5;"
            )?;
            if !tx.column_exists(None, "enrollment_key", "satellite_plan")? {
                tx.execute_batch("ALTER TABLE enrollment_key ADD COLUMN satellite_plan TEXT;")?;
            }
            let mut tenants = tx.prepare("SELECT id FROM tenant WHERE status!='deleted'")?;
            for tenant in tenants.query_map([], |row| row.get::<_, String>(0))? {
                crate::rbac::seed(&tx, &tenant?)?;
            }
        }
        tx.commit()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner { db, fence })),
            epoch,
            home: home.into(),
            changed: watch::channel(0).0,
        })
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

pub fn audit(db: &Connection, tenant: &str, actor: &str, action: &str, object: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit(tenant,actor,action,object,at_ms) VALUES(?,?,?,?,?)",
        params![tenant, actor, action, object, now()],
    )?;
    Ok(())
}

pub fn advance(db: &Connection, tenant: &str) -> Result<u64> {
    let rev = db.query_row(
        "UPDATE tenant SET rev=rev+1 WHERE id=? AND status='active' RETURNING rev",
        [tenant],
        |r| r.get(0),
    )?;
    Ok(rev)
}

pub fn changed(count: usize) -> Result<()> {
    if count == 0 {
        return Err(conflict("STALE_STATE"));
    }
    Ok(())
}
