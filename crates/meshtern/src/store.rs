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
    db.query_row(
        "SELECT epoch,fence FROM authority WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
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
        let db = Connection::open_with_flags(path(home), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
        let (epoch, fence) = metadata(&db)?;
        ensure!(
            fs::read_to_string(home.join("authority"))? == fence,
            "Stale or incomplete authority. Recover offline and reapprove devices."
        );
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner { db, fence })),
            epoch,
            home: home.into(),
            changed: watch::channel(0).0,
        })
    }

    fn available(&self, inner: &Inner) -> Result<()> {
        if !path(&self.home).is_file()
            || fs::read_to_string(self.home.join("authority")).map_err(|_| UNAVAILABLE)?
                != inner.fence
            || metadata(&inner.db)? != (self.epoch, inner.fence.clone())
        {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }

    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let inner = self.inner.lock();
        self.available(&inner)?;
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
        self.available(&inner)?;
        let tx = inner
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = f(&tx)?;
        if !authoritative {
            tx.commit()?;
            return Ok(value);
        }
        // An older SQLite backup must never match the live deployment's write fence.
        let fence = secret();
        tx.execute("UPDATE authority SET fence=?", [&fence])?;
        write_file(&self.home.join("authority"), &fence).map_err(|_| UNAVAILABLE)?;
        tx.commit()?;
        inner.fence = fence;
        self.changed.send_modify(|n| *n += 1);
        Ok(value)
    }

    pub fn backup(&self, destination: &Path) -> anyhow::Result<()> {
        ensure!(!destination.exists(), "Refusing to replace existing backup");
        let inner = self.inner.lock();
        self.available(&inner)?;
        inner.db.backup(rusqlite::MAIN_DB, destination, None)?;
        #[cfg(unix)]
        fs::set_permissions(
            destination,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        Ok(())
    }

    pub fn recover(home: &Path, backup: &Path) -> anyhow::Result<()> {
        let db = Connection::open_with_flags(path(home), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let current = metadata(&db)?.0;
        let source = Connection::open_with_flags(backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let prior = metadata(&source)?.0;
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
            params![current.max(prior) + 1, &fence],
        )?;
        tx.commit()?;
        restored.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(restored);
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(db);
        let old = home.join(format!("pre-recovery-{}.sqlite", id()));
        write_file(&home.join("authority"), &fence)?;
        fs::rename(path(home), &old).context("move prior authority")?;
        fs::rename(recovery, path(home))?;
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
