use meshtern::{
    identity::{Challenge, Intent, Issuer, Keys, Proof},
    store::{Store, id, secret},
};
use rusqlite::params;
use std::fs;
use tempfile::tempdir;

#[test]
fn reloading_an_old_database_fails_and_recovery_invalidates_access() -> anyhow::Result<()> {
    let home = tempdir()?;
    let db = Store::create(home.path())?;
    db.change(|c| {
        c.execute("INSERT INTO tenant(id,name,creation,digest) VALUES ('t','Acme','r','d')",[])?;
        c.execute("INSERT INTO account(tenant,id,login,role,groups_json,scope_json) VALUES ('t','a','owner','admin','[]','[]')",[])?;
        c.execute("INSERT INTO device(tenant,id,owner,name,os,version,data_key,csr,cert,fingerprint)
                   VALUES ('t','device','a','node','linux','1','k','csr','crt','f')",[])?;
        c.execute("INSERT INTO rule VALUES ('t','access','{}','g1')",[])?;
        Ok(())
    })?;
    let backup = home.path().join("backup.sqlite");
    db.backup(&backup)?;
    db.change(|c| {
        c.execute("DELETE FROM rule", [])?;
        c.execute("UPDATE device SET status='revoked'", [])?;
        Ok(())
    })?;
    drop(db);
    fs::copy(&backup, home.path().join("meshtern.sqlite"))?;
    assert!(Store::open(home.path()).is_err());
    Store::recover(home.path(), &backup)?;
    let recovered = Store::open(home.path())?;
    assert_eq!(recovered.epoch, 2);
    recovered.read(|c| {
        let counts: (i64, i64, i64) = c.query_row(
            "SELECT (SELECT count(*) FROM device WHERE status='active'),
          (SELECT count(*) FROM account WHERE active=1),(SELECT count(*) FROM rule)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!(counts, (0, 0, 0));
        Ok(())
    })?;
    fs::rename(
        home.path().join("meshtern.sqlite"),
        home.path().join("detached"),
    )?;
    assert!(recovered.read(|_| Ok(())).is_err());
    let fresh = home.path().join("new-drive");
    Store::recover(&fresh, &backup)?;
    assert!(Store::open(&fresh)?.epoch > 1);
    for damage in [b"damaged database".as_slice(), b""] {
        fs::write(fresh.join("meshtern.sqlite"), damage)?;
        Store::recover(&fresh, &backup)?;
        assert!(Store::open(&fresh)?.epoch > 1);
    }
    Ok(())
}

#[test]
fn a_failed_commit_restores_the_fence_and_online_backup_pins_the_committed_revision()
-> anyhow::Result<()> {
    let home = tempdir()?;
    let store = Store::create(home.path())?;
    let backup_reader = Store::open(home.path())?;
    let before = fs::read(home.path().join("authority"))?;
    let failed = store.change(|db| {
        db.execute_batch("PRAGMA defer_foreign_keys=ON;")?;
        db.execute(
            "INSERT INTO group_policy VALUES ('missing', 'staff', '{}')",
            [],
        )?;
        Ok(())
    });
    assert_eq!(failed.unwrap_err().1, "CONSTRAINT_VIOLATION");
    assert_eq!(fs::read(home.path().join("authority"))?, before);
    store.change(|db| {
        db.execute(
            "INSERT INTO tenant(id,name,creation,digest) VALUES ('t','Acme','r','d')",
            [],
        )?;
        Ok(())
    })?;
    let backup = home.path().join("online.sqlite");
    backup_reader.backup(&backup)?;
    let snapshot = rusqlite::Connection::open(backup)?;
    assert_eq!(
        snapshot.query_row("SELECT name FROM tenant", [], |r| r.get::<_, String>(0))?,
        "Acme"
    );
    Ok(())
}

#[test]
fn failed_transaction_does_not_consume_a_tenant_slot() -> anyhow::Result<()> {
    let home = tempdir()?;
    let store = Store::create(home.path())?;
    assert!(
        store
            .change(|db| {
                for tenant in ["one", "two"] {
                    db.execute(
                        "INSERT INTO tenant(id,name,creation,digest)VALUES(?,?,?,?)",
                        params![tenant, tenant, "same request", "request"],
                    )?;
                }
                Ok(())
            })
            .is_err()
    );
    let total = store
        .read(|db| Ok(db.query_row("SELECT COUNT(*) FROM tenant", [], |r| r.get::<_, i32>(0))?))?;
    assert_eq!(total, 0);
    Ok(())
}

#[test]
fn rotation_requires_both_old_keys_and_both_new_keys() -> anyhow::Result<()> {
    let home = tempdir()?;
    Issuer::init(home.path(), vec!["localhost".into()])?;
    let ca = Issuer::load(home.path())?;
    let old = Keys::generate()?;
    let keys = Keys::generate()?;
    let new = Intent {
        tenant: Some(id()),
        request: id(),
        name: "node".into(),
        os: "linux".into(),
        version: "1".into(),
        endpoint: None,
        data_key: keys.public.clone(),
        csr: keys.csr.clone(),
        rotation: Some(id()),
    };
    let mut proof = Proof::create(
        new,
        secret(),
        Challenge {
            nonce: id(),
            public: ca.public.clone(),
            epoch: 1,
        },
        &keys,
        Some(&old),
    )?;
    let previous = Some((old.csr.as_str(), old.public.as_str()));
    ca.verify(&proof, previous)?;
    ca.issue(&proof.intent.csr, "node")?;
    assert!(ca.verify(&proof, Some((&old.csr, &keys.public))).is_err());
    proof.intent.request = id();
    assert!(ca.verify(&proof, previous).is_err());
    Ok(())
}
