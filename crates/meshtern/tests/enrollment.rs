mod common;

use anyhow::Result;
use common::Lab;
use meshtern::{
    auth::{TenantInput, create_tenant},
    enroll,
    identity::{Intent, Keys, Proof},
    network,
    store::{Store, digest, id, now},
};
use rusqlite::params;

#[test]
fn concurrent_registration_and_cooling_keep_the_last_ip_exclusive() -> Result<()> {
    let lab = Lab::new("10.120.0.19/32")?;
    let key = lab.key(3, "setup")?;
    let registered = std::thread::scope(|s| {
        let handles: Vec<_> = (0..6)
            .map(|_| s.spawn(|| lab.register(&key, &Keys::generate()?, &id())))
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap().ok())
            .collect::<Vec<_>>()
    });
    assert_eq!(registered.len(), 1);
    let device = registered[0].device.as_ref().unwrap();
    lab.store.change(|db| {
        let remaining: i64 =
            db.query_row("SELECT remaining FROM enrollment_key", [], |r| r.get(0))?;
        assert_eq!(remaining, 2);
        enroll::set_status(db, &lab.admin, device, "disabled")?;
        assert_eq!(
            network::memberships(db, &lab.admin.tenant, device)?.len(),
            1
        );
        enroll::set_status(db, &lab.admin, device, "deleted")
    })?;
    assert!(lab.register(&key, &Keys::generate()?, "late").is_err());
    Ok(())
}

#[test]
fn approved_migration_only_transfers_an_address_after_cooling() -> Result<()> {
    let lab = Lab::new("10.2.0.0/29")?;
    let key = lab.key(2, "setup")?;
    let old = lab.register(&key, &Keys::generate()?, "original")?;
    let ip = old.memberships[0].address;
    let next = lab
        .register(&key, &Keys::generate()?, "replacement")?
        .device
        .unwrap();
    let old = old.device.unwrap();
    lab.store
        .change(|db| enroll::set_status(db, &lab.admin, &old, "deleted"))?;
    let transfer =
        |db: &rusqlite::Connection| network::migrate(db, &lab.admin, &lab.network, ip, &old, &next);
    assert_eq!(
        lab.store.change(transfer).err().unwrap().1,
        "ADDRESS_COOLING"
    );
    lab.store.change(|db| {
        db.execute("UPDATE reservation SET until_ms=?", [now() - 1])?;
        Ok(())
    })?;
    assert_eq!(lab.store.change(transfer)?.address, ip);
    Ok(())
}

#[test]
fn same_intent_is_idempotent_and_key_rotation_preserves_the_address() -> Result<()> {
    let lab = Lab::new("10.121.0.0/29")?;
    for kind in ["invitation", "one_time", "setup"] {
        let key = lab.key(1, kind)?;
        let keys = Keys::generate()?;
        let first = lab.register(&key, &keys, kind)?;
        assert_eq!(lab.register(&key, &keys, kind)?.device, first.device);
        assert!(lab.register(&key, &Keys::generate()?, kind).is_err());
        assert!(lab.register(&key, &Keys::generate()?, "another").is_err());
        let (fingerprint,count):(String,i64)=lab.store.read(|db|Ok(db.query_row(
            "SELECT fingerprint,remaining FROM device JOIN enrollment_key USING(tenant) WHERE device.id=? AND digest=?",
            params![first.device,digest(&key)],|r|Ok((r.get(0)?,r.get(1)?)))?))?;
        assert_eq!(count, 0);
        let fresh = Keys::generate()?;
        let rotation = || -> Result<Proof> {
            let intent = Intent {
                tenant: lab.admin.tenant.clone(),
                request: id(),
                name: kind.into(),
                os: "linux".into(),
                version: "0.2.0".into(),
                endpoint: None,
                data_key: fresh.public.clone(),
                csr: fresh.csr.clone(),
                rotation: first.device.clone(),
            };
            Proof::create(
                intent,
                String::new(),
                enroll::challenge(&lab.store, &lab.ca)?,
                &fresh,
                Some(&keys),
            )
        };
        let rotated = enroll::rotate(&lab.store, &lab.ca, rotation()?, &fingerprint)?;
        assert_eq!(rotated.binding, 2);
        assert_eq!(rotated.memberships[0].id, first.memberships[0].id);
        assert!(enroll::rotate(&lab.store, &lab.ca, rotation()?, &fingerprint).is_err());
        assert!(lab.register(&key, &keys, kind).is_err());
    }
    Ok(())
}

#[test]
fn forced_approval_and_device_limit_apply_at_commit() -> Result<()> {
    let lab = Lab::new("10.2.0.0/24")?;
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES (?,'restricted',?)",
            params![lab.admin.tenant, r#"{"max_devices":1,"approval":"manual"}"#],
        )?;
        db.execute("UPDATE account SET groups_json='[\"restricted\"]'", [])?;
        Ok(())
    })?;
    let key = lab.key(2, "setup")?;
    let keys = Keys::generate()?;
    assert_eq!(lab.register(&key, &keys, "first")?.status, "pending");
    assert!(
        lab.register(&key, &Keys::generate()?, "second")?
            .device
            .is_none()
    );
    let device = enroll::approve(&lab.store, &lab.ca, &lab.admin, "first")?;
    assert_eq!(lab.register(&key, &keys, "first")?.device, Some(device));
    assert_eq!(
        enroll::approve(&lab.store, &lab.ca, &lab.admin, "second")
            .unwrap_err()
            .1,
        "DEVICE_LIMIT"
    );
    Ok(())
}

#[test]
fn competing_tenants_cannot_exceed_the_community_quota() -> Result<()> {
    let root = tempfile::tempdir()?;
    let store = Store::create(root.path())?;
    let create = |name: &str| {
        create_tenant(
            &store,
            TenantInput {
                name: name.into(),
                login: "same@example.org".into(),
                password: "private test pass".into(),
            },
            name,
        )
    };
    assert_eq!(create("one")?.tenant, create("one")?.tenant);
    create("two")?;
    let accepted = std::thread::scope(|s| {
        let third = s.spawn(|| create("three"));
        let fourth = s.spawn(|| create("four"));
        [third.join().unwrap(), fourth.join().unwrap()]
    });
    assert_eq!(accepted.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        accepted.iter().find_map(|r| r.as_ref().err()).unwrap().1,
        "TENANT_LIMIT"
    );
    assert_eq!(create("fifth").unwrap_err().1, "TENANT_LIMIT");
    Ok(())
}
