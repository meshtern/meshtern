mod common;
#[path = "common/rpc.rs"]
mod rpc;

use anyhow::Result;
use common::Lab;
use meshtern::{
    auth::{self, TenantInput, create_tenant},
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
fn automatic_allocation_skips_addresses_on_other_networks_of_the_same_device() -> Result<()> {
    let lab = Lab::new("10.123.0.0/29")?;
    let device = lab
        .register(&lab.key(1, "setup")?, &Keys::generate()?, "dual")?
        .device
        .unwrap();
    lab.store.change(|db| {
        let n = network::create(
            db,
            &lab.admin,
            serde_json::from_value(serde_json::json!({
                "name":"another","pool":{"cidr":"10.123.0.0/29"}
            }))?,
        )?;
        let m = network::join(db, &lab.admin.tenant, &n, &device, None)?;
        assert_eq!(m.address.to_string(), "10.123.0.2");
        Ok(())
    })?;
    Ok(())
}

#[test]
fn schema_upgrade_releases_revoked_members_into_cooling() -> Result<()> {
    let lab = Lab::new("10.123.0.0/29")?;
    let key = lab.key(2, "setup")?;
    let device = lab
        .register(&key, &Keys::generate()?, "old")?
        .device
        .unwrap();
    lab.store.change(|db| {
        db.execute("UPDATE device SET status='revoked' WHERE id=?", [&device])?;
        db.execute_batch(
            "ALTER TABLE device DROP COLUMN transports;
             ALTER TABLE delivery DROP COLUMN lease_not_after;
             PRAGMA user_version=1;",
        )?;
        Ok(())
    })?;
    drop(lab.store);
    let migrated = Store::open(lab._dir.path())?;
    migrated.read(|db| {
        assert!(network::memberships(db, &lab.admin.tenant, &device)?.is_empty());
        let until: i64 = db.query_row(
            "SELECT until_ms FROM reservation WHERE device=?",
            [&device],
            |r| r.get(0),
        )?;
        assert!(until > now());
        let allowed: String =
            db.query_row("SELECT transports FROM device WHERE id=?", [&device], |r| {
                r.get(0)
            })?;
        assert_eq!(allowed, r#"["udp","tcp","wss"]"#);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn approved_migration_only_transfers_an_address_after_cooling() -> Result<()> {
    for status in ["deleted", "revoked"] {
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
            .change(|db| enroll::set_status(db, &lab.admin, &old, status))?;
        let transfer = |db: &rusqlite::Connection| {
            network::migrate(db, &lab.admin, &lab.network, ip, &old, &next)
        };
        assert_eq!(
            lab.store.change(transfer).err().unwrap().1,
            "ADDRESS_COOLING"
        );
        lab.store.change(|db| {
            db.execute("UPDATE reservation SET until_ms=?", [now() - 1])?;
            Ok(())
        })?;
        assert_eq!(lab.store.change(transfer)?.address, ip);
    }
    Ok(())
}

#[test]
fn registration_rejects_unusable_endpoints_before_consuming_the_key() -> Result<()> {
    let lab = Lab::new("10.121.0.0/29")?;
    let key = lab.key(1, "setup")?;
    let keys = Keys::generate()?;
    for endpoint in [
        "0.0.0.0:31000",
        "[::]:31000",
        "224.0.0.1:31000",
        "[ff02::1]:31000",
        "192.0.2.1:0",
    ] {
        let intent = Intent {
            tenant: Some(lab.admin.tenant.clone()),
            request: id(),
            name: "client".into(),
            os: "linux".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            endpoint: Some(endpoint.parse()?),
            data_key: keys.public.clone(),
            csr: keys.csr.clone(),
            rotation: None,
        };
        let challenge = enroll::challenge(&lab.store, &lab.ca)?;
        let proof = Proof::create(intent, key.clone(), challenge, &keys, None)?;
        let fault = enroll::register(&lab.store, &lab.ca, proof).err().unwrap();
        assert_eq!(fault.0, 400, "{endpoint}");
        assert_eq!(fault.1, "INVALID_ENDPOINT");
    }
    lab.register(&key, &keys, "client")?;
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
        let rotation = |fresh: &Keys| -> Result<Proof> {
            let intent = Intent {
                tenant: Some(lab.admin.tenant.clone()),
                request: id(),
                name: kind.into(),
                os: "linux".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                endpoint: None,
                data_key: fresh.public.clone(),
                csr: fresh.csr.clone(),
                rotation: first.device.clone(),
            };
            Proof::create(
                intent,
                String::new(),
                enroll::challenge(&lab.store, &lab.ca)?,
                fresh,
                Some(&keys),
            )
        };
        let rotated = enroll::rotate(&lab.store, &lab.ca, rotation(&fresh)?, &fingerprint)?;
        assert_eq!(rotated.binding, 2);
        assert_eq!(rotated.memberships[0].id, first.memberships[0].id);
        assert!(enroll::rotate(&lab.store, &lab.ca, rotation(&fresh)?, &fingerprint).is_err());
        let deadline = now() + 60_000;
        lab.store.write(|db| {
            db.execute(
                "UPDATE device SET prev_expires=? WHERE id=?",
                params![deadline, first.device],
            )?;
            Ok(())
        })?;
        let retry = enroll::rotate(
            &lab.store,
            &lab.ca,
            rotation(&Keys::generate()?)?,
            &fingerprint,
        )?;
        assert_eq!(retry.binding, 3);
        lab.store.read(|db| {
            let expires: i64 = db.query_row(
                "SELECT prev_expires FROM device WHERE id=?",
                [&first.device],
                |r| r.get(0),
            )?;
            assert_eq!(expires, deadline);
            Ok(())
        })?;
        assert!(lab.register(&key, &keys, kind).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn forced_approval_and_device_limit_apply_at_commit() -> Result<()> {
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
    assert!(lab.register("invalid", &keys, "first").is_err());
    for _ in 0..2 {
        let pending = lab.register(&key, &keys, "first")?;
        assert_eq!(pending.status, "pending");
        assert!(pending.certificate.is_none() && pending.device.is_none());
    }
    lab.store.read(|db| {
        assert_eq!(
            db.query_row("SELECT count(*) FROM device", [], |r| r.get::<_, u32>(0))?,
            0
        );
        assert_eq!(
            db.query_row(
                "SELECT remaining FROM enrollment_key WHERE digest=?",
                [digest(&key)],
                |r| r.get::<_, u32>(0)
            )?,
            2
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM audit WHERE action='enrollment.requested'",
                [],
                |r| r.get::<_, u32>(0)
            )?,
            1
        );
        Ok(())
    })?;
    let remote = lab.start().await?;
    assert_eq!(
        lab.profile(&remote, &key, "second")?.registration.status,
        "pending"
    );
    let device = enroll::approve(&lab.store, &lab.ca, &lab.admin, "first")?;
    assert_eq!(lab.register(&key, &keys, "first")?.device, Some(device));
    assert_eq!(
        enroll::approve(&lab.store, &lab.ca, &lab.admin, "second")
            .unwrap_err()
            .1,
        "DEVICE_LIMIT"
    );
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    let rejected = remote
        .http()?
        .delete(format!(
            "{}/api/v1/tenants/{}/enrollments/second",
            remote.https, lab.admin.tenant
        ))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(rejected.status(), 204);
    Ok(())
}

#[test]
fn two_members_cannot_claim_the_last_group_slot_together() -> Result<()> {
    let lab = Lab::new("10.2.0.0/24")?;
    lab.store.change(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES (?,'staff',?)",
            params![lab.admin.tenant, r#"{"group_limit":1,"approval":"manual"}"#],
        )?;
        Ok(())
    })?;
    for name in ["lin", "zhou"] {
        let owner = auth::add_user(
            &lab.store,
            &lab.admin,
            serde_json::from_value(serde_json::json!({
                "login":name,"role":"member","password":id(),"groups":["staff"]
            }))?,
        )?;
        let key = lab.store.change(|db| {
            enroll::issue_key(
                db,
                &lab.admin,
                &enroll::KeyInput {
                    owner: owner.id,
                    uses: 1,
                    kind: "one_time".into(),
                    networks: [lab.network.clone()].into(),
                    expires: Some(now() + 60_000),
                    manual: false,
                },
            )
        })?;
        assert_eq!(
            lab.register(&key, &Keys::generate()?, name)?.status,
            "pending"
        );
    }
    let barrier = std::sync::Barrier::new(2);
    let approve = |name| {
        barrier.wait();
        enroll::approve(&lab.store, &lab.ca, &lab.admin, name)
    };
    let results = std::thread::scope(|scope| {
        let lin = scope.spawn(|| approve("lin"));
        let zhou = scope.spawn(|| approve("zhou"));
        [lin.join().unwrap(), zhou.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results.into_iter().find_map(Result::err).unwrap().1,
        "GROUP_DEVICE_LIMIT"
    );
    lab.store.read(|db| {
        let (devices, remaining): (u32, u32) = db.query_row(
            "SELECT (SELECT count(*) FROM device), sum(remaining) FROM enrollment_key",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!((devices, remaining), (1, 1));
        Ok(())
    })?;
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
    let accepted = std::thread::scope(|s| {
        let first = s.spawn(|| create("one"));
        let second = s.spawn(|| create("two"));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(accepted.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        accepted.iter().find_map(|r| r.as_ref().err()).unwrap().1,
        "COMMUNITY_SINGLE_ORG"
    );
    let winner = accepted.iter().position(|r| r.is_ok()).unwrap();
    assert_eq!(
        create(["one", "two"][winner])?.tenant,
        accepted[winner].as_ref().unwrap().tenant
    );
    assert_eq!(create("third").unwrap_err().1, "COMMUNITY_SINGLE_ORG");
    Ok(())
}

#[test]
fn v9_backfills_expiry_without_changing_identity_or_membership() -> Result<()> {
    let lab = Lab::new("10.123.0.0/29")?;
    let reg = lab.register(&lab.key(1, "setup")?, &Keys::generate()?, "prior")?;
    let cert = reg.certificate.unwrap();
    let expiry = meshtern::identity::cert_metadata(&cert)?.not_after;
    lab.store.change(|db| {
        db.execute_batch(
            "ALTER TABLE device DROP COLUMN cert_not_after;
        ALTER TABLE device DROP COLUMN prev_expires;
        ALTER TABLE device DROP COLUMN prev_csr;
        ALTER TABLE device DROP COLUMN prev_data_key;
        ALTER TABLE device DROP COLUMN prev_fingerprint;
        ALTER TABLE device DROP COLUMN rotate_requested;
        ALTER TABLE settings DROP COLUMN auto_rotate_certs;
        PRAGMA user_version=9;",
        )?;
        Ok(())
    })?;
    drop(lab.store);
    for _ in 0..2 {
        Store::open(lab._dir.path())?.read(|db|{
            assert_eq!(db.pragma_query_value(None,"user_version",|r|r.get::<_,u32>(0))?,14);
            let device=reg.device.as_deref().unwrap();
            db.query_row("SELECT cert,cert_not_after,rotate_requested,auto_rotate_certs,prev_fingerprint,prev_expires
                FROM device JOIN settings USING(tenant) WHERE id=?",[device],|r|{
                assert_eq!(r.get::<_,String>(0)?,cert);
                assert_eq!(r.get::<_,i64>(1)?,expiry);
                assert!(!r.get::<_,bool>(2)?);
                assert!(r.get::<_,bool>(3)?);
                assert!(r.get::<_,Option<String>>(4)?.is_none());
                assert!(r.get::<_,Option<i64>>(5)?.is_none());
                Ok(())
            })?;
            assert_eq!(network::memberships(db,&lab.admin.tenant,device)?[0].id,reg.memberships[0].id);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn device_expiry_matches_x509_for_utc_and_generalized_time() -> Result<()> {
    use meshtern::{client::cert_not_after_ms, identity::cert_metadata};
    for year in [2028, 2049, 2050, 2125] {
        let mut cert = rcgen::CertificateParams::new(vec!["localhost".into()])?;
        cert.not_after = rcgen::date_time_ymd(year, 12, 31) + time::Duration::seconds(86399);
        let pem = cert.self_signed(&rcgen::KeyPair::generate()?)?.pem();
        assert_eq!(
            cert_not_after_ms(&pem),
            Some(cert_metadata(&pem)?.not_after)
        );
    }
    for invalid in [
        "",
        "-----BEGIN CERTIFICATE-----\nMIH/\n-----END CERTIFICATE-----",
    ] {
        assert!(cert_not_after_ms(invalid).is_none());
    }
    Ok(())
}

#[test]
fn v10_preserves_devices_memberships_and_settings() -> Result<()> {
    let lab = Lab::new("10.121.0.0/29")?;
    let reg = lab.register(&lab.key(1, "setup")?, &Keys::generate()?, "v10")?;
    let device = reg.device.unwrap();
    lab.store.change(|db| {
        db.execute_batch(
            "DROP TABLE webhook;
            ALTER TABLE device DROP COLUMN client_version;
            ALTER TABLE settings DROP COLUMN metrics_token_hash;
            UPDATE settings SET auto_rotate_certs=0;
            UPDATE device SET rotate_requested=1;
            PRAGMA user_version=10;",
        )?;
        Ok(())
    })?;
    drop(lab.store);
    for _ in 0..2 {
        Store::open(lab._dir.path())?.read(|db| {
            assert_eq!(
                db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?,
                14
            );
            assert!(db.table_exists(None, "webhook")?);
            let certificate: String = db.query_row(
                "SELECT cert FROM device JOIN settings USING(tenant)
                WHERE id=? AND rotate_requested AND NOT auto_rotate_certs
                AND client_version IS NULL AND metrics_token_hash IS NULL",
                [&device],
                |row| row.get(0),
            )?;
            assert_eq!(Some(&certificate), reg.certificate.as_ref());
            assert_eq!(
                network::memberships(db, &lab.admin.tenant, &device)?[0].id,
                reg.memberships[0].id
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn v11_preserves_satellite_metadata_and_memberships() -> Result<()> {
    let lab = Lab::new("10.121.0.0/29")?;
    let reg = lab.register(&lab.key(1, "setup")?, &Keys::generate()?, "v11")?;
    let device = reg.device.unwrap();
    lab.store.change(|db| {
        db.execute_batch(
            "DROP TABLE wireguard_peer;
            ALTER TABLE delivery DROP COLUMN router_changes;
            ALTER TABLE device DROP COLUMN display_name;
            ALTER TABLE satellite_meta DROP COLUMN wireguard_endpoint;
            ALTER TABLE satellite_meta DROP COLUMN wireguard_public_key;
            PRAGMA user_version=11;",
        )?;
        db.execute(
            "INSERT INTO satellite_meta VALUES(?,?,'West','keep',0,123)",
            params![lab.admin.tenant, device],
        )?;
        Ok(())
    })?;
    drop(lab.store);
    for _ in 0..2 {
        Store::open(lab._dir.path())?.read(|db|{
            assert_eq!(db.pragma_query_value(None,"user_version",|r|r.get::<_,u32>(0))?,14);
            assert!(db.column_exists(None, "delivery", "router_changes")?);
            assert!(db.column_exists(None, "device", "display_name")?);
            assert!(db.table_exists(None,"wireguard_peer")?);
            let membership:String=db.query_row("SELECT m.id FROM satellite_meta s JOIN member m USING(tenant,device)
                JOIN device d ON d.tenant=s.tenant AND d.id=s.device WHERE s.device=? AND s.region='West' AND s.note='keep'
                AND s.updated_at=123 AND NOT s.p2p_assist AND s.wireguard_endpoint IS NULL AND s.wireguard_public_key IS NULL",
                [&device],|r|r.get(0))?;
            assert_eq!(membership,reg.memberships[0].id);
            Ok(())
        })?;
    }
    Ok(())
}
