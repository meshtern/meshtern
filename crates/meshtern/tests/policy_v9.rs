mod common;

use common::Lab;
use meshtern::{
    identity::Keys,
    policy::RuleTarget,
    store::{Store, json_column},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

#[test]
fn upgrade_preserves_device_bindings_and_logical_services_per_tenant() -> anyhow::Result<()> {
    let first = Lab::new("100.72.0.0/24")?;
    let second = Lab::organization(
        first.store.clone(),
        first._dir.clone(),
        "Other",
        "100.73.0.0/24",
    )?;
    let mut bindings = Vec::new();
    for lab in [first, second] {
        let tenant = &lab.admin.tenant;
        let device = lab
            .register(&lab.key(1, "setup")?, &Keys::generate()?, "nas")?
            .device
            .unwrap();
        lab.store.change(|db| {
            db.execute("INSERT INTO network VALUES(?,'source','staff')", [tenant])?;
            for (kind, spec) in [
                ("device", json!({"kind":"device","executors":[device],"names":["nas.mesh"],
                    "mapped":"10.90.0.1/32"})),
                ("exit", json!({"kind":"exit","executors":[device],"mapped":"0.0.0.0/0"})),
            ] {
                db.execute(
                    "INSERT INTO resource VALUES(?1,?2,?3,?2,?4)",
                    params![tenant, kind, lab.network, spec.to_string()],
                )?;
                let rule = json!({"id":kind,"network":"source","subjects":{},"resource":kind,
                    "services":[{"protocol":"tcp","port":445}],"grade":"sensitive","lease_seconds":25});
                db.execute(
                    "INSERT INTO rule VALUES(?,?,?,'original')",
                    params![tenant, kind, rule.to_string()],
                )?;
            }
            db.pragma_update(None, "user_version", 8)?;
            Ok(())
        })?;
        bindings.push((lab._dir, lab.admin.tenant, lab.network, device));
    }
    for _ in 0..2 {
        let store = Store::open(bindings[0].0.path())?;
        store.read(|db| {
            assert_eq!(db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?, 12);
            for (_, tenant, network, device) in &bindings {
                let spec = db.query_row(
                    "SELECT spec FROM rule WHERE tenant=? AND id='device' AND generation='original'",
                    [tenant],
                    |row| json_column::<Value>(row, 0),
                )?;
                assert!(spec.get("resource").is_none());
                assert_eq!(spec["network"], "source");
                assert_eq!(spec["bidirectional"], false);
                assert_eq!(spec["lease_seconds"], 25);
                assert_eq!(spec["grade"], "sensitive");
                assert_eq!(spec["services"][0]["port"], 445);
                assert_eq!(spec["target"], json!({"kind":"device","device_id":device,
                    "network":network,"name":"device","names":["nas.mesh"],"mapped":"10.90.0.1/32"}));
                serde_json::from_value::<RuleTarget>(spec["target"].clone())?;
                let logical = db.query_row(
                    "SELECT spec FROM rule WHERE tenant=? AND id='exit'",
                    [tenant],
                    |row| json_column::<Value>(row, 0),
                )?;
                assert_eq!(logical["target"], json!({"kind":"exit","id":"exit"}));
                let remaining: String = db.query_row(
                    "SELECT group_concat(id) FROM resource WHERE tenant=?",
                    [tenant],
                    |row| row.get(0),
                )?;
                assert_eq!(remaining, "exit");
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn unresolved_v8_reference_rolls_back_upgrade() -> anyhow::Result<()> {
    let lab = Lab::new("100.72.0.0/24")?;
    lab.store.change(|db| {
        db.execute(
            r#"INSERT INTO rule VALUES(?,'dangling','{"resource":"missing"}','original')"#,
            [&lab.admin.tenant],
        )?;
        db.pragma_update(None, "user_version", 8)?;
        Ok(())
    })?;
    drop(lab.store);
    assert!(Store::open(lab._dir.path()).is_err());
    let db = Connection::open(lab._dir.path().join("meshtern.sqlite"))?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?,
        8
    );
    let spec: String = db.query_row("SELECT spec FROM rule", [], |r| r.get(0))?;
    assert_eq!(spec, r#"{"resource":"missing"}"#);
    Ok(())
}
