mod common;
use anyhow::Result;
use common::Lab;
use meshtern::{
    auth::{self, Actor, Role},
    changes::{self, Batch, Mutation},
    enroll::{self, KeyInput},
    identity::Keys,
    network,
    policy::{Policy, Rule},
    store::{id, now},
};
use rusqlite::params;
use serde_json::{Value, json};

fn member(lab: &Lab, login: &str, groups: &[&str]) -> Result<(Actor, String)> {
    let actor = auth::add_user(
        &lab.store,
        &lab.admin,
        serde_json::from_value(json!({
            "role":"member","login":login,"password":id(),"groups":groups
        }))?,
    )?;
    let key = lab.store.change(|db| {
        enroll::issue_key(
            db,
            &lab.admin,
            &KeyInput {
                owner: actor.id.clone(),
                uses: 1,
                expires: now() + 10000,
                kind: "one_time".into(),
                manual: false,
                networks: [lab.network.clone()].into(),
            },
        )
    })?;
    let device = lab
        .register(&key, &Keys::generate()?, login)?
        .device
        .unwrap();
    Ok((actor, device))
}

#[test]
fn lin_and_zhou_only_receive_permitted_cross_network_services() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let t = &lab.admin.tenant;
    let site = lab.store.change(|db| {
        for name in ["engineering", "staff", "contractor", "ops"] {
            db.execute(
                "INSERT INTO group_policy VALUES (?,?,'{}')",
                params![t, name],
            )?;
        }
        network::create(
            db,
            &lab.admin,
            serde_json::from_value(json!({"name":"branches","pool":{"cidr":"100.65.0.0/24"}}))?,
        )
    })?;
    let (_, lin) = member(&lab, "lin", &["engineering", "staff"])?;
    let (_, zhou) = member(&lab, "zhou", &["engineering", "contractor"])?;
    let key = lab.key(3, "setup")?;
    let mut gateways = Vec::new();
    for name in ["beijing", "backup", "shanghai"] {
        let device = lab
            .register(&key, &Keys::generate()?, name)?
            .device
            .unwrap();
        lab.store.change(|db| {
            network::join(db, t, &site, &device, None)?;
            db.execute(
                "UPDATE device SET tags='[\"gateway\"]' WHERE tenant=? AND id=?",
                params![t, device],
            )?;
            Ok(())
        })?;
        gateways.push(device);
    }
    lab.store.change(|db| {
        db.execute(
            "UPDATE device SET compliant=1 WHERE tenant=? AND id IN (?,?)",
            params![t, lin, zhou],
        )?;
        Ok(())
    })?;
    let at = now();
    let resource = |name: &str, group: &[String], mapped: &str| {
        json!({"action":"put_resource","resource":{
            "id":name,"name":name,"kind":"subnet","network":site,"executors":group,
            "mapped":mapped,"backend":"192.168.1.10/32","names":[format!("nas.{name}.example")]
        }})
    };
    let permit = |id: &str, target: &str, groups: &[&str], port: u16| {
        json!({"action":"put_rule","rule":{
            "id":id,"network":lab.network,"resource":target,
            "subjects":{"all_groups":groups,"compliant":true,"minimum_version":"0.2.0","systems":["linux"]},
            "services":[{"protocol":"tcp","port":port}],"expires":at+6_000
        }})
    };
    let batch: Batch = serde_json::from_value(json!({"changes":[
        resource("bj",&gateways[..2],"10.201.1.10/32"), resource("sh",&gateways[2..],"10.201.2.10/32"),
        permit("web","bj",&["engineering"],443),permit("second","bj",&["staff"],443),
        permit("ssh","bj",&["staff","engineering"],22),permit("ops","sh",&["ops"],443)
    ]}))?;
    let preview = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &batch))?;
    assert_eq!(preview.gained.len(), 3);
    assert_eq!(preview.required_executors, 2);
    let result = changes::submit(
        &lab.store,
        &lab.admin,
        "apply",
        Mutation::Policy(batch, preview.base_policy_rev),
        at,
    )?;
    assert_eq!(result.state, "pending");
    let p = lab.store.read(|db| Policy::load(db, t))?;
    let current = p.compile(at)?;
    let lin_view = &current.views[&(lin.clone(), lab.network.clone())];
    let zhou_view = &current.views[&(zhou.clone(), lab.network.clone())];
    assert!(lin_view.incoming.is_empty());
    assert!(
        lin_view
            .outgoing
            .iter()
            .any(|v| v.grant.services.iter().any(|s| s.port == 22))
    );
    assert!(
        zhou_view
            .outgoing
            .iter()
            .all(|v| v.grant.services.iter().all(|s| s.port == 443))
    );
    for v in [lin_view, zhou_view] {
        let rendered = serde_json::to_string(v)?;
        assert!(!rendered.contains("192.168."));
        assert!(!rendered.contains(&gateways[2]));
        assert!(!rendered.contains("sh.example"));
    }
    assert_eq!(
        current
            .reasons
            .values()
            .filter(|entries| entries.len() == 2)
            .count(),
        1
    );
    assert!(p.compile(at + 6_000)?.reasons.is_empty());
    let remove = || -> Batch {
        serde_json::from_value(json!({"changes":[
            {"action":"remove_rule","rule_id":"ssh"},{"action":"remove_rule","rule_id":"web"}
        ]}))
        .unwrap()
    };
    let diff = lab
        .store
        .read(|db| changes::preview(db, &lab.admin, &remove()))?;
    assert_eq!((diff.lost.len(), diff.retained.len()), (2, 1));
    assert!(
        changes::submit(
            &lab.store,
            &lab.admin,
            "old",
            Mutation::Policy(remove(), preview.base_policy_rev),
            at
        )
        .is_err()
    );
    let change = || {
        changes::submit(
            &lab.store,
            &lab.admin,
            "remove",
            Mutation::Policy(remove(), p.rev),
            at,
        )
    };
    let first = change()?;
    assert_eq!(change()?.operation_id, first.operation_id);
    assert_eq!(first.required_executors, 2);
    assert_eq!(first.applied_executors, 0);
    assert!(first.targets.iter().all(|d| d.network_id == site));
    Ok(())
}

#[test]
fn delegated_edits_check_both_old_and_new_scope() -> Result<()> {
    let lab = Lab::new("100.64.0.0/24")?;
    let key = lab.key(2, "setup")?;
    let target = lab
        .register(&key, &Keys::generate()?, "private")?
        .device
        .unwrap();
    let base = lab.store.read(|db| {
        db.execute(
            "INSERT INTO group_policy VALUES(?,'developers','{}')",
            [&lab.admin.tenant],
        )?;
        Ok(Policy::load(db, &lab.admin.tenant)?.rev)
    })?;
    let resource = json!({"action":"put_resource","resource":{"id":"db","name":"db","network":lab.network,"executors":[target]}});
    let permit = |name: &str, subjects: Value| {
        json!({"action":"put_rule","rule":{"id":name,"network":lab.network,"resource":"db",
        "subjects":subjects,"services":[{"protocol":"tcp","port":5432}]}})
    };
    let init: Batch =
        serde_json::from_value(json!({"changes":[resource,permit("private",json!({}))]}))?;
    changes::submit(
        &lab.store,
        &lab.admin,
        "create",
        Mutation::Policy(init, base),
        now(),
    )?;
    let mut actor = lab.admin.clone();
    actor.role = Role::GroupAdmin;
    actor.scope = vec![lab.network.clone(), "developers".into()];
    let batch = |key: &str| -> Batch {
        serde_json::from_value(
            json!({"changes":[permit(key,json!({"all_groups":["developers"]}))]}),
        )
        .unwrap()
    };
    let check = |actor: &Actor, name: &str| {
        lab.store
            .read(|db| changes::preview(db, actor, &batch(name)))
    };
    assert!(check(&actor, "new").is_ok());
    assert!(check(&actor, "private").is_err());
    actor.groups.push("developers".into());
    assert!(check(&actor, "new").is_err());
    actor.role = Role::Auditor;
    assert!(check(&actor, "new").is_err());
    Ok(())
}

#[test]
fn leases_and_paths_must_stay_within_the_issued_bounds() -> Result<()> {
    let mut value = json!({"id":"a","network":"net","resource":"b","subjects":{},"grade":"critical","grace_seconds":3,
        "services":[{"protocol":"udp","port":53}]});
    let valid = |v: &Value| {
        serde_json::from_value::<Rule>(v.clone())
            .unwrap()
            .validate()
            .is_ok()
    };
    assert!(!valid(&value));
    value["grace_seconds"] = json!(2);
    assert!(valid(&value));
    value["via"] =
        json!({"hops":["a","b"],"max_hops":1,"bytes_per_second":1000,"quota_bytes":3000});
    assert!(!valid(&value));
    Ok(())
}
