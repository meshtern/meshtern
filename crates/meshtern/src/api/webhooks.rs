use super::{Created, Reply, Tenant};
use crate::{
    auth::{Actor, label},
    control::Center,
    domain::webhooks::{EVENTS, Event, FORMATS, Hook, validate_url},
    error::{MISSING, Result, conflict, invalid},
    store::{audit, id, json_column, now},
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    name: String,
    url: String,
    format: Option<String>,
    events: Vec<String>,
    secret: Option<String>,
    enabled: Option<bool>,
}

fn entries(db: &Connection, a: &Actor, key: Option<&str>) -> Result<Vec<Value>> {
    let mut statement = db.prepare_cached(
        "SELECT id,name,url,format,secret IS NOT NULL,events_json,enabled,
        created_at,updated_at,last_status,last_error,last_sent_at FROM webhook
        WHERE tenant=?1 AND (?2 IS NULL OR id=?2) ORDER BY created_at,id",
    )?;
    Ok(statement.query_map(params![a.tenant,key],|r| {
        let url = a.can("settings:admin").then(||r.get::<_,String>(2)).transpose()?;
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"url":url,
            "format":r.get::<_,String>(3)?,"has_secret":r.get::<_,bool>(4)?,"events":json_column::<Vec<String>>(r,5)?,
            "enabled":r.get::<_,bool>(6)?,"created_at":r.get::<_,i64>(7)?,"updated_at":r.get::<_,i64>(8)?,
            "last_status":r.get::<_,Option<u16>>(9)?,"last_error":r.get::<_,Option<String>>(10)?,
            "last_sent_at":r.get::<_,Option<i64>>(11)?}))
    })?.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub(super) async fn list(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    a.require_global("settings:read")?;
    c.store
        .read(|db| Ok(Json(json!({"webhooks":entries(db,&a,None)?}))))
}

fn save(c: &Center, a: &Actor, key: Option<String>, input: Input) -> Reply {
    a.require_global("settings:admin")?;
    label(&input.name)?;
    validate_url(&input.url)?;
    if input
        .format
        .as_deref()
        .is_some_and(|s| !FORMATS.contains(&s))
        || input.events.is_empty()
        || input.events.len() > EVENTS.len()
        || input
            .events
            .iter()
            .enumerate()
            .any(|(i, e)| !EVENTS.contains(&e.as_str()) || input.events[..i].contains(e))
        || input.secret.as_ref().is_some_and(|s| s.len() > 4096)
    {
        return Err(invalid("INVALID_WEBHOOK"));
    }
    let t = &a.tenant;
    let events = serde_json::to_string(&input.events)?;
    c.store.change(|db| {
        let at = now();
        let (key,action) = match key {
            Some(key) => {
                if db.execute("UPDATE webhook SET name=?,url=?,format=coalesce(?,format),
                    secret=nullif(coalesce(?,secret),''),events_json=?,enabled=coalesce(?,enabled),
                    updated_at=max(updated_at+1,?) WHERE tenant=? AND id=?",
                    params![input.name,input.url,input.format,input.secret,events,input.enabled,at,t,key])? == 0 {
                    return Err(MISSING);
                }
                (key,"webhook.updated")
            }
            None => {
                if db.query_row("SELECT count(*) FROM webhook WHERE tenant=?",[t],|r|r.get::<_,usize>(0))? >=20 {
                    return Err(conflict("WEBHOOK_LIMIT"));
                }
                let key = id();
                db.execute("INSERT INTO webhook(tenant,id,name,url,format,secret,events_json,enabled,created_at,updated_at)
                    VALUES(?,?,?,?,coalesce(?,'generic'),nullif(?,''),?,coalesce(?,1),?,?)",
                    params![t,key,input.name,input.url,input.format,input.secret,events,input.enabled,at,at])?;
                (key,"webhook.created")
            }
        };
        audit(db,t,&a.id,action,&key)?;
        Ok(Json(entries(db,a,Some(&key))?.pop().ok_or(MISSING)?))
    })
}

pub(super) async fn create(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<Input>,
) -> Created {
    Ok((StatusCode::CREATED, save(&c, &a, None, input)?))
}

pub(super) async fn update(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, key)): Path<(String, String)>,
    Json(input): Json<Input>,
) -> Reply {
    save(&c, &a, Some(key), input)
}

pub(super) async fn delete(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, key)): Path<(String, String)>,
) -> Result<StatusCode> {
    a.require_global("settings:admin")?;
    c.store.change(|db| {
        if db.execute(
            "DELETE FROM webhook WHERE tenant=? AND id=?",
            params![t, key],
        )? == 0
        {
            return Err(MISSING);
        }
        audit(db, &t, &a.id, "webhook.deleted", &key)?;
        Ok(StatusCode::NO_CONTENT)
    })
}

pub(super) async fn test(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((t, key)): Path<(String, String)>,
) -> Reply {
    a.require_global("settings:admin")?;
    let hook = c.store.write(|db| {
        let hook = Hook::load(db, &t, &key)?;
        audit(db, &t, &a.id, "webhook.tested", &key)?;
        Ok(hook)
    })?;
    let result = hook
        .deliver(&c.store, &Event::new(&t, "webhook.test", &key), false)
        .await?;
    Ok(Json(json!(result)))
}
