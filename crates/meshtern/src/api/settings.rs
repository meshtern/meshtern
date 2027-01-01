use super::{Reply, Tenant};
use crate::{
    auth::Role,
    control::Center,
    domain::settings::Update,
    error::{DENIED, Fault, Result, UNAVAILABLE, conflict},
    satellites::Capabilities,
    store::{audit, digest, json_column, now, secret},
};
use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, StatusCode, header},
};

pub(super) async fn get(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    a.require_global("settings:read")?;
    let settings = c.tenant_settings(&a.tenant)?;
    c.store.read(|db| settings.payload(db, &a.tenant).map(Json))
}

pub(super) async fn put(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<Update>,
) -> Reply {
    c.update_settings(&a, input).map(Json)
}

pub(super) async fn certificates(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    a.require_global("settings:read")?;
    let ca = crate::identity::cert_metadata(&c.ca.ca_pem).map_err(|_| UNAVAILABLE)?;
    let auto_rotate_certs = c.tenant_settings(&a.tenant)?.auto_rotate_certs;
    c.store.read(|db| {
        let at = now();
        let total_devices: u64 = db.query_row(
            "SELECT count(*) FROM device WHERE tenant=? AND status='active'",
            [&a.tenant],
            |r| r.get(0),
        )?;
        let mut query = db.prepare_cached(
            "SELECT d.id,coalesce(d.display_name,d.name),d.cert_not_after,d.rotate_requested,d.tags,s.device IS NOT NULL
             FROM device d LEFT JOIN satellite_meta s ON s.tenant=d.tenant AND s.device=d.id
             WHERE d.tenant=? AND d.status='active' AND d.cert_not_after<?
             ORDER BY d.cert_not_after,d.id LIMIT 50",
        )?;
        let devices = query.query_map(rusqlite::params![a.tenant, at + 30 * 86_400_000_i64], |r| {
            let expiry: i64 = r.get(2)?;
            let tags: Vec<String> = json_column(r, 4)?;
            Ok(serde_json::json!({
                "id": r.get::<_,String>(0)?,
                "name": r.get::<_,String>(1)?,
                "not_after": expiry,
                "days_remaining": (expiry-at).div_euclid(86_400_000),
                "rotate_requested": r.get::<_,bool>(3)?,
                "satellite": r.get::<_,bool>(5)? || Capabilities::from_tags(&tags) != Capabilities::default(),
            }))
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(serde_json::json!({
            "ca": ca,
            "server": c.server_metadata()?,
            "auto_rotate_certs": auto_rotate_certs,
            "expiring_devices": devices,
            "total_devices": total_devices,
        })))
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reissue {
    hosts: Option<Vec<String>>,
}

pub(super) async fn reissue(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<Reissue>,
) -> Reply {
    a.require_global("settings:admin")?;
    let meta =
        super::spawn_blocking(move || c.renew_server(Some((&a, input.hosts.unwrap_or_default()))))
            .await
            .map_err(|_| UNAVAILABLE)??;
    Ok(Json(serde_json::json!(meta)))
}

type Download = Result<([(HeaderName, &'static str); 3], Vec<u8>)>;

pub(super) async fn ca(State(c): State<Center>, Tenant(a): Tenant) -> Download {
    if a.role == Role::Support {
        return Err(DENIED);
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"meshtern-ca.pem\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        c.ca.ca_pem.as_bytes().to_vec(),
    ))
}

pub(super) async fn backup(State(c): State<Center>, Tenant(a): Tenant) -> Download {
    a.require_global("settings:admin")?;
    let permit = c
        .limits
        .backup
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault(StatusCode::SERVICE_UNAVAILABLE, "RATE_LIMITED"))?;
    let bytes = super::spawn_blocking(move || {
        let _permit = permit;
        let mut builder = tempfile::Builder::new();
        builder.prefix("meshtern-");
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let temp = builder.tempdir_in(&c.store.home).map_err(|_| UNAVAILABLE)?;
        let path = temp.path().join("backup.db");
        c.store.backup(&path).map_err(|_| UNAVAILABLE)?;
        // A legacy database can contain other organizations. Check the exported snapshot.
        let snapshot = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        if snapshot.query_row(
            "SELECT EXISTS(SELECT 1 FROM tenant WHERE id!=?)",
            [&a.tenant],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(conflict("BACKUP_REQUIRES_SINGLE_TENANT"));
        }
        drop(snapshot);
        let bytes = std::fs::read(path).map_err(|_| UNAVAILABLE)?;
        temp.close().map_err(|_| UNAVAILABLE)?;
        c.store
            .write(|db| audit(db, &a.tenant, &a.id, "settings.backup_exported", &a.tenant))?;
        Ok::<_, Fault>(bytes)
    })
    .await
    .map_err(|_| UNAVAILABLE)??;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"meshtern-backup.db\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    ))
}

fn env_token(db: &rusqlite::Connection) -> Result<Option<String>> {
    let Some(token) = std::env::var("MESHTERN_METRICS_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let single: bool = db.query_row(
        "SELECT count(*)=1 FROM tenant WHERE status!='deleted'",
        [],
        |r| r.get(0),
    )?;
    Ok(single.then(|| digest(token)))
}

pub(super) async fn metrics_config(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    a.require_global("settings:read")?;
    c.store.read(|db| {
        let enabled: bool = db.query_row(
            "SELECT metrics_token_hash IS NOT NULL FROM settings WHERE tenant=?",
            [&a.tenant],
            |r| r.get(0),
        )?;
        Ok(Json(
            serde_json::json!({"enabled":enabled || env_token(db)?.is_some()}),
        ))
    })
}

pub(super) async fn rotate_metrics(
    State(c): State<Center>,
    Tenant(a): Tenant,
) -> Result<impl axum::response::IntoResponse> {
    a.require_global("settings:admin")?;
    let token = secret();
    c.store.change(|db| {
        db.execute(
            "UPDATE settings SET metrics_token_hash=? WHERE tenant=?",
            rusqlite::params![digest(&token), a.tenant],
        )?;
        audit(
            db,
            &a.tenant,
            &a.id,
            "settings.metrics_token_rotated",
            &a.tenant,
        )
    })?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"enabled":true,"token":token})),
    ))
}

pub(super) async fn revoke_metrics(State(c): State<Center>, Tenant(a): Tenant) -> Reply {
    a.require_global("settings:admin")?;
    c.store.change(|db| {
        db.execute(
            "UPDATE settings SET metrics_token_hash=NULL WHERE tenant=?",
            [&a.tenant],
        )?;
        audit(
            db,
            &a.tenant,
            &a.id,
            "settings.metrics_token_revoked",
            &a.tenant,
        )?;
        Ok(Json(
            serde_json::json!({"enabled":env_token(db)?.is_some()}),
        ))
    })
}

pub(super) async fn metrics(
    State(c): State<Center>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use subtle::ConstantTimeEq;
    const UNAUTHENTICATED: Fault = Fault(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    let result = c
        .limits
        .metrics
        .take(peer.ip().to_canonical())
        .and_then(|_| {
            crate::infra::bearer(&headers)
                .filter(|t| !t.is_empty())
                .ok_or(UNAUTHENTICATED)
        })
        .and_then(|token| {
            c.store.read(|db| {
                let hash = digest(token);
                let matches =
                    |expected: &str| bool::from(hash.as_bytes().ct_eq(expected.as_bytes()));
                let environment = env_token(db)?.as_deref().is_some_and(matches);
                let mut statement = db.prepare_cached(
                    "SELECT s.tenant,s.metrics_token_hash FROM settings s
            JOIN tenant t ON t.id=s.tenant WHERE t.status='active'",
                )?;
                let mut rows = statement.query([])?;
                let mut tenant = None;
                while let Some(r) = rows.next()? {
                    let stored = r.get::<_, Option<String>>(1)?;
                    if stored.as_deref().is_some_and(matches) || environment {
                        tenant = Some(r.get::<_, String>(0)?);
                    }
                }
                c.prometheus(db, &tenant.ok_or(UNAUTHENTICATED)?)
            })
        });
    let mut response = result
        .map(|body| {
            (
                [(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            )
        })
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}
