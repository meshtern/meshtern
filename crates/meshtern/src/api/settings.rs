use super::{Reply, Tenant};
use crate::{
    auth::Role,
    control::Center,
    domain::settings::Update,
    error::{DENIED, Fault, Result, UNAVAILABLE, conflict},
    store::audit,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderName, header},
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
    let bytes = tokio::task::spawn_blocking(move || {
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
