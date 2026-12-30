use super::{Reply, Tenant};
use crate::{
    control::Center,
    domain::wireguard::{self, Create, Rotate},
    error::Result,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

pub(super) async fn create(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Json(input): Json<Create>,
) -> Result<Response> {
    let body = wireguard::create(&c, &a, input)?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response())
}

pub(super) async fn get(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
) -> Reply {
    c.store.read(|db| wireguard::get(db, &a, &id).map(Json))
}

pub(super) async fn rotate(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
    input: Option<Json<Rotate>>,
) -> Result<Response> {
    let body = wireguard::rotate(&c, &a, &id, input.map(|j| j.0).unwrap_or_default())?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response())
}

pub(super) async fn revoke(
    State(c): State<Center>,
    Tenant(a): Tenant,
    Path((_, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    wireguard::revoke(&c, &a, &id)?;
    Ok(StatusCode::NO_CONTENT)
}
