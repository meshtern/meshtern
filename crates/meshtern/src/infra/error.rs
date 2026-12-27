use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use uuid::Uuid;

#[derive(Debug)]
pub struct Fault(pub StatusCode, pub &'static str);

pub type Result<T> = std::result::Result<T, Fault>;
pub const DENIED: Fault = Fault(StatusCode::FORBIDDEN, "DENIED");
pub const MISSING: Fault = Fault(StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND");
pub const INVALID_PLATFORM_TOKEN: Fault = Fault(StatusCode::UNAUTHORIZED, "INVALID_PLATFORM_TOKEN");
pub const INVALID_SETUP_TOKEN: Fault = Fault(StatusCode::UNAUTHORIZED, "INVALID_SETUP_TOKEN");
pub const UNAUTHENTICATED: Fault = Fault(StatusCode::UNAUTHORIZED, "SESSION_EXPIRED");
pub const UNAVAILABLE: Fault = Fault(StatusCode::SERVICE_UNAVAILABLE, "AUTHORITY_UNAVAILABLE");
pub const RATE_LIMITED: Fault = Fault(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED");

pub fn invalid(code: &'static str) -> Fault {
    Fault(StatusCode::BAD_REQUEST, code)
}

pub fn conflict(code: &'static str) -> Fault {
    Fault(StatusCode::CONFLICT, code)
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.0.as_u16(), self.1)
    }
}

impl std::error::Error for Fault {}

impl From<rusqlite::Error> for Fault {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => MISSING,
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                conflict("CONSTRAINT_VIOLATION")
            }
            err => {
                eprintln!("sqlite: {err}");
                UNAVAILABLE
            }
        }
    }
}

impl From<serde_json::Error> for Fault {
    fn from(_: serde_json::Error) -> Self {
        invalid("INVALID_INPUT")
    }
}

impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let mut body = json!({"code":self.1, "request_id":Uuid::new_v4().to_string()});
        if matches!(self.1, "CAPTCHA_REQUIRED" | "INVALID_CAPTCHA") {
            body["captcha_required"] = json!(true);
            body["captcha_url"] = json!(super::captcha::URL);
        }
        (self.0, Json(body)).into_response()
    }
}
