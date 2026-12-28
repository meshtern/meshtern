#[cfg(feature = "center")]
pub(crate) mod captcha;
pub mod client;
#[cfg(feature = "center")]
pub mod error;
pub mod identity;
#[cfg(any(feature = "center", feature = "engine"))]
pub(crate) mod limits;
#[cfg(feature = "center")]
pub mod redis;
pub mod store;

#[cfg(any(feature = "center", feature = "engine"))]
pub(crate) fn bearer(h: &reqwest::header::HeaderMap) -> Option<&str> {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim_start().strip_prefix("Bearer "))
        .map(str::trim)
}
