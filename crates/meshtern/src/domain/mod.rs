#[cfg(feature = "center")]
pub mod auth;
#[cfg(feature = "center")]
pub mod changes;
#[cfg(feature = "center")]
pub mod enroll;
pub mod lease;
#[cfg(any(feature = "center", feature = "engine"))]
pub(crate) mod mapping;
#[cfg(feature = "center")]
pub mod network;
#[cfg(feature = "center")]
pub mod oidc;
#[cfg_attr(not(feature = "center"), path = "policy/view.rs")]
pub mod policy;
#[cfg(feature = "center")]
pub mod rbac;
#[cfg(feature = "center")]
pub mod satellites;
#[cfg(feature = "center")]
pub(crate) mod settings;
#[cfg(feature = "center")]
pub(crate) mod webhooks;
#[cfg(feature = "center")]
pub(crate) mod wireguard;
