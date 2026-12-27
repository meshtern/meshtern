pub mod api;
pub mod auth;
pub mod changes;
pub mod client;
pub mod control;
#[cfg(feature = "engine")]
pub mod engine;
pub mod enroll;
pub mod error;
pub mod identity;
pub mod lease;
mod limits;
mod mapping;
pub mod network;
pub mod oidc;
pub mod policy;
pub mod rbac;
pub mod satellites;
pub mod store;

pub mod wire {
    tonic::include_proto!("meshtern.control.v1");
}
