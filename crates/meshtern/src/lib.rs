#[cfg(all(test, feature = "center", feature = "wireguard", unix))]
extern crate self as meshtern;
#[cfg(feature = "center")]
pub mod api;
#[cfg(feature = "center")]
pub mod control;
mod domain;
#[cfg(feature = "engine")]
pub mod engine;
mod infra;

#[cfg(any(feature = "center", feature = "engine"))]
use domain::mapping;
#[cfg(feature = "center")]
pub use domain::{auth, changes, enroll, network, oidc, rbac, satellites};
pub use domain::{lease, policy};
#[cfg(feature = "center")]
pub use infra::error;
#[cfg(feature = "center")]
use infra::limits;
pub use infra::{client, identity, store};

pub mod wire {
    tonic::include_proto!("meshtern.control.v1");
}
