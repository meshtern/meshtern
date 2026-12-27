pub mod api;
pub mod control;
mod domain;
#[cfg(feature = "engine")]
pub mod engine;
mod infra;

use domain::mapping;
pub use domain::{auth, changes, enroll, lease, network, oidc, policy, rbac, satellites};
use infra::limits;
pub use infra::{client, error, identity, store};

pub mod wire {
    tonic::include_proto!("meshtern.control.v1");
}
