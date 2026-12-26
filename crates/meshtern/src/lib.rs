pub mod auth;
pub mod changes;
pub mod enroll;
pub mod error;
pub mod identity;
pub mod network;
pub mod policy;
pub mod store;

pub mod wire {
    tonic::include_proto!("meshtern.control.v1");
}
