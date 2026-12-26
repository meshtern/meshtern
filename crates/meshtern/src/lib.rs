pub mod auth;
pub mod enroll;
pub mod error;
pub mod identity;
pub mod network;
pub mod store;

pub mod wire {
    tonic::include_proto!("meshtern.control.v1");
}
