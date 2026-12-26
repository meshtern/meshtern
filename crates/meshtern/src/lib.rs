pub mod error;
pub mod identity;
pub mod store;

pub mod wire {
    tonic::include_proto!("meshtern.control.v1");
}
