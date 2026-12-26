use super::transport::{Kind, Queued};
use serde_json::{Value, json};
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

#[derive(Default)]
pub struct Observer {
    pub outbound: Marker,
    pub inbound: Marker,
    pub transit: Marker,
    held: AtomicU64,
    retired: AtomicU64,
}

#[derive(Default)]
pub struct Marker(AtomicU64);

impl Marker {
    pub fn inspect(&self, bytes: &[u8]) {
        const TAG: &[u8] = b"MeshTern-T41-lab-payload";
        if bytes.windows(TAG.len()).any(|slice| slice == TAG) {
            self.0.fetch_add(1, Relaxed);
        }
    }
}

impl Observer {
    pub async fn hold(&self, queued: &Queued) {
        if queued.hop.kind != Kind::Sealed as i32
            || queued.hop.payload.len() < 800
            || std::env::var_os("MESHTERN_LAB_HOLD_QUEUE").is_none()
        {
            return;
        }
        self.held.fetch_add(1, Relaxed);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        if queued.permit.strong_count() == 0 {
            self.retired.fetch_add(1, Relaxed);
        }
    }

    pub fn report(&self, endpoint_sessions: usize) -> Value {
        json!({
            "outbound":self.outbound.0.load(Relaxed),
            "inbound":self.inbound.0.load(Relaxed),
            "transit":self.transit.0.load(Relaxed),
            "held":self.held.load(Relaxed),
            "retired":self.retired.load(Relaxed),
            "endpoint_sessions":endpoint_sessions,
        })
    }
}
