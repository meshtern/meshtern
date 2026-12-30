pub use super::routes::PhysicalNetwork;
use super::{Action, Instance, dns, ipc, routes};
use anyhow::{Result, bail};
use ipnet::IpNet;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    os::fd::{IntoRawFd, OwnedFd},
    path::Path,
    sync::Arc,
};

/// An in-process agent. The OS owns routing and can replace the TUN without
/// interrupting the signed control stream or discarding the current grants.
pub struct Tunnel(Instance);

impl Tunnel {
    pub async fn prepare(home: &Path, network: PhysicalNetwork) -> Result<Self> {
        let listen = SocketAddr::from(([0, 0, 0, 0], 0));
        Ok(Self(
            super::start(
                home,
                || Ok(routes::Interface::vpn_service(network)),
                listen,
                None,
                true,
                #[cfg(feature = "wireguard")]
                None,
            )
            .await?,
        ))
    }

    /// # Safety
    /// The descriptor must be a TUN from VpnService with raw IP framing.
    pub unsafe fn attach(&self, fd: OwnedFd) -> Result<()> {
        // tun-rs takes ownership on entry, even on setup failure.
        let device = unsafe { tun_rs::AsyncDevice::from_fd(fd.into_raw_fd())? };
        let node = self.0.shared.node.lock();
        node.tun.dev.send_replace(Some(Arc::new(device)));
        Ok(())
    }

    pub fn reconnect(&self, network: PhysicalNetwork) {
        self.0.shared.node.lock().tun.vpn_network = Some(network);
        self.0.shared.reconnect.notify_one();
    }

    pub async fn stop(mut self) {
        self.0.workers.shutdown().await;
    }

    pub fn sign_out_locked(&self) -> bool {
        self.0.sign_out_locked()
    }

    pub fn network_switched(&self, network: &str) -> Result<()> {
        self.0.network_switched(network)
    }

    pub async fn execute(&mut self, action: Action) -> Result<Value> {
        if self.0.workers.try_join_next().is_some() {
            self.0.workers.shutdown().await;
            bail!("ENGINE_STOPPED");
        }
        let diagnostic = matches!(action, Action::Diagnose { .. });
        let mut result = ipc::execute(self.0.shared.clone(), action)
            .await
            .map_err(|_| anyhow::anyhow!("ACTION_DENIED"))?;
        if diagnostic {
            return Ok(result);
        }
        result["sign_out_locked"] = json!(self.sign_out_locked());
        let node = self.0.shared.node.lock();
        let desired = node.tun.applied();
        result["connected"] = json!(node.tun.dev.borrow().is_some());
        result["running"] = json!(true);
        if !desired.addresses.is_empty() {
            let server = dns::vpn_server(&node.tun);
            let routes: BTreeSet<_> = desired
                .routes
                .keys()
                .chain(&desired.protected)
                .copied()
                .chain([IpNet::from(server)])
                .collect();
            result["vpn"] = json!({
                "addresses": desired.addresses,
                "routes": routes,
                "dns": [server],
                "mtu": 1280
            });
        }
        Ok(result)
    }
}
