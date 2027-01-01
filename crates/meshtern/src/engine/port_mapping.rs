//! Opt-in UDP tunnel leases on the selected interface's on-link default gateway.
mod gateway;
mod igd;
mod nat_pmp;

use crate::{lease::Time, policy::candidate_ip};
use gateway::Gateway;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::watch,
    time::{sleep, timeout},
};

const LEASE_SECONDS: u32 = 120;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const CLEANUP_TIMEOUT: Duration = Duration::from_millis(750);
const RETRY_DELAY: Duration = Duration::from_secs(60);
const ROUTE_CHECK: Duration = Duration::from_secs(10);

type Endpoint = Option<SocketAddrV4>;
type Published = Option<(SocketAddrV4, SocketAddrV4)>;

fn public_ip(ip: Ipv4Addr) -> bool {
    candidate_ip(ip.into(), true)
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [192, 0, 0, _] | [192, 88, 99, _] | [198, 18..=19, ..]
        )
}

async fn connected(local: Ipv4Addr, peer: SocketAddrV4) -> Option<UdpSocket> {
    let socket = UdpSocket::bind((local, 0)).await.ok()?;
    socket.set_ttl(1).ok()?;
    socket.connect(peer).await.ok()?;
    Some(socket)
}

struct Grant {
    endpoint: SocketAddrV4,
    start: i64,
    lifetime: Duration,
}

impl Grant {
    fn new(start: Time, ip: Ipv4Addr, port: u16, seconds: u32) -> Option<Self> {
        if port == 0 || !(2..=LEASE_SECONDS).contains(&seconds) {
            return None;
        }
        Some(Self {
            endpoint: SocketAddrV4::new(ip, port),
            start: start.tick,
            lifetime: Duration::from_secs(seconds.into()),
        })
    }

    fn remaining(&self) -> Option<Duration> {
        // Gateway leases continue to age during suspend, unlike Tokio's clock on Linux.
        let elapsed = (Time::sample().tick - self.start).try_into().ok()?;
        self.lifetime
            .checked_sub(Duration::from_millis(elapsed))
            .filter(|left| !left.is_zero())
    }
}

enum Mapping {
    NatPmp(nat_pmp::Mapping),
    Igd(igd::Mapping),
}

struct Lease {
    gateway: Gateway,
    mapping: Mapping,
}

impl Lease {
    async fn refresh(&mut self) -> Option<Grant> {
        match &mut self.mapping {
            Mapping::NatPmp(mapping) => mapping.refresh().await,
            Mapping::Igd(mapping) => mapping.refresh().await,
        }
    }

    async fn release(&self, local: Ipv4Addr, lookup: &impl AsyncFn(Ipv4Addr) -> Option<Gateway>) {
        let _ = timeout(CLEANUP_TIMEOUT, async {
            // The same address can name a different router after a network change.
            if lookup(local).await != Some(self.gateway) {
                return;
            }
            match &self.mapping {
                Mapping::NatPmp(mapping) => mapping.release().await,
                Mapping::Igd(mapping) => mapping.release().await,
            }
        })
        .await;
    }
}

fn publish(mapped: &watch::Sender<Published>, value: Published) {
    mapped.send_if_modified(|old| {
        if *old == value {
            return false;
        }
        *old = value;
        true
    });
}

async fn maintain(
    local: SocketAddrV4,
    mapped: &watch::Sender<Published>,
    lookup: &impl AsyncFn(Ipv4Addr) -> Option<Gateway>,
    active: &mut Option<Lease>,
) -> Option<()> {
    let gateway = lookup(*local.ip()).await?;
    // Keep the pending request visible to cleanup even if the watch changes mid-flight.
    let lease = active.insert(Lease {
        gateway,
        mapping: Mapping::NatPmp(nat_pmp::Mapping::new(local, gateway.pmp)),
    });
    let mut grant = match lease.refresh().await {
        Some(grant) => grant,
        None => {
            lease.release(*local.ip(), lookup).await;
            *active = None;
            if lookup(*local.ip()).await != Some(gateway) {
                return None;
            }
            let igd = igd::Mapping::discover(local, gateway.ssdp).await?;
            active
                .insert(Lease {
                    gateway,
                    mapping: Mapping::Igd(igd),
                })
                .refresh()
                .await?
        }
    };
    let lease = active.as_mut()?;
    loop {
        if timeout(grant.remaining()?, lookup(*local.ip()))
            .await
            .ok()?
            != Some(gateway)
        {
            return None;
        }
        let remaining = grant.remaining()?;
        let half = grant.lifetime / 2;
        if remaining > half {
            publish(mapped, Some((local, grant.endpoint)));
            sleep((remaining - half).min(ROUTE_CHECK)).await;
            continue;
        }
        let renewed = timeout(remaining, lease.refresh()).await.ok()??;
        if renewed.endpoint != grant.endpoint {
            publish(mapped, None);
        }
        grant = renewed;
    }
}

async fn watch_port(
    mut local: watch::Receiver<Endpoint>,
    mapped: watch::Sender<Published>,
    lookup: impl AsyncFn(Ipv4Addr) -> Option<Gateway>,
) {
    publish(&mapped, None);
    while local.has_changed().is_ok() && !mapped.is_closed() {
        let requested = *local.borrow_and_update();
        let changed = async {
            // A revoke followed by reauthorization may coalesce to the very same address.
            tokio::select! {
                _ = local.changed() => {}
                _ = mapped.closed() => {}
            }
        };
        tokio::pin!(changed);
        let addr = match requested.filter(|addr| addr.port() != 0) {
            Some(addr) => addr,
            None => {
                changed.await;
                continue;
            }
        };
        let mut active = None;
        let retry = tokio::select! {
            biased;
            _ = &mut changed => false,
            _ = maintain(addr, &mapped, &lookup, &mut active) => true,
        };
        publish(&mapped, None);
        if let Some(lease) = active {
            lease.release(*addr.ip(), &lookup).await;
        }
        if retry {
            let _ = timeout(RETRY_DELAY, changed).await;
        }
    }
}

pub(super) async fn run(local: watch::Receiver<Endpoint>, mapped: watch::Sender<Published>) {
    watch_port(local, mapped, gateway::lookup).await;
}

#[cfg(test)]
mod tests;
