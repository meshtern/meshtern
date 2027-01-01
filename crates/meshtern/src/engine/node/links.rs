use super::{Node, Reachability, live_views};
use crate::{
    engine::{
        Shared, public_v6, stun,
        transport::{Business, Established, Hop, Link, Queued, is_lan_address},
    },
    lease::{Live, Networks, Time},
    policy::{Grant, Kind, Peer, Transport},
};
use anyhow::Result;
use prost::Message;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::task::JoinHandle;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ActivePath {
    Offline,
    Relay,
    Direct,
}

pub(in crate::engine) struct Dial {
    task: JoinHandle<()>,
    retry: i64,
    path: ActivePath,
}

impl Drop for Dial {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Both authorized peers rendezvous on the same center-clock slot even if their
// relay paths were established at different times. Spread pairs across the slot.
fn retry_delay(local: &str, peer: &str, now: i64, period: i64) -> i64 {
    let phase = local
        .min(peer)
        .bytes()
        .chain(local.max(peer).bytes())
        .fold(0i64, |hash, b| (hash * 31 + i64::from(b)) % period);
    let delay = (phase - now).rem_euclid(period);
    match delay {
        0..=3_999 => delay + period,
        _ => delay,
    }
}

#[test]
fn relay_retries_align_across_dial_directions_and_backoff_periods() {
    let now = 1_798_752_344_000;
    for period in [5_000, 10_000, 30_000] {
        let next = now + retry_delay("router", "phone", now, period);
        assert!((now + 4_000..now + period + 4_000).contains(&next));
        assert_eq!(next, now + retry_delay("phone", "router", now, period));
        assert_eq!(
            next,
            next - 5_000 + retry_delay("phone", "router", next - 5_000, 5_000)
        );
        assert_eq!(retry_delay("router", "phone", next, period), period);
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn lost_paths_preempt_background_dials_and_uplink_changes_keep_healthy_links() -> Result<()> {
    use crate::engine::streams::tests::{endpoint, linked_relay};
    crate::client::configure_tls();
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])?
        .cert
        .pem();
    let (server, target) = endpoint("server", &ca).await?;
    let (shared, _relay, _rx) = linked_relay(server, target, &ca).await?;
    let nets = shared.state.read();
    let mut node = shared.node.lock();
    let mut peers = node.peers.clone();
    peers
        .get_mut("relay")
        .unwrap()
        .transports
        .insert(Transport::Udp);
    node.update_peers(peers);
    let at = Time::sample();
    let serial = node.links["relay"].serial;
    node.uplink_changed(at);
    assert_eq!(node.links["relay"].serial, serial);
    let direct = HashSet::new();
    node.dial_peers(&shared, at, &nets, &direct);
    let upgrade = node.dials["relay"].task.id();
    node.dial_peers(&shared, at, &nets, &direct);
    assert_eq!(node.dials["relay"].task.id(), upgrade);
    node.links["relay"]
        .last
        .store(0, std::sync::atomic::Ordering::Relaxed);
    node.dial_peers(&shared, at, &nets, &HashSet::from(["relay"]));
    let retry = node.dials["relay"].task.id();
    assert_ne!(retry, upgrade);
    node.dial_peers(&shared, at, &nets, &direct);
    assert_ne!(node.dials["relay"].task.id(), retry);
    node.uplink_changed(at);
    assert!(node.links.is_empty() && node.dials.is_empty());
    Ok(())
}

impl Node {
    pub(in crate::engine) fn uplink_changed(&mut self, at: Time) {
        // A DNS or secondary interface update need not interrupt a healthy tunnel.
        self.links.retain(|_, link| link.available(at));
        self.dials.clear();
    }

    pub(in crate::engine) fn update_reachability(&mut self, live: &Live, next: Reachability) {
        let network = &live.view.local.network;
        if self.reachability.get(network).copied().unwrap_or_default() == next {
            return;
        }
        self.reachability.insert(network.to_owned(), next);
        for (peer, _) in live.view.neighbors() {
            self.dials.remove(&peer.device);
        }
    }

    pub(in crate::engine) fn install_link(&mut self, peer: Peer, ready: Established, dialed: bool) {
        let Some(current) = self.peers.get(&peer.device) else {
            return;
        };
        if current.binding != peer.binding
            || current.data_key != peer.data_key
            || !current.transports.contains(&ready.protocol)
        {
            return;
        }
        // Both endpoints rank the same authenticated session first, independent
        // of which handshake completed locally first.
        let rank = |protocol, lan, ipv6, outbound| {
            (
                protocol == Transport::Udp,
                protocol == Transport::Udp && lan,
                protocol == Transport::Udp && ipv6,
                outbound == (self.local.device < peer.device),
            )
        };
        if let Some(link) = self.links.get(&peer.device)
            && link.available(Time::sample())
            && rank(
                link.protocol,
                link.direct_kind == "lan",
                link.ipv6,
                link.dialed,
            ) >= rank(
                ready.protocol,
                is_lan_address(ready.addr),
                ready.addr.ip().to_canonical().is_ipv6(),
                dialed,
            )
        {
            return;
        }
        if ready.protocol == Transport::Udp && (dialed || self.local.device > peer.device) {
            self.dials.remove(&peer.device);
        }
        self.serial += 1;
        let link = Link::start(
            self.local.clone(),
            current.clone(),
            ready,
            dialed,
            self.serial,
            self.incoming.clone(),
        );
        self.links.insert(peer.device, link);
    }

    pub(in crate::engine) fn dial_peers(
        &mut self,
        shared: &Shared,
        at: Time,
        nets: &Networks,
        relayed: &HashSet<&str>,
    ) {
        // A grant can connect different networks. Use the local view that supplied
        // this neighbor for observations and time, never the remote membership.
        let mut by_peer = HashMap::with_capacity(self.peers.len());
        for live in live_views(nets) {
            let observation = self
                .reachability
                .get(&live.view.local.network)
                .copied()
                .unwrap_or_default();
            let now = live.server_time(at);
            for (peer, limit) in live.view.neighbors() {
                if live.valid(limit, at) {
                    by_peer.entry(&peer.device).or_insert((observation, now));
                }
            }
        }
        for peer in self.peers.values() {
            let link = self
                .links
                .get(&peer.device)
                .filter(|link| link.available(at));
            let udp = peer.transports.contains(&Transport::Udp);
            let (reachability, now) = by_peer
                .get(&peer.device)
                .copied()
                .unwrap_or((Reachability::default(), at.wall));
            let udp_link = link.filter(|l| l.protocol == Transport::Udp);
            if peer.transports.is_empty()
                || link.is_some() && !udp
                || udp_link.is_some_and(|l| l.direct_kind == "lan")
            {
                continue;
            }
            let prior = self.dials.get(&peer.device);
            let variable = peer.nat_symmetric && reachability.mapping == stun::Mapping::Variable;
            let backoff = variable && !reachability.mapped && !reachability.public_v6;
            let path = match link {
                Some(_) => ActivePath::Direct,
                None if relayed.contains(peer.device.as_str()) => ActivePath::Relay,
                None => ActivePath::Offline,
            };
            let fallback = path != ActivePath::Offline;
            // Losing a path preempts its upgrade attempt and its retry deadline.
            if prior.is_some_and(|d| {
                path >= d.path && (!d.task.is_finished() || (udp || fallback) && at.tick < d.retry)
            }) {
                continue;
            }
            let upgrade_v6 = reachability.public_v6 && udp_link.is_some_and(|l| !l.ipv6);
            let on_lan = |addr: &std::net::SocketAddr| {
                is_lan_address(*addr)
                    && self
                        .lan_subnets
                        .iter()
                        .any(|net| net.addr() != addr.ip() && net.contains(&addr.ip()))
            };
            // A working public link can predate the first local address report.
            if udp_link.is_some()
                && !upgrade_v6
                && !peer
                    .local_endpoints
                    .iter()
                    .chain(&peer.endpoint)
                    .any(on_lan)
            {
                continue;
            }
            let mut candidates = peer.direct_candidates();
            if udp_link.is_some() {
                candidates.retain(|(addr, _)| on_lan(addr) || upgrade_v6 && public_v6(addr));
            }
            if candidates.is_empty() {
                continue;
            }
            candidates.sort_by_key(|(addr, _)| (!is_lan_address(*addr), !public_v6(addr)));
            let period = match () {
                _ if backoff || udp_link.is_some() && !upgrade_v6 => 30_000,
                _ if fallback => 10_000,
                _ => 5_000,
            };
            let retry = at.tick + retry_delay(&self.local.device, &peer.device, now, period);
            let local = self.local.clone();
            let node = Arc::downgrade(&shared.node);
            let target = peer.clone();
            let upgrade = link.is_some();
            let task = tokio::spawn(async move {
                if let Ok(ready) = local.dial(&target, &candidates, upgrade).await
                    && let Some(node) = node.upgrade()
                {
                    node.lock().install_link(target, ready, true);
                }
            });
            self.dials
                .insert(peer.device.clone(), Dial { task, retry, path });
        }
    }

    fn queue(&mut self, device: &str, hop: Hop, permit: &Arc<()>, until: i64) -> Option<()> {
        let link = self.links.get(device)?;
        if link
            .tx
            .try_send(Queued {
                session: self.session,
                hop,
                until,
                permit: Arc::downgrade(permit),
            })
            .is_err()
        {
            self.stats.queue_drops += 1;
            return None;
        }
        Some(())
    }

    pub(super) fn send_hop(&mut self, peer: &str, hop: Hop, until: i64) -> Option<()> {
        let permit = self.permits.get(&hop.route)?.clone();
        self.queue(peer, hop, &permit, until)
    }

    pub(in crate::engine) fn send_business(
        &mut self,
        g: &Grant,
        route: Option<&str>,
        business: Business,
        permit: &Arc<()>,
        end: i64,
        at: Time,
    ) -> Option<()> {
        if let Some(route) = route {
            let path = g.relay_paths().find(|p| p.route == route)?;
            let hop = self
                .relay
                .get_mut(route)?
                .seal(route, &business, at.tick)
                .ok()?;
            return self.queue(&path.adjacent.device, hop, permit, end);
        }
        let hop = Hop {
            payload: business.encode_to_vec(),
            ..Default::default()
        };
        self.queue(&g.peer.device, hop, permit, end)
    }

    pub(in crate::engine) fn tick(
        &mut self,
        nets: &Networks,
        at: Time,
        shared: &Shared,
    ) -> Result<()> {
        self.reconcile(nets, at)?;
        if !self.connected {
            return Ok(());
        }
        if self.last_attempt != 0 && at.tick - self.last_attempt < 400 {
            return Ok(());
        }
        self.last_attempt = at.tick;
        let relayed = live_views(nets)
            .flat_map(|live| {
                live.view
                    .transport_grants()
                    .chain(live.view.incoming.iter().map(|i| &i.grant))
            })
            .filter(|g| matches!(self.path(g, at), Some(Some(_))))
            .map(|g| g.peer.device.as_str())
            .collect();
        self.dial_peers(shared, at, nets, &relayed);
        let mut probes = Vec::new();
        let mut handshakes = Vec::new();
        for live in live_views(nets) {
            for entry in &live.view.incoming {
                let g = &entry.grant;
                if g.kind == Kind::Device {
                    continue;
                }
                let Some(end) = live.deadline(&g.limit, at) else {
                    continue;
                };
                let Some(route) = self.path(g, at) else {
                    continue;
                };
                let forwarding = self.forwarding(g, at);
                #[cfg(target_os = "linux")]
                let forwarding = match g.destination.addr() {
                    std::net::IpAddr::V4(ip)
                        if entry.lan_gateway
                            && g.destination.prefix_len() == 32
                            && self.destinations.owns(ip) =>
                    {
                        forwarding
                            && self
                                .router
                                .as_ref()
                                .is_some_and(|r| r.local_ready(live, entry, ip, at))
                    }
                    _ => forwarding,
                };
                let body = Business {
                    generation: g.generation.clone(),
                    reply: true,
                    forwarding: Some(forwarding),
                    ..Default::default()
                };
                let permit = self.permits[&g.generation].clone();
                self.send_business(g, route.as_deref(), body, &permit, end, at);
            }
            for g in live.view.transport_grants() {
                let Some(end) = live.deadline(&g.limit, at) else {
                    continue;
                };
                for path in g.relay_paths() {
                    if !self.healthy(&path.adjacent.device, at) {
                        continue;
                    }
                    let session = self.relay.entry(path.route.clone()).or_default();
                    let probe = (path, &g.peer, end);
                    if session.available(at.tick) {
                        probes.push(probe);
                        continue;
                    }
                    handshakes.push((session.last_tx, probe));
                }
            }
        }
        // Let live paths send heartbeats and receive replies between bursts of new handshakes.
        handshakes.sort_unstable_by_key(|(last, _)| *last);
        probes.extend(handshakes.into_iter().take(8).map(|(_, probe)| probe));
        for (path, peer, end) in probes {
            let session = self.relay.get_mut(&path.route).unwrap();
            if let Some(hop) = session.poll(&path.route, &self.local.private, peer, at.tick)? {
                self.send_hop(&path.adjacent.device, hop, end);
            }
        }
        Ok(())
    }
}
