use super::{Node, live_views};
use crate::{
    engine::{
        Shared,
        transport::{Business, Established, Hop, Link, Queued},
    },
    lease::{Networks, Time},
    policy::{Grant, Kind, Peer, Transport},
};
use anyhow::Result;
use prost::Message;
use rand::Rng;
use std::{collections::HashSet, sync::Arc};
use tokio::task::JoinHandle;

pub(in crate::engine) struct Dial {
    task: JoinHandle<()>,
    retry: i64,
    public_after: i64,
}

impl Drop for Dial {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Node {
    pub(in crate::engine) fn set_symmetric(&mut self, network: &str, symmetric: bool) {
        if self.symmetric.contains(network) == symmetric {
            return;
        }
        self.symmetric.remove(network);
        if symmetric {
            self.symmetric.insert(network.to_owned());
        }
        self.dials.retain(|id, _| self.peers[id].network != network);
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
        let rank = |protocol, outbound| {
            (
                protocol == Transport::Udp,
                outbound == (self.local.device < peer.device),
            )
        };
        if let Some(link) = self.links.get(&peer.device)
            && link.available(Time::sample())
            && rank(link.protocol, link.dialed) >= rank(ready.protocol, dialed)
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
        relayed: &HashSet<&str>,
    ) {
        for peer in self.peers.values() {
            let link = self.links.get(&peer.device);
            let udp = peer.transports.contains(&Transport::Udp);
            if peer.transports.is_empty()
                || link.is_some_and(|l| !udp || l.protocol == Transport::Udp)
            {
                continue;
            }
            let prior = self.dials.get(&peer.device);
            let fallback = link.is_some() || relayed.contains(peer.device.as_str());
            if prior.is_some_and(|d| !d.task.is_finished() || fallback && at.tick < d.retry) {
                continue;
            }
            let candidates = peer.direct_candidates();
            if candidates.is_empty() {
                continue;
            }
            let symmetric = peer.nat_symmetric && self.symmetric.contains(&peer.network);
            let public_after = prior.map_or(0, |d| d.public_after);
            let public = !symmetric || at.tick >= public_after;
            let local = self.local.clone();
            let node = Arc::downgrade(&shared.node);
            let target = peer.clone();
            let upgrade = link.is_some();
            let task = tokio::spawn(async move {
                if let Ok(ready) = local.dial(&target, &candidates, upgrade, public).await
                    && let Some(node) = node.upgrade()
                {
                    node.lock().install_link(target, ready, true);
                }
            });
            self.dials.insert(
                peer.device.clone(),
                Dial {
                    task,
                    retry: at.tick + rand::thread_rng().gen_range(15_000..=20_000),
                    public_after: match symmetric && public {
                        true => at.tick + 60_000,
                        false => public_after,
                    },
                },
            );
        }
    }

    fn queue(&mut self, device: &str, hop: Hop, permit: &Arc<()>, until: i64) {
        let Some(link) = self.links.get(device) else {
            return;
        };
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
        }
    }

    pub(super) fn send_hop(&mut self, peer: &str, hop: Hop, until: i64) {
        if let Some(permit) = self.permits.get(&hop.route).cloned() {
            self.queue(peer, hop, &permit, until)
        }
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
            let path = g.path.as_ref()?;
            let hop = self
                .relay
                .get_mut(route)?
                .seal(route, &business, at.tick)
                .ok()?;
            self.queue(&path.adjacent.device, hop, permit, end);
            return Some(());
        }
        let hop = Hop {
            payload: business.encode_to_vec(),
            ..Default::default()
        };
        self.queue(&g.peer.device, hop, permit, end);
        Some(())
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
                    .outgoing
                    .iter()
                    .map(|o| &o.grant)
                    .chain(live.view.incoming.iter().map(|i| &i.grant))
            })
            .filter(|g| matches!(self.path(g, at), Some(Some(_))))
            .map(|g| g.peer.device.as_str())
            .collect();
        self.dial_peers(shared, at, &relayed);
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
                let body = Business {
                    generation: g.generation.clone(),
                    reply: true,
                    forwarding: Some(self.forwarding(g, at)),
                    ..Default::default()
                };
                let permit = self.permits[&g.generation].clone();
                self.send_business(g, route.as_deref(), body, &permit, end, at);
            }
            for o in &live.view.outgoing {
                let g = &o.grant;
                let Some(path) = &g.path else { continue };
                let Some(end) = live.deadline(&g.limit, at) else {
                    continue;
                };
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
