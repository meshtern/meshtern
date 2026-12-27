use super::{Node, live_views};
use crate::{
    engine::transport::{Business, Established, Hop, Link, Queued, Start},
    lease::{Networks, Time},
    policy::{Grant, Kind, Peer, Transport},
};
use anyhow::Result;
use easytier_core::socket::udp::{UdpSession, UdpSessionSocket};
use prost::Message;
use std::sync::Arc;

impl Node {
    fn link(&mut self, p: Peer, start: Start) {
        self.serial += 1;
        let link = Link::start(
            self.local.clone(),
            p.clone(),
            start,
            self.serial,
            self.incoming.clone(),
        );
        self.links.insert(p.device, link);
    }

    pub fn accept(&mut self, session: UdpSession) {
        let Ok(addr) = session.peer_addr() else {
            return;
        };
        let Some(peer) = self
            .peers
            .values()
            .find(|p| {
                p.udp_endpoint() == Some(addr)
                    && p.device < self.local.device
                    && p.transports.contains(&Transport::Udp)
            })
            .cloned()
        else {
            return;
        };
        if self
            .links
            .get(&peer.device)
            .is_some_and(|link| !link.finished())
        {
            return;
        }
        self.link(peer, Start::Udp(Box::new(session)))
    }

    pub(in crate::engine) fn accept_stream(&mut self, peer: Peer, ready: Established) {
        // Authorization may have changed while TLS or Noise was in progress.
        if self.peers.get(&peer.device) != Some(&peer) {
            return;
        }
        // If both dials succeeded, prefer the connection initiated by the lower ID.
        if let Some(link) = self.links.get(&peer.device)
            && link.available(Time::sample())
            && !(link.dialed && self.local.device > peer.device)
        {
            return;
        }
        self.link(peer, Start::Stream(Box::new(ready)));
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

    pub fn tick(&mut self, nets: &Networks, at: Time) -> Result<()> {
        self.reconcile(nets, at)?;
        if !self.connected {
            return Ok(());
        }
        if self.last_attempt != 0 && at.tick - self.last_attempt < 400 {
            return Ok(());
        }
        self.last_attempt = at.tick;
        self.reverse_after
            .retain(|id, _| self.peers.contains_key(id) && !self.links.contains_key(id));
        let missing = self
            .peers
            .values()
            .filter(|p| !p.transports.is_empty() && !self.links.contains_key(&p.device))
            .cloned()
            .collect::<Vec<_>>();
        for p in missing {
            if p.transports.contains(&Transport::Udp) {
                let socket = &self.local.socket;
                let _ = socket
                    .udp
                    .try_send_to(b"MeshTern", socket.destination(p.udp_endpoint().unwrap()));
            }
            if self.local.device > p.device {
                // Only the other endpoint may accept inbound TCP. Give the usual
                // direction its UDP handshake window before dialing back.
                if !p.transports.iter().any(|t| *t != Transport::Udp) {
                    continue;
                }
                let delay = match p.transports.contains(&Transport::Udp) {
                    true => 3500,
                    false => 500,
                };
                let start = self
                    .reverse_after
                    .entry(p.device.clone())
                    .or_insert(at.tick + delay);
                if at.tick < *start {
                    continue;
                }
            }
            self.link(p, Start::Dial);
        }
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
