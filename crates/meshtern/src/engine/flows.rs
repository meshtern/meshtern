use super::packet::{Flow, Packet};
use crate::{
    lease::{Live, Networks, Time},
    policy::{Grant, Protocol},
};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

pub fn covers(g: &Grant, flow: Flow) -> bool {
    g.destination.contains(&flow.dst)
        && !g.excluded.iter().any(|n| n.contains(&flow.dst))
        && g.services
            .iter()
            .any(|s| s.includes(flow.protocol, flow.port))
}

pub fn service_deadline<'a>(
    live: &Live,
    grants: impl Iterator<Item = &'a Grant>,
    grant: &Grant,
    f: Flow,
    at: Time,
) -> Option<i64> {
    // A broader or duplicate grant cannot downgrade the deadline of a stricter service.
    if !covers(grant, f) {
        return None;
    }
    let mut deadline = live.deadline(&grant.limit, at)?;
    for g in grants.filter(|g| {
        g.resource == grant.resource && g.peer.device == grant.peer.device && covers(g, f)
    }) {
        if g.limit.end.is_some_and(|end| end <= at.wall) {
            continue;
        }
        deadline = deadline.min(live.deadline(&g.limit, at)?);
    }
    Some(deadline)
}

#[derive(Clone)]
pub struct Path {
    pub network: String,
    pub generation: String,
    pub peer: String,
    pub membership: String,
    pub binding: u64,
    pub route: Option<String>,
}

impl Path {
    pub fn matches(&self, g: &Grant) -> bool {
        g.generation == self.generation
            && g.peer.device == self.peer
            && g.peer.membership == self.membership
            && g.peer.binding == self.binding
            && match &self.route {
                Some(route) => g.path.as_ref().is_some_and(|p| p.route == *route),
                None => g.path.as_ref().is_none_or(|p| !p.required),
            }
    }
}

pub struct Session {
    pub original: Flow,
    pub path: Path,
    pub id: u64,
    pub permit: Arc<()>,
    pub used: i64,
}

impl Session {
    pub fn new(original: Flow, path: Path, id: u64, tick: i64) -> Self {
        Self {
            original,
            path,
            id,
            permit: Arc::new(()),
            used: tick,
        }
    }

    pub fn current(&self, networks: &Networks, incoming: bool, at: Time) -> bool {
        let idle = match self.original.protocol {
            Protocol::Tcp => 7_200_000,
            Protocol::Udp => 120_000,
            _ => 15_000,
        };
        if at.tick - self.used >= idle {
            return false;
        }
        let Some(live) = networks
            .by_id
            .get(&self.path.network)
            .and_then(|s| s.current.as_ref())
        else {
            return false;
        };
        if incoming {
            let grants = live.view.incoming.iter().map(|r| &r.grant);
            return grants
                .clone()
                .find(|g| self.path.matches(g))
                .is_some_and(|g| service_deadline(live, grants, g, self.original, at).is_some());
        }
        let grants = live.view.outgoing.iter().map(|r| &r.grant);
        grants
            .clone()
            .find(|g| self.path.matches(g))
            .is_some_and(|g| service_deadline(live, grants, g, self.original, at).is_some())
    }

    pub fn starts(packet: &Packet) -> bool {
        packet.flow.protocol == Protocol::Udp || packet.opening
    }
}

#[derive(Default)]
pub struct Flows {
    pub outgoing: HashMap<Flow, Session>,
    pub replies: HashMap<Flow, Session>,
    pub protected: HashSet<(IpAddr, IpAddr, Protocol, u16)>,
}

impl Flows {
    pub fn prune(&mut self, networks: &Networks, at: Time) -> usize {
        let count = self.outgoing.len() + self.replies.len();
        self.outgoing.retain(|_, s| s.current(networks, false, at));
        self.replies.retain(|_, s| s.current(networks, true, at));
        count - self.outgoing.len() - self.replies.len()
    }
}
