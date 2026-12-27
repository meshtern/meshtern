use crate::{event, now};
use etherparse::{IpNumber, Ipv4Slice, TcpHeaderSlice, UdpSlice};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::{Arc, Weak},
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Flow {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub port: u16,
    pub proto: u8,
}

impl Flow {
    fn service(self) -> Service {
        Service {
            src: self.src,
            proto: self.proto,
            port: self.port,
        }
    }

    pub fn reverse(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            sport: self.port,
            port: self.sport,
            proto: self.proto,
        }
    }
}

pub struct Packet {
    pub flow: Flow,
    pub data: usize,
    pub opening: bool,
}

impl Packet {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let ip = Ipv4Slice::from_slice(raw).ok()?;
        let header = ip.header();
        if header.total_len() as usize != raw.len() || ip.payload().fragmented {
            return None;
        }
        let bytes = ip.payload().payload;
        let (sport, port, data, opening) = match ip.payload_ip_number() {
            IpNumber::TCP => {
                let tcp = TcpHeaderSlice::from_slice(bytes).ok()?;
                (
                    tcp.source_port(),
                    tcp.destination_port(),
                    bytes.len() - tcp.slice().len(),
                    tcp.syn() && !tcp.ack(),
                )
            }
            IpNumber::UDP => {
                let udp = UdpSlice::from_slice(bytes).ok()?;
                (
                    udp.source_port(),
                    udp.destination_port(),
                    udp.payload().len(),
                    false,
                )
            }
            _ => return None,
        };
        Some(Self {
            flow: Flow {
                src: header.source_addr(),
                dst: header.destination_addr(),
                sport,
                port,
                proto: ip.payload_ip_number().0,
            },
            data,
            opening,
        })
    }
}

pub struct Outbound {
    pub packet: Vec<u8>,
    pub reply: Option<Weak<u64>>,
}

#[derive(Clone, Copy, Deserialize, Eq, Hash, PartialEq)]
pub struct Service {
    src: Ipv4Addr,
    proto: u8,
    port: u16,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Grade {
    Normal,
    Sensitive,
    Critical,
}

#[derive(Clone, Deserialize, PartialEq)]
pub struct Grant {
    service: Service,
    grade: Grade,
    issued: u64,
    until: u64,
    #[serde(default)]
    grace: u64,
}

impl Grant {
    fn deadline(&self) -> u64 {
        let ttl = match self.grade {
            Grade::Normal => 300_000,
            Grade::Sensitive => 30_000,
            Grade::Critical => 10_000,
        };
        self.until.min(self.issued.saturating_add(ttl))
    }
}

#[derive(Deserialize, PartialEq)]
pub struct View {
    seq: u64,
    base: Option<u64>,
    grants: Vec<Grant>,
    remove: Vec<Service>,
    operations: Vec<String>,
}

#[derive(Default)]
pub struct Policy {
    last: Option<View>,
    resync: bool,
    grants: Vec<Grant>,
    protected: HashSet<Service>,
    incoming: HashMap<Flow, Arc<u64>>,
    outgoing: HashSet<Flow>,
    probe: u64,
    pending_probe: Option<u64>,
    required_seq: u64,
    lost_at: Option<u64>,
}

impl Policy {
    pub fn seq(&self) -> u64 {
        self.last.as_ref().map_or(0, |v| v.seq)
    }

    pub fn probe(&mut self) {
        let sent = now();
        self.pending_probe = Some(sent);
        event("probe", json!({"sent":sent}));
    }

    pub fn pulse(&mut self, sent: u64) {
        let time = now();
        self.expire(time);
        if self.pending_probe == Some(sent) && sent >= self.probe && self.lost_at.is_none() {
            self.probe = sent;
            self.pending_probe = None;
            event("confirmed", json!({"sent":sent}));
        }
    }

    pub fn disconnect(&mut self) {
        let time = now();
        self.expire(time);
        self.mark_loss(time);
        self.expire(time);
        event("offline", json!({"seq":self.seq()}));
    }

    fn mark_loss(&mut self, time: u64) {
        let lost = *self.lost_at.get_or_insert(time);
        self.resync = true;
        for grant in &mut self.grants {
            if grant.grade == Grade::Critical {
                grant.until = grant.until.min(lost + grant.grace);
            }
        }
        self.prune();
    }

    pub fn expire(&mut self, time: u64) {
        if self.probe > 0 && time >= self.probe + 3000 && self.lost_at.is_none() {
            self.mark_loss(self.probe + 3000);
            event("missed", json!({"sent":self.probe}));
        }
        let before = self.grants.len();
        let seq = self.seq();
        self.grants.retain(|g| {
            let end = g.deadline();
            if time < end {
                return true;
            }
            event(
                "expired",
                json!({"seq":seq,"port":g.service.port,"deadline":end}),
            );
            false
        });
        if before != self.grants.len() {
            self.prune();
        }
    }

    fn prune(&mut self) {
        self.incoming.retain(|flow, deadline| {
            let Some(grant) = self.grants.iter().find(|g| g.service == flow.service()) else {
                return false;
            };
            if **deadline != grant.deadline() {
                *deadline = Arc::new(grant.deadline());
            }
            true
        });
    }

    fn confirm(view: &View, session: u64) {
        for id in &view.operations {
            event(
                "applied",
                json!({"seq":view.seq, "id":id, "session":session}),
            );
        }
        event("installed", json!({"seq":view.seq,"session":session}));
    }

    pub fn install(&mut self, view: View, session: u64) {
        let time = now();
        self.expire(time);
        let current = self.seq();
        if view.seq < current || view.seq < self.required_seq {
            event("stale", json!({"seq":view.seq}));
            return;
        }
        if self.required_seq == 0 && self.last.as_ref() == Some(&view) {
            // A redelivery only repeats receipts. It cannot reissue leases or leave resync.
            Self::confirm(&view, session);
            return;
        }
        if view.seq == current
            || view.base.is_some_and(|base| {
                self.resync || self.last.is_none() || base != current || view.seq != base + 1
            })
        {
            self.resync = true;
            self.required_seq = view.seq;
            self.grants.clear();
            self.prune();
            event("gap", json!({"current":current, "received":view.seq}));
            return;
        }
        if view
            .grants
            .iter()
            .any(|g| g.grace > 2000 || g.issued > time || g.deadline() <= time)
        {
            event("invalid", json!({"seq":view.seq}));
            return;
        }
        if view.base.is_none() {
            self.grants.clear();
            self.resync = false;
            self.required_seq = 0;
            self.lost_at = None;
            self.pending_probe = None;
            self.probe = time;
        }
        self.grants.retain(|g| {
            !view.remove.contains(&g.service)
                && !view.grants.iter().any(|new| new.service == g.service)
        });
        self.grants.extend(view.grants.iter().cloned());
        self.protected.extend(view.grants.iter().map(|g| g.service));
        self.outgoing
            .retain(|f| !self.protected.contains(&f.reverse().service()));
        let before = self.incoming.len();
        self.prune();
        event(
            "barrier",
            json!({"seq":view.seq,"removed":before - self.incoming.len()}),
        );
        Self::confirm(self.last.insert(view), session);
    }

    pub fn forget(&mut self, peer: Ipv4Addr) {
        self.incoming.retain(|f, _| f.src != peer);
        self.outgoing.retain(|f| f.dst != peer);
        self.grants.retain(|g| g.service.src != peer);
    }

    pub fn outbound(&mut self, packet: &Packet, initiate: bool, bytes: &[u8]) -> Option<Outbound> {
        self.expire(now());
        let flow = packet.flow;
        let request = flow.reverse();
        if let Some(deadline) = self.incoming.get(&request) {
            return Some(Outbound {
                packet: bytes.to_vec(),
                reply: Some(Arc::downgrade(deadline)),
            });
        }
        // A local service remains a service after revocation, even on bidirectional links.
        if self.protected.contains(&request.service()) {
            event(
                "reply_denied",
                json!({"dst":flow.dst,"sport":flow.sport,"port":flow.port,
                "proto":flow.proto,"bytes":packet.data,"seq":self.seq()}),
            );
            return None;
        }
        if !initiate || (flow.proto == 6 && !packet.opening && !self.outgoing.contains(&flow)) {
            return None;
        }
        self.outgoing.insert(flow);
        Some(Outbound {
            packet: bytes.to_vec(),
            reply: None,
        })
    }

    pub fn admit(&mut self, packet: &Packet) -> bool {
        self.expire(now());
        let flow = packet.flow;
        if !packet.opening && self.outgoing.contains(&flow.reverse()) {
            return true;
        }
        if let Some(grant) = self.grants.iter().find(|g| g.service == flow.service()) {
            self.incoming
                .entry(flow)
                .or_insert_with(|| Arc::new(grant.deadline()));
            return true;
        }
        event(
            "denied",
            json!({"src":flow.src, "sport":flow.sport, "port":flow.port,
            "proto":flow.proto,"bytes":packet.data,"syn":packet.opening,"seq":self.seq()}),
        );
        false
    }
}

#[test]
fn queued_reply_cannot_cross_revocation_and_regrant() {
    let mut policy = Policy::default();
    let request = Packet {
        flow: Flow {
            src: Ipv4Addr::new(10, 77, 0, 1),
            dst: Ipv4Addr::new(10, 77, 0, 2),
            sport: 42100,
            port: 18053,
            proto: 17,
        },
        data: 4,
        opening: false,
    };
    let reply = Packet {
        flow: request.flow.reverse(),
        ..request
    };
    let authorized = |seq| {
        let issued = now();
        View {
            seq,
            base: None,
            grants: vec![Grant {
                service: request.flow.service(),
                grade: Grade::Normal,
                issued,
                until: issued + 300_000,
                grace: 0,
            }],
            remove: vec![],
            operations: vec![],
        }
    };
    policy.install(authorized(1), 1);
    assert!(policy.admit(&request));
    let queued = policy
        .outbound(&reply, true, b"late")
        .unwrap()
        .reply
        .unwrap();
    assert!(queued.upgrade().is_some());
    policy.install(
        View {
            seq: 2,
            base: Some(1),
            grants: vec![],
            remove: vec![request.flow.service()],
            operations: vec![],
        },
        1,
    );
    assert!(queued.upgrade().is_none());
    assert!(policy.outbound(&reply, true, b"late").is_none());
    assert!(!policy.admit(&request));
    policy.install(authorized(3), 1);
    assert!(policy.admit(&request));
    assert!(queued.upgrade().is_none());
}
