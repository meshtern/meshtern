use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum ExitControl {
    #[default]
    Choose,
    Locked,
    Hidden,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Device,
    Subnet,
    Exit,
    Dns,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    Primary,
    Connection,
    #[default]
    ClientTarget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub protocol: Protocol,
    pub port: u16,
    pub last: Option<u16>,
}

impl Service {
    pub fn includes(&self, protocol: Protocol, port: u16) -> bool {
        self.protocol == protocol && (self.port..=self.last.unwrap_or(self.port)).contains(&port)
    }

    pub const MAX_ROUTER_SERVICES: usize = 64;
    pub const ROUTER_PRESETS: [&'static str; 3] = ["http", "https", "ping"];

    pub fn router_service(&self) -> Option<String> {
        match (self.protocol, self.port, self.last) {
            (Protocol::Tcp, 80, None) => Some("http".into()),
            (Protocol::Tcp, 443, None) => Some("https".into()),
            (Protocol::Icmp, 8, None) => Some("ping".into()),
            (Protocol::Tcp, port @ 1.., None) => Some(format!("tcp:{port}")),
            (Protocol::Udp, port @ 1.., None) => Some(format!("udp:{port}")),
            _ => None,
        }
    }

    pub fn from_router_id(id: &str) -> Option<Self> {
        let (protocol, port) = match id {
            "http" => (Protocol::Tcp, 80),
            "https" => (Protocol::Tcp, 443),
            "ping" => (Protocol::Icmp, 8),
            _ => {
                let (proto, number) = id.split_once(':')?;
                let protocol = match proto {
                    "tcp" => Protocol::Tcp,
                    "udp" => Protocol::Udp,
                    _ => return None,
                };
                (protocol, number.parse().ok()?)
            }
        };
        let service = Self {
            protocol,
            port,
            last: None,
        };
        (service.router_service().as_deref() == Some(id)).then_some(service)
    }

    pub fn valid_router_id(id: &str) -> bool {
        Self::from_router_id(id).is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterAccess {
    Virtual,
    VirtualAndLan,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    #[default]
    Ordinary,
    Sensitive,
    Critical,
}

impl Grade {
    pub fn lifetime(self) -> u32 {
        match self {
            Self::Ordinary => 300,
            Self::Sensitive => 30,
            Self::Critical => 10,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Wss,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedEndpoint {
    pub source: IpAddr,
    pub udp_port: Option<u16>,
}

impl ObservedEndpoint {
    pub fn udp(self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.source, self.udp_port?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateKind {
    Lan,
    Endpoint,
    Reflected,
    Observed,
}

pub const MAX_LOCAL_ENDPOINTS: usize = 8;
pub const MAX_REFLECTED_ENDPOINTS: usize = 4;

pub fn candidate_ip(ip: IpAddr, reflected: bool) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v) => {
            let [a, b, ..] = v.octets();
            (1..224).contains(&a)
                && !v.is_link_local()
                && !(reflected && (v.is_private() || a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(v) => {
            !v.is_unicast_link_local()
                && !v.segments().starts_with(&[0xfd77, 0x4d54, 0, 0, 0, 0])
                && !(reflected && v.is_unique_local())
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wireguard: bool,
    pub device: String,
    pub network: String,
    pub membership: String,
    pub address: Ipv4Addr,
    pub binding: u64,
    pub data_key: String,
    pub endpoint: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_endpoints: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reflected_endpoints: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nat_symmetric: bool,
    #[serde(skip)]
    pub observed: Option<ObservedEndpoint>,
    pub transports: BTreeSet<Transport>,
}

impl Peer {
    pub fn direct_candidates(&self) -> Vec<(SocketAddr, CandidateKind)> {
        let mut candidates = Vec::new();
        let mut add = |address, kind| {
            if !candidates.iter().any(|&(addr, _)| addr == address) {
                candidates.push((address, kind));
            }
        };
        for &addr in &self.local_endpoints {
            add(addr, CandidateKind::Lan);
        }
        if let Some(addr) = self.endpoint {
            add(addr, CandidateKind::Endpoint);
        }
        for &addr in &self.reflected_endpoints {
            add(addr, CandidateKind::Reflected);
        }
        if let Some(addr) = self.observed.and_then(ObservedEndpoint::udp) {
            add(addr, CandidateKind::Observed);
        }
        candidates
    }

    pub fn ip(&self, v6: bool) -> IpAddr {
        if !v6 {
            return self.address.into();
        }
        let [a, b, c, d] = self.address.octets();
        Ipv6Addr::new(
            0xfd77,
            0x4d54,
            0,
            0,
            0,
            0,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        )
        .into()
    }

    pub fn udp_endpoint(&self) -> Option<SocketAddr> {
        self.observed
            .and_then(ObservedEndpoint::udp)
            .or(self.endpoint)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Restrictions {
    pub exit: ExitControl,
    pub force_exit: Option<String>,
    pub conflict: bool,
    pub allow_fallback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    pub grade: Grade,
    pub seconds: u32,
    pub grace: u8,
    pub end: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub generation: String,
    pub resource: String,
    pub kind: Kind,
    pub destination: IpNet,
    pub services: BTreeSet<Service>,
    pub limit: Limit,
    pub peer: Peer,
    pub path: Option<RelayPath>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<RelayPath>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub excluded: BTreeSet<IpNet>,
}

impl Grant {
    pub fn relay_paths(&self) -> impl Iterator<Item = &RelayPath> {
        self.path.iter().chain(&self.candidates)
    }

    pub fn allows_route(&self, route: Option<&str>) -> bool {
        match route {
            Some(route) => self.relay_paths().any(|p| p.route == route),
            None => self.path.as_ref().is_none_or(|p| !p.required),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPath {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub route: String,
    pub adjacent: Peer,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outbound {
    pub grant: Grant,
    pub name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub same_owner: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_name: Option<String>,
    pub names: Vec<String>,
    pub alias: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_priority: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dns_subnets: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_gateway: bool,
    pub balance: Balance,
    pub mandatory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbound {
    pub grant: Grant,
    pub backend: Option<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_access: Option<RouterAccess>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lan_gateway: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_gateway: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_mappings: Vec<DnsMapping>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMapping {
    pub backend: IpNet,
    pub destination: IpNet,
    pub limit: Limit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transit {
    pub route: String,
    pub previous: Peer,
    pub next: Peer,
    pub limit: Limit,
    pub bytes_per_second: u64,
    pub quota_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthLimit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bps: Option<u64>,
}

impl BandwidthLimit {
    pub fn is_empty(&self) -> bool {
        self.rx_bps.is_none() && self.tx_bps.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardGrant {
    pub generation: String,
    pub resource: String,
    pub kind: Kind,
    pub destination: IpNet,
    pub services: BTreeSet<Service>,
    pub limit: Limit,
    pub peer: Option<Peer>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeerView {
    pub device: String,
    pub network: String,
    pub address: Ipv4Addr,
    pub public_key: String,
    pub outgoing: Vec<WireGuardGrant>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wireguard_peers: Vec<WireGuardPeerView>,
    // Proxy routes participate in overlay transport, never in the gateway's own route selection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wireguard_routes: Vec<Grant>,
    pub local: Peer,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub p2p_assistants: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub p2p_stun_enabled: bool,
    #[serde(default, skip_serializing_if = "BandwidthLimit::is_empty")]
    pub bandwidth: BandwidthLimit,
    pub restrictions: Restrictions,
    pub enforced: BTreeSet<IpNet>,
    pub internal: BTreeSet<IpNet>,
    pub outgoing: Vec<Outbound>,
    pub incoming: Vec<Inbound>,
    pub transit: Vec<Transit>,
}

impl View {
    pub fn sign_out_locked(&self) -> bool {
        self.restrictions.conflict
            || self.restrictions.force_exit.is_some()
            || !self.enforced.is_empty()
    }

    pub fn transport_grants(&self) -> impl Iterator<Item = &Grant> {
        self.outgoing
            .iter()
            .map(|o| &o.grant)
            .chain(&self.wireguard_routes)
    }

    pub fn neighbors(&self) -> impl Iterator<Item = (&Peer, &Limit)> {
        let grants = self
            .incoming
            .iter()
            .map(|i| &i.grant)
            .chain(self.transport_grants())
            .filter(|g| !g.peer.wireguard);
        grants
            .flat_map(|g| {
                let direct = g
                    .path
                    .as_ref()
                    .is_none_or(|path| !path.required)
                    .then_some(&g.peer);
                direct
                    .into_iter()
                    .chain(g.relay_paths().map(|p| &p.adjacent))
                    .map(|peer| (peer, &g.limit))
            })
            .chain(
                self.transit
                    .iter()
                    .flat_map(|r| [(&r.previous, &r.limit), (&r.next, &r.limit)]),
            )
    }

    pub fn renew_in_ms(&self) -> i64 {
        self.incoming
            .iter()
            .map(|a| &a.grant.limit)
            .chain(
                self.incoming
                    .iter()
                    .flat_map(|i| i.dns_mappings.iter().map(|m| &m.limit)),
            )
            .chain(self.outgoing.iter().map(|a| &a.grant.limit))
            .chain(self.transit.iter().map(|a| &a.limit))
            .chain(
                self.wireguard_peers
                    .iter()
                    .flat_map(|p| p.outgoing.iter().map(|g| &g.limit)),
            )
            .map(|l| i64::from(l.seconds) * 400)
            .min()
            .unwrap_or(120_000)
    }
}
