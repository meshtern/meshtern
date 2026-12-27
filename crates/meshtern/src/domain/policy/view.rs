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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub device: String,
    pub network: String,
    pub membership: String,
    pub address: Ipv4Addr,
    pub binding: u64,
    pub data_key: String,
    pub endpoint: Option<SocketAddr>,
    #[serde(skip)]
    pub observed: Option<ObservedEndpoint>,
    pub transports: BTreeSet<Transport>,
}

impl Peer {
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
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub excluded: BTreeSet<IpNet>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPath {
    pub route: String,
    pub adjacent: Peer,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outbound {
    pub grant: Grant,
    pub name: String,
    pub names: Vec<String>,
    pub alias: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_priority: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dns_subnets: BTreeSet<String>,
    pub balance: Balance,
    pub mandatory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbound {
    pub grant: Grant,
    pub backend: Option<IpNet>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    pub local: Peer,
    pub restrictions: Restrictions,
    pub enforced: BTreeSet<IpNet>,
    pub internal: BTreeSet<IpNet>,
    pub outgoing: Vec<Outbound>,
    pub incoming: Vec<Inbound>,
    pub transit: Vec<Transit>,
}

impl View {
    pub fn neighbors(&self) -> impl Iterator<Item = (&Peer, &Limit)> {
        let grants = self
            .incoming
            .iter()
            .map(|i| &i.grant)
            .chain(self.outgoing.iter().map(|o| &o.grant));
        grants
            .flat_map(|g| {
                let direct = g
                    .path
                    .as_ref()
                    .is_none_or(|path| !path.required)
                    .then_some(&g.peer);
                let relay = g.path.as_ref().map(|path| &path.adjacent);
                [direct, relay]
                    .into_iter()
                    .flatten()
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
            .map(|l| i64::from(l.seconds) * 400)
            .min()
            .unwrap_or(120_000)
    }
}
