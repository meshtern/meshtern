use super::{
    flows::{covers, service_deadline},
    gateway::Destinations,
    node::live_views,
    packet::Flow,
    routes::Adapter,
};
use crate::{
    client::{RouterReport, RouterReports, RouterUpdates},
    lease::{Live, Networks, Time},
    policy::{Grade, Grant, Inbound, Kind, Limit, Protocol, RouterAccess, Service},
    wire::{RouterInput, RouterService},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Weak,
        atomic::{AtomicI64, Ordering},
    },
};
use tokio::sync::watch;

mod firewall;

#[derive(Clone, Default)]
pub(super) struct Config {
    services: BTreeMap<String, Service>,
    policy_managed: bool,
    lan: HashSet<String>,
    unsupported: bool,
    failed: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    service: Service,
}

impl Endpoint {
    fn from_flow(flow: Flow) -> Option<Self> {
        match (flow.src, flow.dst) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => Some(Self {
                source,
                destination,
                service: Service {
                    protocol: flow.protocol,
                    port: flow.port,
                    last: None,
                },
            }),
            _ => None,
        }
    }
}

type Key = (String, Endpoint);

struct Lease {
    until: i64,
    network: String,
    service_index: Option<usize>,
}

#[derive(Default)]
pub(super) struct Plan {
    entries: BTreeMap<Key, Lease>,
    reports: RouterReports,
}

pub(super) struct Lan<'a> {
    addresses: BTreeSet<Ipv4Addr>,
    destinations: &'a Destinations,
    ready: &'a HashSet<String>,
}

#[derive(Default)]
struct MembershipReport {
    grants: Vec<RouterService>,
    gateway_failures: BTreeMap<String, &'static str>,
    forwarded: BTreeSet<String>,
    addresses: BTreeMap<Ipv4Addr, usize>,
    lan_requests: usize,
    denied: bool,
    missing_lan: bool,
}

pub(super) struct Router {
    pub config: Config,
    active: BTreeMap<Key, Arc<Permit>>,
    guarded: BTreeSet<Endpoint>,
    reports: watch::Sender<RouterReports>,
}

// Flows borrow a permit. Removing it also retires established connections
// even if the transport grant for the entire subnet is still valid.
pub(super) struct Permit {
    generation: String,
    until: AtomicI64,
}

impl Permit {
    pub(super) fn deadline(&self, live: &Live, flow: Flow, at: Time) -> Option<i64> {
        let until = self.until.load(Ordering::Relaxed);
        if until <= at.tick {
            return None;
        }
        let entry = live.view.incoming.iter().find(|i| {
            i.grant.generation == self.generation && i.grant.peer.ip(false) == flow.src
        })?;
        if entry.include_gateway && entry.lan_gateway {
            let cutoff = gateway_deadline(live, &entry.grant, at)?;
            let end = service_deadline(
                live,
                live.view.incoming.iter().map(|i| &i.grant),
                &entry.grant,
                flow,
                at,
            )?;
            return Some(until.min(end).min(cutoff));
        }
        let dst = live.view.local.ip(false);
        if entry.router_access.is_none()
            || flow.dst != dst && entry.router_access != Some(RouterAccess::VirtualAndLan)
        {
            return None;
        }
        let end = service_deadline(
            live,
            live.view.incoming.iter().map(|i| &i.grant),
            &entry.grant,
            Flow { dst, ..flow },
            at,
        )?;
        Some(until.min(end))
    }
}

// Local services lose access on control loss even when ordinary forwarding
// through the same subnet is allowed to live until the end of its lease.
fn gateway_deadline(live: &Live, grant: &Grant, at: Time) -> Option<i64> {
    let limit = Limit {
        grade: Grade::Critical,
        grace: 0,
        ..grant.limit.clone()
    };
    live.deadline(&limit, at)
}

fn same_source(a: &Grant, b: &Grant) -> bool {
    a.peer.membership == b.peer.membership
        && a.peer.binding == b.peer.binding
        && a.peer.device == b.peer.device
        && a.peer.address == b.peer.address
}

impl Router {
    pub(super) fn new() -> Self {
        let mut config = match std::env::var("MESHTERN_ROUTER_SERVICES") {
            Ok(selection) => Config::selection(&selection),
            Err(_) => Config {
                unsupported: true,
                ..Default::default()
            },
        };
        config.lan = std::env::var("MESHTERN_ROUTER_LAN")
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect();
        Self {
            config,
            active: BTreeMap::new(),
            guarded: BTreeSet::new(),
            reports: watch::channel(RouterReports::new()).0,
        }
    }

    pub(super) fn subscribe(&self) -> RouterUpdates {
        RouterUpdates {
            manages_input: !self.config.unsupported,
            reports: self.reports.subscribe(),
        }
    }

    // Guard ordinary device grants before nft switches to the new set. Unrelated
    // manually accepted services retain their existing access rules.
    pub(super) fn stage(&mut self, plan: &Plan) {
        self.guarded
            .extend(plan.entries.keys().map(|(_, endpoint)| *endpoint));
    }

    pub(super) fn publish(&mut self, plan: Plan, success: bool) {
        let now = Time::sample().tick;
        if success {
            self.guarded = plan.entries.keys().map(|(_, endpoint)| *endpoint).collect();
        }
        self.active = plan
            .entries
            .into_iter()
            .map(|(key, lease)| {
                let permit = self
                    .active
                    .remove(&key)
                    .filter(|p| p.until.load(Ordering::Relaxed) > now)
                    .unwrap_or_else(|| {
                        Arc::new(Permit {
                            generation: key.0.clone(),
                            until: AtomicI64::new(lease.until),
                        })
                    });
                permit.until.store(lease.until, Ordering::Relaxed);
                (key, permit)
            })
            .collect();
        self.reports.send_replace(plan.reports);
    }

    pub(super) fn manages(&self, flow: Flow) -> bool {
        Endpoint::from_flow(flow).is_some_and(|endpoint| self.guarded.contains(&endpoint))
    }

    pub(super) fn relay_services(&self, grant: &Grant, local: Ipv4Addr, at: Time) -> Vec<String> {
        let mut services = Vec::new();
        for &service in &grant.services {
            let endpoint = Endpoint {
                source: grant.peer.address,
                destination: local,
                service,
            };
            if let Some(permit) = self.active.get(&(grant.generation.clone(), endpoint))
                && permit.until.load(Ordering::Relaxed) > at.tick
                && let Some(name) = service.router_service()
            {
                services.push(name);
            }
        }
        services
    }

    // A local /32 has no hosts behind it. Advertise only a path that can
    // actually use a live permit, including the required relay constraint.
    pub(super) fn local_ready(
        &self,
        live: &Live,
        entry: &Inbound,
        dst: Ipv4Addr,
        at: Time,
    ) -> bool {
        let grant = &entry.grant;
        self.active.keys().any(|(_, endpoint)| {
            if endpoint.source != grant.peer.address || endpoint.destination != dst {
                return false;
            }
            let service = endpoint.service;
            grant.services.iter().any(|s| {
                let port = service.port.max(s.port);
                if !service.includes(s.protocol, port) || !s.includes(service.protocol, port) {
                    return false;
                }
                let flow = Flow {
                    src: grant.peer.ip(false),
                    dst: dst.into(),
                    sport: 0,
                    port,
                    protocol: service.protocol,
                };
                covers(grant, flow) && self.authorize(live, entry, flow, at).is_some()
            })
        })
    }

    pub(super) fn authorize(
        &self,
        live: &Live,
        entry: &Inbound,
        flow: Flow,
        at: Time,
    ) -> Option<Weak<Permit>> {
        let endpoint = Endpoint::from_flow(flow)?;
        let lan = entry.grant.kind == Kind::Subnet;
        if lan && !entry.lan_gateway || !lan && endpoint.destination != live.view.local.address {
            return None;
        }
        live.view
            .incoming
            .iter()
            .filter(|i| {
                (i.router_access.is_some()
                    || lan
                        && i.include_gateway
                        && i.lan_gateway
                        && i.grant.resource == entry.grant.resource)
                    && same_source(&entry.grant, &i.grant)
            })
            .find_map(|i| {
                if i.grant.generation != entry.grant.generation
                    && (entry.router_access.is_some()
                        || i.grant.path.as_ref().is_some_and(|p| p.required))
                {
                    return None;
                }
                let key = |service| {
                    (
                        i.grant.generation.clone(),
                        Endpoint {
                            service,
                            ..endpoint
                        },
                    )
                };
                let permit = self.active.get(&key(endpoint.service)).or_else(|| {
                    i.grant
                        .services
                        .iter()
                        .filter(|s| s.last.is_some() && s.includes(flow.protocol, flow.port))
                        .find_map(|s| self.active.get(&key(*s)))
                })?;
                permit.deadline(live, flow, at)?;
                Some(Arc::downgrade(permit))
            })
    }
}

impl Config {
    fn selection(selection: &str) -> Self {
        let mut config = Self::default();
        match selection {
            "policy" => config.policy_managed = true,
            "off" | "" => (),
            values => {
                for value in values.split_ascii_whitespace() {
                    match Service::from_router_id(value) {
                        Some(service) if config.services.len() < Service::MAX_ROUTER_SERVICES => {
                            config.services.insert(value.into(), service);
                        }
                        _ => {
                            return Self {
                                failed: true,
                                ..Default::default()
                            };
                        }
                    }
                }
            }
        }
        config
    }

    fn disabled(&self) -> bool {
        !self.policy_managed && self.services.is_empty()
    }

    fn gateway_services(&self, grant: &Grant) -> BTreeSet<Service> {
        if !self.policy_managed {
            return self
                .services
                .values()
                .copied()
                .filter(|s| {
                    grant
                        .services
                        .iter()
                        .any(|g| g.includes(s.protocol, s.port))
                })
                .collect();
        }
        grant
            .services
            .iter()
            .filter_map(|s| match s.protocol {
                Protocol::Tcp | Protocol::Udp => Some(*s),
                Protocol::Icmp if s.includes(Protocol::Icmp, 8) => Some(Service {
                    protocol: Protocol::Icmp,
                    port: 8,
                    last: None,
                }),
                _ => None,
            })
            .collect()
    }

    pub(super) fn lan<'a>(
        &self,
        adapter: &Adapter,
        destinations: &'a Destinations,
        ready: &'a HashSet<String>,
    ) -> Lan<'a> {
        Lan {
            addresses: self.lan_addresses(adapter, destinations, ready),
            destinations,
            ready,
        }
    }

    fn lan_addresses(
        &self,
        adapter: &Adapter,
        destinations: &Destinations,
        ready: &HashSet<String>,
    ) -> BTreeSet<Ipv4Addr> {
        if self.disabled() || self.lan.is_empty() || ready.is_empty() {
            return BTreeSet::new();
        }
        let mut owners = BTreeMap::new();
        for interface in adapter.physical_interfaces().into_iter().flatten() {
            if let Some(IpAddr::V4(ip)) = interface.address.ip_addr()
                && ip.is_private()
                && destinations.owns(ip)
            {
                let allowed = self.lan.contains(&interface.name)
                    && !interface
                        .flags
                        .contains(getifaddrs::InterfaceFlags::POINTTOPOINT);
                owners
                    .entry(ip)
                    .and_modify(|v| *v = false)
                    .or_insert(allowed);
            }
        }
        owners
            .into_iter()
            .filter_map(|(ip, allowed)| allowed.then_some(ip))
            .collect()
    }

    fn plan_subnets(
        &self,
        live: &Live,
        lan: &Lan<'_>,
        at: Time,
        plan: &mut Plan,
        report: &mut MembershipReport,
    ) {
        let view = &live.view;
        for entry in view
            .incoming
            .iter()
            .filter(|i| i.include_gateway && i.lan_gateway)
        {
            let grant = &entry.grant;
            // A forwarded host has no local input to install or acknowledge.
            if grant.destination.prefix_len() == 32
                && lan.ready.contains(&grant.generation)
                && lan
                    .destinations
                    .allows(Kind::Subnet, grant.destination.addr())
            {
                report.forwarded.insert(grant.generation.clone());
                continue;
            }
            let services = self.gateway_services(grant);
            let addresses_for_grant = lan.addresses.iter().copied().filter(|ip| {
                let dst = IpAddr::V4(*ip);
                *ip != view.local.address
                    && grant.destination.contains(&dst)
                    && !grant.excluded.iter().any(|n| n.contains(&dst))
            });
            let mut found = false;
            report.lan_requests += 1;
            if grant.kind == Kind::Subnet
                && !grant.peer.wireguard
                && grant.peer.network == view.local.network
                && lan.ready.contains(&grant.generation)
                && let Some(until) = gateway_deadline(live, grant, at)
                && !services.is_empty()
            {
                for destination in addresses_for_grant {
                    for &service in &services {
                        let endpoint = Endpoint {
                            source: grant.peer.address,
                            destination,
                            service,
                        };
                        plan.entries.insert(
                            (grant.generation.clone(), endpoint),
                            Lease {
                                until,
                                network: view.local.network.clone(),
                                service_index: None,
                            },
                        );
                    }
                    *report.addresses.entry(destination).or_default() += 1;
                    found = true;
                }
            }
            if !found {
                let error = match () {
                    _ if self.unsupported => "ROUTER_UNSUPPORTED",
                    _ if self.disabled() => "ROUTER_DISABLED",
                    _ if services.is_empty() => {
                        report.denied = true;
                        "ROUTER_SERVICE_DENIED"
                    }
                    _ => {
                        report.missing_lan = true;
                        "ROUTER_LAN_UNAVAILABLE"
                    }
                };
                report
                    .gateway_failures
                    .insert(grant.generation.clone(), error);
            }
        }
    }

    fn plan_devices(
        &self,
        live: &Live,
        lan: &BTreeSet<Ipv4Addr>,
        ready: &HashSet<String>,
        at: Time,
        plan: &mut Plan,
        report: &mut MembershipReport,
    ) {
        let view = &live.view;
        for device in view.incoming.iter().filter(|i| i.router_access.is_some()) {
            let grant = &device.grant;
            for &service in &grant.services {
                let service_index = report.grants.len();
                let lease = |until| Lease {
                    until,
                    network: view.local.network.clone(),
                    service_index: Some(service_index),
                };
                let name = match service.router_service() {
                    Some(name) => name,
                    None => {
                        report.denied = true;
                        continue;
                    }
                };
                report.grants.push(RouterService {
                    generation: grant.generation.clone(),
                    service: name,
                    state: "blocked".into(),
                    lan_addresses: Vec::new(),
                });
                let status = &mut report.grants[service_index];
                if grant.kind != Kind::Device
                    || grant.peer.wireguard
                    || grant.peer.network != view.local.network
                    || !self.policy_managed && !self.services.contains_key(&status.service)
                {
                    report.denied = true;
                    continue;
                }
                let flow = Flow {
                    src: grant.peer.ip(false),
                    dst: view.local.ip(false),
                    sport: 0,
                    port: service.port,
                    protocol: service.protocol,
                };
                let deadline =
                    |g, f| service_deadline(live, view.incoming.iter().map(|i| &i.grant), g, f, at);
                let end = match deadline(grant, flow) {
                    Some(end) => end,
                    None => {
                        report.denied = true;
                        continue;
                    }
                };
                let key = |destination| {
                    (
                        grant.generation.clone(),
                        Endpoint {
                            source: grant.peer.address,
                            destination,
                            service,
                        },
                    )
                };
                plan.entries.insert(key(view.local.address), lease(end));
                status.state = "applied".into();
                if device.router_access != Some(RouterAccess::VirtualAndLan) {
                    continue;
                }
                report.lan_requests += 1;
                let mut found = false;
                for ip in lan {
                    let request = Flow {
                        dst: (*ip).into(),
                        ..flow
                    };
                    let subnet_end = view
                        .incoming
                        .iter()
                        .filter(|i| {
                            i.lan_gateway
                                && i.grant.kind == Kind::Subnet
                                && same_source(&i.grant, grant)
                                && ready.contains(&i.grant.generation)
                                && covers(&i.grant, request)
                        })
                        .filter_map(|i| deadline(&i.grant, request))
                        .max();
                    if let Some(limit) = subnet_end {
                        plan.entries.insert(key(*ip), lease(limit.min(end)));
                        *report.addresses.entry(*ip).or_default() += 1;
                        if status.lan_addresses.len() < 32 {
                            status.lan_addresses.push(ip.to_string());
                        }
                        found = true;
                    }
                }
                if !found {
                    status.state = "no_lan".into();
                    report.missing_lan = true;
                }
            }
        }
    }

    pub(super) fn plan(&self, networks: &Networks, lan: &Lan<'_>, at: Time) -> Plan {
        let mut plan = Plan::default();
        for live in live_views(networks) {
            if self.unsupported && live.router_changes.is_empty() {
                continue;
            }
            let mut report = MembershipReport::default();
            self.plan_subnets(live, lan, at, &mut plan, &mut report);
            self.plan_devices(live, &lan.addresses, lan.ready, at, &mut plan, &mut report);
            let state = match () {
                _ if self.failed => "failed",
                _ if self.disabled() => "disabled",
                _ if report.denied => "blocked",
                _ if report.missing_lan => "no_lan",
                _ if !report.grants.is_empty() || report.lan_requests > 0 => "applied",
                _ => "ready",
            };
            plan.reports.insert(
                live.view.local.network.clone(),
                RouterReport {
                    seq: live.seq,
                    gateway_failures: report.gateway_failures,
                    forwarded: report.forwarded,
                    cleanup_pending: false,
                    status: RouterInput {
                        grants: report.grants,
                        policy_managed: self.policy_managed,
                        services: self.services.keys().cloned().collect(),
                        state: state.into(),
                        // The status is shared across this membership's sources and services.
                        lan_addresses: report
                            .addresses
                            .into_iter()
                            .filter(|(_, count)| *count == report.lan_requests)
                            .take(32)
                            .map(|(ip, _)| ip.to_string())
                            .collect(),
                    },
                },
            );
        }
        plan
    }
}
