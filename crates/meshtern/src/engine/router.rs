use super::{
    flows::{covers, service_deadline},
    gateway::Destinations,
    node::live_views,
    packet::Flow,
    routes::Adapter,
};
use crate::{
    client::{RouterReport, RouterReports},
    lease::{Live, Networks, Time},
    policy::{Grant, Inbound, Kind, RouterAccess, Service},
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
    services: BTreeSet<String>,
    policy_managed: bool,
    lan: HashSet<String>,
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
    service_index: usize,
}

#[derive(Default)]
pub(super) struct Plan {
    entries: BTreeMap<Key, Lease>,
    reports: RouterReports,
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
        let entry = live
            .view
            .incoming
            .iter()
            .find(|i| i.grant.generation == self.generation)?;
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

fn same_source(a: &Grant, b: &Grant) -> bool {
    a.peer.membership == b.peer.membership
        && a.peer.binding == b.peer.binding
        && a.peer.device == b.peer.device
        && a.peer.address == b.peer.address
}

impl Router {
    pub(super) fn configured() -> Option<Self> {
        let selection = std::env::var("MESHTERN_ROUTER_SERVICES").ok()?;
        let mut config = Config::selection(&selection);
        config.lan = std::env::var("MESHTERN_ROUTER_LAN")
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect();
        Some(Self {
            config,
            active: BTreeMap::new(),
            guarded: BTreeSet::new(),
            reports: watch::channel(RouterReports::new()).0,
        })
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<RouterReports> {
        self.reports.subscribe()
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
            .filter(|i| i.router_access.is_some() && same_source(&entry.grant, &i.grant))
            .find_map(|i| {
                if i.grant.generation != entry.grant.generation
                    && (entry.router_access.is_some()
                        || i.grant.path.as_ref().is_some_and(|p| p.required))
                {
                    return None;
                }
                let permit = self.active.get(&(i.grant.generation.clone(), endpoint))?;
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
                    if !Service::valid_router_id(value)
                        || config.services.len() >= Service::MAX_ROUTER_SERVICES
                    {
                        return Self {
                            failed: true,
                            ..Default::default()
                        };
                    }
                    config.services.insert(value.into());
                }
            }
        }
        config
    }

    fn disabled(&self) -> bool {
        !self.policy_managed && self.services.is_empty()
    }

    pub(super) fn lan_addresses(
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

    pub(super) fn plan(
        &self,
        networks: &Networks,
        lan: &BTreeSet<Ipv4Addr>,
        ready: &HashSet<String>,
        at: Time,
    ) -> Plan {
        let mut plan = Plan::default();
        for live in live_views(networks) {
            let view = &live.view;
            let mut grants = Vec::new();
            let mut addresses = BTreeMap::<Ipv4Addr, usize>::new();
            let mut lan_requests = 0;
            let mut denied = false;
            let mut missing_lan = false;
            for device in view.incoming.iter().filter(|i| i.router_access.is_some()) {
                let grant = &device.grant;
                for &service in &grant.services {
                    let service_index = grants.len();
                    let lease = |until| Lease {
                        until,
                        network: view.local.network.clone(),
                        service_index,
                    };
                    let name = match service.router_service() {
                        Some(name) => name,
                        None => {
                            denied = true;
                            continue;
                        }
                    };
                    grants.push(RouterService {
                        generation: grant.generation.clone(),
                        service: name,
                        state: "blocked".into(),
                        lan_addresses: Vec::new(),
                    });
                    let status = &mut grants[service_index];
                    if grant.kind != Kind::Device
                        || grant.peer.wireguard
                        || grant.peer.network != view.local.network
                        || !self.policy_managed && !self.services.contains(&status.service)
                    {
                        denied = true;
                        continue;
                    }
                    let flow = Flow {
                        src: grant.peer.ip(false),
                        dst: view.local.ip(false),
                        sport: 0,
                        port: service.port,
                        protocol: service.protocol,
                    };
                    let deadline = |g, f| {
                        service_deadline(live, view.incoming.iter().map(|i| &i.grant), g, f, at)
                    };
                    let end = match deadline(grant, flow) {
                        Some(end) => end,
                        None => {
                            denied = true;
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
                    lan_requests += 1;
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
                            *addresses.entry(*ip).or_default() += 1;
                            if status.lan_addresses.len() < 32 {
                                status.lan_addresses.push(ip.to_string());
                            }
                            found = true;
                        }
                    }
                    if !found {
                        status.state = "no_lan".into();
                        missing_lan = true;
                    }
                }
            }
            let state = match () {
                _ if self.failed => "failed",
                _ if self.disabled() => "disabled",
                _ if denied => "blocked",
                _ if missing_lan => "no_lan",
                _ if !grants.is_empty() => "applied",
                _ => "ready",
            };
            plan.reports.insert(
                view.local.network.clone(),
                RouterReport {
                    seq: live.seq,
                    status: RouterInput {
                        grants,
                        policy_managed: self.policy_managed,
                        services: self.services.iter().cloned().collect(),
                        state: state.into(),
                        // The status is shared across this membership's sources and services.
                        lan_addresses: addresses
                            .into_iter()
                            .filter(|(_, count)| *count == lan_requests)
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
