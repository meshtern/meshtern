use super::{
    Access, Assistant, Balance, BandwidthLimit, Compiled, DnsMapping, Grant, Inbound, Kind, Limit,
    Outbound, Peer, Policy, RelayPath, Resource, Restrictions, Rule, RuleTarget, Target, Transit,
    Transport, Via, View, WireGuardGrant, WireGuardPeerView, check_capability,
};
use crate::{
    auth::ExitControl,
    error::{Result, invalid},
    store::digest,
};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

impl Policy {
    pub fn compile(&self, at: i64) -> Result<Compiled> {
        self.compile_with_relays(at, None)
    }

    pub(crate) fn compile_with_relays(
        &self,
        at: i64,
        online_relays: Option<&BTreeSet<String>>,
    ) -> Result<Compiled> {
        let mut out = Compiled {
            pools: self.reserved.clone(),
            ..Default::default()
        };
        let mut views = BTreeMap::new();
        let mut relays = BTreeMap::<&str, BTreeMap<_, _>>::new();
        for (key, m) in &self.members {
            if let Some(expiry) = m.expires {
                if expiry <= at {
                    continue;
                }
                out.wake(expiry);
            }
            let relay = m.tags.contains("relay");
            let online = online_relays.is_none_or(|ids| ids.contains(&key.0));
            let p2p = m.tags.contains("p2p");
            if relay || p2p {
                out.satellites.insert(key.0.clone(), online);
            }
            let p2p_stun_enabled = p2p && m.peer.transports.contains(&Transport::Udp);
            if p2p_stun_enabled && online {
                out.assistants
                    .entry(key.1.clone())
                    .or_default()
                    .push(Assistant {
                        device: key.0.clone(),
                        binding: m.peer.binding,
                        endpoint: m.peer.udp_endpoint(),
                    });
            }
            if relay && online {
                let unknown = m.peer.endpoint.is_none() && m.peer.observed.is_none();
                relays.entry(&key.1).or_default().insert(
                    (unknown, &key.0),
                    Via {
                        hops: vec![key.0.clone()],
                        max_hops: 1,
                        bytes_per_second: 100 * 1024 * 1024,
                        quota_bytes: 10 * 1024 * 1024 * 1024,
                        required: false,
                    },
                );
            }
            let policies = m
                .groups
                .iter()
                .filter_map(|g| self.groups.get(g))
                .collect::<Vec<_>>();
            let force: BTreeSet<_> = policies
                .iter()
                .filter_map(|g| g.force_exit.clone())
                .filter(|id| {
                    !self
                        .resources
                        .get(id)
                        .is_some_and(|r| r.executors.contains(&key.0))
                })
                .collect();
            let mut restrictions = Restrictions {
                exit: policies
                    .iter()
                    .map(|g| g.exit.clone())
                    .max()
                    .unwrap_or_default(),
                force_exit: force.first().cloned(),
                conflict: force.len() > 1,
                allow_fallback: !policies.is_empty() && policies.iter().all(|g| g.allow_fallback),
            };
            if !force.is_empty() {
                restrictions.exit = restrictions.exit.max(ExitControl::Locked);
                restrictions.allow_fallback = false;
            }
            views.insert(
                key.clone(),
                View {
                    local: m.peer.clone(),
                    p2p_assistants: Vec::new(),
                    p2p_stun_enabled,
                    bandwidth: BandwidthLimit {
                        rx_bps: m
                            .bandwidth
                            .rx_bps
                            .or_else(|| policies.iter().filter_map(|g| g.rx_bps).min()),
                        tx_bps: m
                            .bandwidth
                            .tx_bps
                            .or_else(|| policies.iter().filter_map(|g| g.tx_bps).min()),
                    },
                    restrictions,
                    internal: BTreeSet::new(),
                    enforced: BTreeSet::new(),
                    wireguard_peers: Vec::new(),
                    wireguard_routes: Vec::new(),
                    outgoing: Vec::new(),
                    incoming: Vec::new(),
                    transit: Vec::new(),
                },
            );
        }
        for view in views.values_mut() {
            view.p2p_assistants = out.assistant_addresses(&view.local, |_, _, _| None);
        }
        out.views = views;
        // A required gateway relay can only carry its own grant. Prefer it
        // over an overlapping ordinary path, including on older clients.
        let mut rules: Vec<_> = self.rules.values().collect();
        rules.sort_by_key(|rule| match rule.target.router_access() {
            access
                if (access.is_some() || rule.target.includes_gateway())
                    && rule.via.as_ref().is_some_and(|via| via.required) =>
            {
                0
            }
            None => 1,
            Some(_) => 2,
        });
        for rule in rules {
            if rule.disabled || rule.expires.is_some_and(|end| end <= at) {
                continue;
            }
            if let Some(start) = rule.starts
                && start > at
            {
                out.wake(start);
                continue;
            }
            let mut end = rule.expires;
            if let Some(h) = &rule.schedule {
                let next = (at / 60_000 + 1) * 60_000;
                out.wake(next);
                if !h.active(at) {
                    continue;
                }
                for n in 0..=5 {
                    let boundary = next + 60_000 * n;
                    if !h.active(boundary) {
                        end = Some(end.map_or(boundary, |e| e.min(boundary)));
                        break;
                    }
                }
            }
            if let Some(end) = end {
                out.wake(end)
            }
            let service = rule
                .target
                .service()
                .map(|(id, _)| self.resources.get(id).ok_or(invalid("RESOURCE_IN_USE")))
                .transpose()?;
            let targets = match &rule.target {
                RuleTarget::Device {
                    device_id, network, ..
                } => vec![(device_id.clone(), network.clone())],
                RuleTarget::Personal {} | RuleTarget::Mesh {} | RuleTarget::Tag { .. } => self
                    .members
                    .iter()
                    .filter(|(key, m)| {
                        key.1 == rule.network
                            && match &rule.target {
                                RuleTarget::Personal {} => m.owner.is_some(),
                                RuleTarget::Tag { tag } => m.tags.contains(tag),
                                _ => true,
                            }
                    })
                    .map(|(key, _)| key.clone())
                    .collect(),
                _ => {
                    let r = service.unwrap();
                    r.executors
                        .iter()
                        .map(|id| (id.clone(), r.network.clone()))
                        .collect()
                }
            };
            let mut reverse_path = rule.via.clone();
            if let Some(v) = &mut reverse_path {
                v.hops.reverse();
            }
            let mut directed = BTreeSet::new();
            let mut issue = |out: &mut Compiled, src: &Target, dst: &Target, reverse: bool| {
                if rule.bidirectional
                    && !directed.insert((
                        &self.members[src].peer.membership,
                        &self.members[dst].peer.membership,
                    ))
                {
                    return Ok(());
                }
                let explicit = match reverse {
                    true => reverse_path.as_ref(),
                    false => rule.via.as_ref(),
                };
                let automatic = relays
                    .get(src.1.as_str())
                    .into_iter()
                    .flat_map(|network| network.values())
                    .filter(|v| explicit.is_none() && v.hops[0] != src.0 && v.hops[0] != dst.0)
                    .take(8);
                self.grant(
                    out,
                    rule,
                    service,
                    (src, dst),
                    end,
                    explicit.into_iter().chain(automatic),
                )
            };
            for (src, d) in &self.members {
                if !out.views.contains_key(src) || !rule.matches(d) {
                    continue;
                }
                if let Some(r) = service {
                    if r.kind == Kind::Exit && r.executors.contains(&src.0) {
                        continue;
                    }
                    let source = out.views.get_mut(src).unwrap();
                    if r.kind != Kind::Exit {
                        source.internal.extend(r.mapped);
                    }
                    if r.mandatory {
                        source.enforced.extend(r.mapped);
                    }
                }
                for dst in &targets {
                    if src.0 == dst.0
                        || !out.views.contains_key(dst)
                        || matches!(rule.target, RuleTarget::Personal {})
                            && d.owner != self.members[dst].owner
                    {
                        continue;
                    }
                    issue(&mut out, src, dst, false)?;
                    if rule.bidirectional {
                        issue(&mut out, dst, src, true)?;
                    }
                }
            }
        }
        let mut reserved = self.reserved.clone();
        reserved.extend(self.rules.values().filter_map(|r| r.target.mapped()));
        reserved.extend(
            self.resources
                .values()
                .filter(|r| r.kind != Kind::Exit)
                .flat_map(|r| r.mapped.into_iter().chain(r.backend)),
        );
        out.isolate_conflicts();
        self.short_names(&mut out);
        self.map_dns(&mut out);
        let mut internal = BTreeMap::<String, BTreeSet<IpNet>>::new();
        let mut enforced = BTreeMap::<String, BTreeSet<IpNet>>::new();
        for v in out.views.values() {
            if !v.internal.is_empty() {
                internal
                    .entry(v.local.device.clone())
                    .or_default()
                    .extend(&v.internal);
            }
            if !v.enforced.is_empty() {
                enforced
                    .entry(v.local.device.clone())
                    .or_default()
                    .extend(&v.enforced);
            }
        }
        let mut excluded = BTreeMap::new();
        for v in out.views.values_mut() {
            for a in v.outgoing.iter_mut().filter(|a| a.grant.kind == Kind::Exit) {
                let g = &mut a.grant;
                g.excluded.extend(
                    internal
                        .get(&v.local.device)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|n| crate::mapping::overlaps(*n, g.destination)),
                );
                if let Some(required) = enforced.get(&v.local.device) {
                    g.excluded.extend(required.iter().copied().filter(|n| {
                        crate::mapping::overlaps(*n, g.destination)
                            && (!a.mandatory || n.prefix_len() > g.destination.prefix_len())
                    }));
                }
                if v.restrictions.conflict
                    || !a.mandatory
                        && match &v.restrictions.force_exit {
                            Some(id) => id != &g.resource,
                            None => v.restrictions.exit != ExitControl::Choose,
                        }
                {
                    g.excluded.insert(g.destination);
                }
                excluded.insert(
                    (v.local.device.clone(), g.generation.clone()),
                    g.excluded.clone(),
                );
            }
        }
        for v in out.views.values_mut() {
            for entry in v.incoming.iter_mut().filter(|i| i.grant.kind == Kind::Exit) {
                let g = &mut entry.grant;
                g.excluded = excluded[&(g.peer.device.clone(), g.generation.clone())].clone();
                // Only the exit needs the tenant-wide deny ranges.
                g.excluded.extend(
                    reserved
                        .iter()
                        .copied()
                        .filter(|n| crate::mapping::overlaps(*n, g.destination)),
                );
            }
        }
        self.attach_wireguard(&mut out);
        Ok(out)
    }

    fn attach_wireguard(&self, out: &mut Compiled) {
        if self.wireguard.is_empty() {
            return;
        }
        for view in out.views.values_mut() {
            for inbound in &mut view.incoming {
                let source = &mut inbound.grant.peer;
                let gateway = match self
                    .wireguard
                    .get(&(source.device.clone(), source.network.clone()))
                {
                    Some((gateway, _)) => gateway,
                    None => continue,
                };
                if view.local.device == *gateway {
                    source.wireguard = true;
                    continue;
                }
                // Authenticate the gateway transport but enforce this client's source /32.
                let transport = &self.members[&(gateway.clone(), source.network.clone())].peer;
                *source = Peer {
                    address: source.address,
                    membership: source.membership.clone(),
                    ..transport.clone()
                };
            }
        }
        for (key, (gateway, public_key)) in &self.wireguard {
            let source = match out.views.get(key) {
                Some(source) => source,
                None => continue,
            };
            let address = source.local.address;
            let routes = source
                .outgoing
                .iter()
                .filter(|o| !o.grant.excluded.contains(&o.grant.destination))
                .map(|o| o.grant.clone())
                .collect::<Vec<_>>();
            if routes.is_empty() {
                continue;
            }
            let mut outgoing = Vec::new();
            let view = out
                .views
                .get_mut(&(gateway.clone(), key.1.clone()))
                .unwrap();
            for grant in routes {
                let remote = grant.peer.device != *gateway;
                outgoing.push(WireGuardGrant {
                    generation: grant.generation.clone(),
                    resource: grant.resource.clone(),
                    kind: grant.kind,
                    destination: grant.destination,
                    services: grant.services.clone(),
                    limit: grant.limit.clone(),
                    peer: remote.then(|| grant.peer.clone()),
                });
                if remote {
                    view.wireguard_routes.push(grant);
                }
            }
            view.wireguard_peers.push(WireGuardPeerView {
                device: key.0.clone(),
                network: key.1.clone(),
                address,
                public_key: public_key.clone(),
                outgoing,
            });
        }
    }

    // Only names visible to this client participate in short-name collisions.
    fn short_names(&self, out: &mut Compiled) {
        let short_name = |peer: &Peer| {
            let label = self.members[&(peer.device.clone(), peer.network.clone())]
                .hostname
                .to_ascii_lowercase();
            (!label.contains('.') && super::valid_domain(&label)).then(|| format!("{label}.mesh"))
        };
        let mut names = BTreeMap::new();
        for view in out.views.values() {
            for o in &view.outgoing {
                let mut record = |name: String| {
                    let entry = names
                        .entry((view.local.device.clone(), name))
                        .or_insert(o.alias);
                    if *entry != o.alias {
                        *entry = None;
                    }
                };
                for name in &o.names {
                    record(name.clone());
                }
                if o.grant.kind == Kind::Device
                    && let Some(name) = short_name(&o.grant.peer)
                {
                    record(name);
                }
            }
        }
        for view in out.views.values_mut() {
            for o in view
                .outgoing
                .iter_mut()
                .filter(|o| o.grant.kind == Kind::Device)
            {
                if let Some(name) = short_name(&o.grant.peer)
                    && names.get(&(view.local.device.clone(), name.clone())) == Some(&o.alias)
                    && !o.names.contains(&name)
                {
                    o.names.insert(0, name);
                }
            }
        }
    }

    fn map_dns(&self, out: &mut Compiled) {
        // Derive both views from the same surviving source grants. A DNS
        // gateway gets the address translation, never a subnet forwarding grant.
        let mut mappings = BTreeMap::new();
        for view in out.views.values_mut() {
            if !view.outgoing.iter().any(|o| o.grant.kind == Kind::Dns) {
                continue;
            }
            let (resolvers, services): (Vec<_>, Vec<_>) = view
                .outgoing
                .iter_mut()
                .partition(|o| o.grant.kind == Kind::Dns);
            for resolver in resolvers {
                let dns = &resolver.grant;
                let sites = &self.resources[&dns.resource].dns_subnets;
                let mut answers = Vec::new();
                for service in &services {
                    let g = &service.grant;
                    if g.kind != Kind::Subnet || g.peer.network != dns.peer.network {
                        continue;
                    }
                    let selected = match sites.is_empty() {
                        true => g.peer.device == dns.peer.device,
                        false => sites.contains(&g.resource),
                    };
                    if !selected {
                        continue;
                    }
                    let backend = self.resources[&g.resource].backend.unwrap();
                    let mapping = DnsMapping {
                        backend: match g.destination.prefix_len() == backend.prefix_len() {
                            true => backend,
                            false => crate::mapping::translate(g.destination.addr(), backend)
                                .unwrap()
                                .into(),
                        },
                        destination: g.destination,
                        limit: g.limit.clone(),
                    };
                    resolver.dns_subnets.insert(g.resource.clone());
                    if !answers.contains(&mapping) {
                        answers.push(mapping);
                    }
                }
                mappings.insert(
                    (
                        view.local.membership.clone(),
                        dns.peer.membership.clone(),
                        dns.generation.clone(),
                    ),
                    answers,
                );
            }
        }
        for v in out.views.values_mut() {
            for i in v.incoming.iter_mut().filter(|i| i.grant.kind == Kind::Dns) {
                i.dns_mappings = mappings
                    .remove(&(
                        i.grant.peer.membership.clone(),
                        v.local.membership.clone(),
                        i.grant.generation.clone(),
                    ))
                    .unwrap();
            }
        }
    }

    fn grant<'a>(
        &self,
        out: &mut Compiled,
        rule: &Rule,
        service: Option<&Resource>,
        (src, dst): (&Target, &Target),
        end: Option<i64>,
        paths: impl Iterator<Item = &'a Via>,
    ) -> Result<()> {
        if self.wireguard.contains_key(dst) {
            return Ok(());
        }
        let m = &self.members[dst];
        let kind = service.map_or(Kind::Device, |r| r.kind);
        if check_capability(m, kind).is_err() {
            return Ok(());
        }
        let source = &self.members[src].peer;
        let target = &m.peer;
        let ingress = self.wireguard.get(src);
        let router_access = rule.target.router_access();
        if router_access.is_some() && (ingress.is_some() || m.os != "linux") {
            return Ok(());
        }
        let gateway = ingress.map(|(id, _)| &self.members[&(id.clone(), src.1.clone())].peer);
        let local = gateway.is_some_and(|g| g.device == dst.0);
        if local && rule.via.as_ref().is_some_and(|v| v.required) {
            return Ok(());
        }
        let generation = &self.generations[&rule.id];
        let generation = match kind {
            _ if ingress.is_some() => digest(serde_json::to_vec(&(
                generation,
                ingress,
                gateway.map(|g| g.binding),
                &source.membership,
                &target.membership,
                target.binding,
            ))?),
            Kind::Device => digest(serde_json::to_vec(&(
                generation,
                &source.membership,
                source.binding,
                &target.membership,
                target.binding,
            ))?),
            _ => generation.clone(),
        };
        if router_access.is_some() {
            out.router_rules.insert(generation.clone(), rule.id.clone());
        }
        let end = [end, self.members[src].expires, m.expires]
            .into_iter()
            .flatten()
            .min();
        let limit = Limit {
            grade: rule.grade,
            seconds: rule
                .lease_seconds
                .unwrap_or(rule.grade.lifetime())
                .min(self.max_lease_secs),
            grace: rule.grace_seconds,
            end,
        };
        let (resource, name, mut names, mapped) = match service {
            Some(r) => (r.id.clone(), r.name.clone(), r.names.clone(), r.mapped),
            None => {
                let id = format!("device:{}:{}", target.network, target.device);
                match &rule.target {
                    RuleTarget::Device {
                        device_id,
                        name,
                        names,
                        mapped,
                        ..
                    } if device_id == &target.device => (
                        id,
                        name.as_ref().unwrap_or(&m.name).clone(),
                        names.clone(),
                        *mapped,
                    ),
                    _ => (id, m.name.clone(), Vec::new(), None),
                }
            }
        };
        let range = mapped.unwrap_or_else(|| IpNet::from(IpAddr::V4(target.address)));
        let destination = match rule.host {
            Some(addr) => IpNet::from(crate::mapping::translate(addr, range).unwrap()),
            None => range,
        };
        if ingress.is_some() && destination.addr().is_ipv6() {
            return Ok(());
        }
        let mut via = Vec::new();
        for v in paths {
            if local {
                break;
            }
            let network = match rule.via {
                Some(_) => &rule.network,
                None => &src.1,
            };
            let hops: Vec<_> = v
                .hops
                .iter()
                .filter_map(|hop| self.members.get(&(hop.clone(), network.clone())))
                .filter(|m| {
                    m.tags.contains("relay")
                        && gateway.is_none_or(|g| g.device != m.peer.device)
                        && m.peer.device != src.0
                        && m.peer.device != dst.0
                        && out
                            .views
                            .contains_key(&(m.peer.device.clone(), m.peer.network.clone()))
                })
                .map(|m| &m.peer)
                .collect();
            if hops.len() == v.hops.len() {
                let route = digest(serde_json::to_vec(&(
                    ingress.map_or(&self.generations[&rule.id], |_| &generation),
                    &source.membership,
                    source.binding,
                    &target.membership,
                    target.binding,
                    hops.iter()
                        .map(|p| (&p.membership, p.binding))
                        .collect::<Vec<_>>(),
                ))?);
                for (idx, h) in hops.iter().enumerate() {
                    let key = (h.device.clone(), h.network.clone());
                    let bandwidth = self.members[&key].bandwidth;
                    out.views.get_mut(&key).unwrap().transit.push(Transit {
                        route: route.clone(),
                        previous: idx
                            .checked_sub(1)
                            .map_or(gateway.unwrap_or(source), |i| hops[i])
                            .clone(),
                        next: hops.get(idx + 1).copied().unwrap_or(target).clone(),
                        limit: limit.clone(),
                        bytes_per_second: [bandwidth.rx_bps, bandwidth.tx_bps]
                            .into_iter()
                            .flatten()
                            .fold(v.bytes_per_second, u64::min),
                        quota_bytes: v.quota_bytes,
                    });
                }
                via.push((route, hops, v.required));
            }
            if v.required && via.is_empty() {
                return Ok(());
            }
        }
        let grant = |peer: &Peer, from_source: bool| {
            let mut paths = via
                .iter()
                .enumerate()
                .map(|(index, (route, hops, required))| RelayPath {
                    name: (from_source && index > 0).then(|| {
                        self.members[&(hops[0].device.clone(), hops[0].network.clone())]
                            .name
                            .clone()
                    }),
                    route: route.clone(),
                    adjacent: match from_source {
                        true => hops[0].clone(),
                        false => (*hops.last().unwrap()).clone(),
                    },
                    required: *required,
                });
            Grant {
                generation: generation.clone(),
                resource: resource.clone(),
                kind,
                destination,
                excluded: BTreeSet::new(),
                services: rule.services.clone(),
                peer: peer.clone(),
                path: paths.next(),
                candidates: paths.collect(),
                limit: limit.clone(),
            }
        };
        if kind == Kind::Device {
            names.push(format!("{}.{}.mesh", target.device, target.network));
        }
        let alias = match kind {
            Kind::Device => Some(destination.addr()),
            Kind::Subnet => {
                let r = service.unwrap();
                crate::mapping::translate(r.alias_host.unwrap_or(r.backend.unwrap().addr()), range)
                    .filter(|addr| destination.contains(addr))
            }
            _ => None,
        };
        if kind == Kind::Subnet && alias.is_none() {
            names.clear();
        }
        let outgoing = out.views.get_mut(src).unwrap();
        if kind == Kind::Device {
            outgoing.internal.insert(range);
        }
        let include_gateway = rule.target.includes_gateway()
            && ingress.is_none()
            && src.1 == dst.1
            && m.os == "linux";
        outgoing.outgoing.push(Outbound {
            grant: grant(target, true),
            name,
            same_owner: kind == Kind::Device
                && m.owner.is_some()
                && self.members[src].owner == m.owner,
            relay_name: via.first().map(|(_, hops, _)| {
                self.members[&(hops[0].device.clone(), hops[0].network.clone())]
                    .name
                    .clone()
            }),
            names,
            alias,
            dns_priority: service
                .filter(|r| r.kind == Kind::Dns)
                .map(|r| r.dns_priority),
            dns_subnets: BTreeSet::new(),
            include_gateway,
            // Gateway access has exactly one executor. Keep its ordered
            // path instead of hashing across overlapping authorizations.
            balance: service
                .filter(|r| r.kind == Kind::Subnet && !include_gateway)
                .map_or(Balance::Primary, |r| r.balance),
            mandatory: service.is_some_and(|r| r.mandatory),
        });
        out.views.get_mut(dst).unwrap().incoming.push(Inbound {
            grant: grant(source, false),
            backend: service.and_then(|r| r.backend),
            router_access,
            lan_gateway: service.is_some_and(|r| {
                r.kind == Kind::Subnet && r.executors.len() == 1 && r.mapped == r.backend
            }),
            include_gateway,
            dns_mappings: Vec::new(),
            zones: service
                .filter(|r| r.kind == Kind::Dns)
                .map(|r| r.names.clone())
                .unwrap_or_default(),
        });
        for &service in &rule.services {
            let access = Access {
                source: src.0.clone(),
                network: src.1.clone(),
                resource: resource.clone(),
                service,
                destination,
            };
            out.reasons
                .entry(access)
                .or_default()
                .insert(rule.id.clone(), end);
        }
        Ok(())
    }
}
