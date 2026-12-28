use super::{
    Access, Assistant, Balance, BandwidthLimit, Compiled, DnsMapping, Grant, Inbound, Kind, Limit,
    Outbound, Peer, Policy, RelayPath, Resource, Restrictions, Rule, Target, Transit, Transport,
    Via, View, check_capability,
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
        for rule in self.rules.values() {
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
            let r = self
                .resources
                .get(&rule.resource)
                .ok_or(invalid("RESOURCE_IN_USE"))?;
            for (src, d) in &self.members {
                if !out.views.contains_key(src) || !rule.matches(d) {
                    continue;
                }
                if r.kind == Kind::Exit && r.executors.contains(&src.0) {
                    continue;
                }
                let source = out.views.get_mut(src).unwrap();
                if let Some(net) = r.mapped {
                    if r.kind != Kind::Exit {
                        source.internal.insert(net);
                    }
                    if r.mandatory {
                        source.enforced.insert(net);
                    }
                }
                for executor in &r.executors {
                    if &src.0 == executor {
                        continue;
                    }
                    let dst = (executor.clone(), r.network.clone());
                    if !out.views.contains_key(&dst) {
                        continue;
                    }
                    let path = rule.via.as_ref().or_else(|| {
                        relays
                            .get(rule.network.as_str())?
                            .values()
                            .find(|v| v.hops[0] != src.0 && v.hops[0] != dst.0)
                    });
                    self.grant(&mut out, rule, r, (src, &dst), end, path)?;
                }
            }
        }
        let mut reserved = self.reserved.clone();
        reserved.extend(
            self.resources
                .values()
                .filter(|r| r.kind != Kind::Exit)
                .flat_map(|r| r.mapped.into_iter().chain(r.backend)),
        );
        out.isolate_conflicts();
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
        Ok(out)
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

    fn grant(
        &self,
        out: &mut Compiled,
        rule: &Rule,
        r: &Resource,
        (src, dst): (&Target, &Target),
        end: Option<i64>,
        path: Option<&Via>,
    ) -> Result<()> {
        let m = &self.members[dst];
        if check_capability(m, r.kind).is_err() {
            return Ok(());
        }
        let source = &self.members[src].peer;
        let target = &m.peer;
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
        let mut via = None;
        if let Some(v) = path {
            let hops: Vec<_> = v
                .hops
                .iter()
                .filter_map(|hop| self.members.get(&(hop.clone(), rule.network.clone())))
                .filter(|m| {
                    m.tags.contains("relay")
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
                    &self.generations[&rule.id],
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
                        previous: idx.checked_sub(1).map_or(source, |i| hops[i]).clone(),
                        next: hops.get(idx + 1).copied().unwrap_or(target).clone(),
                        limit: limit.clone(),
                        bytes_per_second: [bandwidth.rx_bps, bandwidth.tx_bps]
                            .into_iter()
                            .flatten()
                            .fold(v.bytes_per_second, u64::min),
                        quota_bytes: v.quota_bytes,
                    });
                }
                via = Some((route, hops, v.required));
            }
            if v.required && via.is_none() {
                return Ok(());
            }
        }
        let range = r
            .mapped
            .unwrap_or_else(|| IpNet::from(IpAddr::V4(target.address)));
        let destination = match rule.host {
            Some(addr) => IpNet::from(crate::mapping::translate(addr, range).unwrap()),
            None => range,
        };
        let grant = |peer: &Peer, from_source: bool| {
            let path = via.as_ref().map(|(route, hops, required)| RelayPath {
                route: route.clone(),
                adjacent: match from_source {
                    true => hops[0].clone(),
                    false => (*hops.last().unwrap()).clone(),
                },
                required: *required,
            });
            Grant {
                generation: self.generations[&rule.id].clone(),
                resource: r.id.clone(),
                kind: r.kind,
                destination,
                excluded: BTreeSet::new(),
                services: rule.services.clone(),
                peer: peer.clone(),
                path,
                limit: limit.clone(),
            }
        };
        let mut names = r.names.clone();
        if r.kind == Kind::Device {
            names.push(format!("{}.{}.mesh", target.device, target.network));
        }
        let alias = match r.kind {
            Kind::Device => Some(destination.addr()),
            Kind::Subnet => {
                crate::mapping::translate(r.alias_host.unwrap_or(r.backend.unwrap().addr()), range)
                    .filter(|addr| destination.contains(addr))
            }
            _ => None,
        };
        if r.kind == Kind::Subnet && alias.is_none() {
            names.clear();
        }
        let outgoing = out.views.get_mut(src).unwrap();
        if r.kind == Kind::Device {
            outgoing.internal.insert(range);
        }
        outgoing.outgoing.push(Outbound {
            grant: grant(target, true),
            name: r.name.clone(),
            names,
            alias,
            dns_priority: (r.kind == Kind::Dns).then_some(r.dns_priority),
            dns_subnets: BTreeSet::new(),
            balance: match r.kind {
                Kind::Subnet => r.balance,
                _ => Balance::Primary,
            },
            mandatory: r.mandatory,
        });
        out.views.get_mut(dst).unwrap().incoming.push(Inbound {
            grant: grant(source, false),
            backend: r.backend,
            dns_mappings: Vec::new(),
            zones: match r.kind {
                Kind::Dns => r.names.clone(),
                _ => Vec::new(),
            },
        });
        for &service in &rule.services {
            let access = Access {
                source: src.0.clone(),
                network: src.1.clone(),
                resource: r.id.clone(),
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
