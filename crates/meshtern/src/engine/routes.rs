use crate::{client::Profile, wire::control_client::ControlClient};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    process::Command,
    sync::Arc,
};
use tokio::sync::watch;
use tonic::transport::Channel;
use tun_rs::AsyncDevice;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub const MARK: u32 = 0x4d54;

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Desired {
    pub addresses: BTreeSet<IpAddr>,
    pub routes: BTreeMap<IpNet, IpAddr>,
    pub protected: BTreeSet<IpNet>,
}

impl Desired {
    // Windows routes choose the Wintun interface, not a source address on it.
    pub fn windows_source(&self, src: IpAddr, dst: IpAddr) -> Option<IpAddr> {
        if !self.addresses.contains(&src) {
            return None;
        }
        self.routes
            .iter()
            .filter(|(net, _)| net.contains(&dst))
            .max_by_key(|(net, _)| net.prefix_len())
            .map(|(_, source)| *source)
    }
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalNetwork {
    pub subnets: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
}

pub struct Interface {
    pub dev: tokio::sync::watch::Sender<Option<Arc<AsyncDevice>>>,
    pub(super) vpn_network: Option<PhysicalNetwork>,
    pub(super) adapter: Adapter,
    vpn_applied: Arc<Desired>,
    worker: Option<RouteWorker>,
}

#[derive(Clone)]
pub(super) struct Adapter {
    pub(super) name: String,
    #[cfg(windows)]
    index: u32,
}

struct SystemRoutes {
    adapter: Adapter,
    #[cfg(windows)]
    dev: Arc<AsyncDevice>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    tables: BTreeSet<bool>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    neighbors: BTreeSet<IpNet>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    guard_check: std::time::Instant,
    applied: Desired,
}

struct Report {
    version: u64,
    applied: Arc<Desired>,
    error: Option<String>,
}

struct RouteWorker {
    handle: tokio::task::JoinHandle<()>,
    requests: watch::Sender<(u64, Arc<Desired>)>,
    reports: watch::Receiver<Report>,
    submitted: std::time::Instant,
}

impl RouteWorker {
    fn start(
        initial: Desired,
        mut apply: impl FnMut(Desired) -> (Desired, Result<()>) + Send + 'static,
    ) -> Self {
        let (requests, mut pending) = watch::channel((0, Arc::new(initial.clone())));
        let (finished, reports) = watch::channel(Report {
            version: 0,
            applied: Arc::new(initial),
            error: None,
        });
        // One owner serializes guard-before-route ordering and releases policy tables on shutdown.
        let handle = tokio::task::spawn_blocking(move || {
            while futures::executor::block_on(pending.changed()).is_ok() {
                let (version, desired) = pending.borrow_and_update().clone();
                let (applied, result) = apply((*desired).clone());
                finished.send_replace(Report {
                    version,
                    applied: Arc::new(applied),
                    error: result.err().map(|e| format!("{e:#}")),
                });
            }
        });
        Self {
            handle,
            requests,
            reports,
            submitted: std::time::Instant::now(),
        }
    }

    async fn shutdown(self) -> Result<()> {
        drop(self.requests);
        self.handle.await.context("Route worker stopped")
    }

    fn submit(&mut self, desired: Desired) -> Result<()> {
        if self.submitted.elapsed().as_secs() < 1 && *self.requests.borrow().1 == desired {
            ensure!(!self.requests.is_closed(), "Route worker stopped");
            return Ok(());
        }
        let version = self.requests.borrow().0 + 1;
        self.requests
            .send((version, Arc::new(desired)))
            .map_err(|_| anyhow::anyhow!("Route worker stopped"))?;
        self.submitted = std::time::Instant::now();
        Ok(())
    }

    fn completion(&self) -> (u64, watch::Receiver<Report>) {
        (self.requests.borrow().0, self.reports.clone())
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn route_worker_coalesces_while_blocked_and_reports_failure_and_recovery() -> Result<()> {
    use std::time::Duration;
    use tokio::{sync::mpsc, time::timeout};

    let (started, mut received) = mpsc::unbounded_channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let mut tun = Interface::vpn_service(Default::default());
    tun.vpn_network = None;
    tun.worker = Some(RouteWorker::start(Desired::default(), move |desired| {
        started.send(desired.clone()).unwrap();
        if desired.protected.is_empty() {
            return (desired, Ok(()));
        }
        blocked.recv_timeout(Duration::from_secs(2)).unwrap();
        (Desired::default(), Err(anyhow::anyhow!("guard failed")))
    }));
    let mut guarded = Desired::default();
    guarded.protected.insert("0.0.0.0/0".parse()?);
    tun.apply(guarded.clone())?;
    let wait = Duration::from_secs(2);
    assert_eq!(timeout(wait, received.recv()).await?, Some(guarded.clone()));
    assert!(tun.applied().protected.is_empty());
    assert_eq!(tun.desired_guards(), guarded.protected);
    release.send(())?;
    assert!(timeout(wait, tun.completion()).await?.is_err());
    assert!(tun.refresh().is_err());

    guarded.protected.insert("::/0".parse()?);
    tun.apply(guarded.clone())?;
    assert_eq!(timeout(wait, received.recv()).await?, Some(guarded));
    let mut desired = Desired::default();
    desired.addresses.insert("10.0.0.1".parse()?);
    tun.apply(desired.clone())?;
    desired.addresses.insert("10.0.0.2".parse()?);
    tun.apply(desired.clone())?;
    let completion = tun.completion();
    release.send(())?;
    assert_eq!(timeout(wait, received.recv()).await?, Some(desired.clone()));
    timeout(wait, completion).await??;
    assert_eq!(*tun.applied(), desired);
    tun.shutdown().await?;
    Ok(())
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn completion_exposes_routes_immediately_and_shutdown_releases_them() -> Result<()> {
    let mut tun = Interface::vpn_service(Default::default());
    let owner = Arc::new(());
    let released = Arc::downgrade(&owner);
    tun.worker = Some(RouteWorker::start(Desired::default(), move |desired| {
        let _keep_alive = &owner;
        (desired, Ok(()))
    }));
    let mut desired = Desired::default();
    desired.addresses.insert("10.0.0.1".parse()?);
    desired.protected.insert("192.0.2.1/32".parse()?);
    tun.apply(desired.clone())?;
    tun.completion().await?;
    assert_eq!(*tun.applied(), desired);
    tun.shutdown().await?;
    assert!(released.upgrade().is_none());
    Ok(())
}

impl Interface {
    pub fn new(name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty()
                && name.len() <= 15
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "Invalid interface name"
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        ensure!(
            !std::path::Path::new("/sys/class/net").join(name).exists(),
            "Interface already exists"
        );
        #[cfg(not(target_os = "android"))]
        let builder = tun_rs::DeviceBuilder::new().name(name).mtu(1280);
        #[cfg(windows)]
        let builder = builder.wintun_file(
            std::env::current_exe()?
                .parent()
                .unwrap()
                .join("wintun.dll")
                .to_string_lossy()
                .to_string(),
        );
        #[cfg(not(target_os = "android"))]
        let dev = Arc::new(
            builder
                .build_async()
                .context("Create the managed TUN interface")?,
        );
        #[cfg(target_os = "android")]
        let dev = {
            use std::os::fd::{AsRawFd, IntoRawFd};

            let tun = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tun")
                .context("Open the Android TUN device")?;
            // ifreq contains only C scalars and a union. Zero-fill the unused name bytes.
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            for (dest, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
                *dest = byte as libc::c_char;
            }
            request.ifr_ifru.ifru_flags =
                (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
            // The kernel fills this live ifreq, then tun-rs takes sole ownership of the TUN fd.
            if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Create the managed TUN interface");
            }
            Arc::new(unsafe { AsyncDevice::from_fd(tun.into_raw_fd())? })
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let applied = {
            let mut link = Command::new("ip");
            link.args(["link", "set", "dev", name, "txqueuelen", "2048"]);
            #[cfg(target_os = "android")]
            link.args(["mtu", "1280", "up"]);
            run(link)?;
            Desired {
                protected: SystemRoutes::installed_guards(name)?,
                ..Desired::default()
            }
        };
        #[cfg(windows)]
        let applied = Desired {
            protected: super::windows::restore(name)?,
            ..Desired::default()
        };
        let adapter = Adapter {
            name: name.into(),
            #[cfg(windows)]
            index: super::windows::interface_index(name)?,
        };
        let mut system = SystemRoutes {
            adapter: adapter.clone(),
            #[cfg(windows)]
            dev: dev.clone(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            tables: BTreeSet::new(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            neighbors: BTreeSet::new(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            guard_check: std::time::Instant::now(),
            applied: applied.clone(),
        };
        let worker = RouteWorker::start(applied, move |desired| {
            let result = system.apply(desired);
            (system.applied.clone(), result)
        });
        Ok(Self {
            dev: watch::Sender::new(Some(dev)),
            vpn_network: None,
            adapter,
            worker: Some(worker),
            vpn_applied: Arc::default(),
        })
    }

    #[cfg(unix)]
    pub(super) fn vpn_service(network: PhysicalNetwork) -> Self {
        Self {
            dev: tokio::sync::watch::Sender::new(None),
            vpn_network: Some(network),
            adapter: Adapter {
                name: "VpnService".into(),
            },
            worker: None,
            vpn_applied: Arc::default(),
        }
    }

    pub fn local_subnets(&self) -> Result<Vec<IpNet>> {
        match &self.vpn_network {
            Some(network) => Ok(network.subnets.clone()),
            None => self.adapter.local_subnets(),
        }
    }

    pub(super) fn desired_guards(&self) -> BTreeSet<IpNet> {
        match &self.worker {
            Some(worker) => worker.requests.borrow().1.protected.clone(),
            None => self.vpn_applied.protected.clone(),
        }
    }

    pub(super) fn applied(&self) -> Arc<Desired> {
        match &self.worker {
            Some(worker) => worker.reports.borrow().applied.clone(),
            None => self.vpn_applied.clone(),
        }
    }

    pub(super) fn shutdown(&mut self) -> impl Future<Output = Result<()>> + use<> {
        let worker = self.worker.take();
        async move {
            if let Some(worker) = worker {
                worker.shutdown().await?;
            }
            Ok(())
        }
    }

    pub fn apply(&mut self, desired: Desired) -> Result<()> {
        if let Some(worker) = &mut self.worker {
            return worker.submit(desired);
        }
        self.vpn_applied = Arc::new(desired);
        Ok(())
    }

    pub(super) fn refresh(&self) -> Result<()> {
        let Some(worker) = &self.worker else {
            return Ok(());
        };
        worker
            .reports
            .has_changed()
            .context("Route worker stopped")?;
        if let Some(error) = &worker.reports.borrow().error {
            anyhow::bail!("{error}");
        }
        Ok(())
    }

    pub(super) fn completion(&self) -> impl Future<Output = Result<()>> + use<> {
        let pending = self.worker.as_ref().map(RouteWorker::completion);
        async move {
            if let Some((version, mut reports)) = pending {
                let report = reports
                    .wait_for(|r| r.version >= version)
                    .await
                    .context("Route worker stopped")?;
                if let Some(error) = &report.error {
                    anyhow::bail!("{error}");
                }
            }
            Ok(())
        }
    }
}

impl Adapter {
    pub(super) fn physical_interfaces(
        &self,
    ) -> Result<impl Iterator<Item = getifaddrs::Interface> + '_> {
        use getifaddrs::{InterfaceFlags, getifaddrs};
        Ok(getifaddrs()?.filter(|interface| {
            #[cfg(windows)]
            let own = interface.index == Some(self.index);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let own = interface.name == self.name;
            !own && interface.flags.contains(InterfaceFlags::UP)
                && !interface.flags.contains(InterfaceFlags::LOOPBACK)
        }))
    }

    pub fn local_subnets(&self) -> Result<Vec<IpNet>> {
        let mut ranges = Vec::new();
        for interface in self.physical_interfaces()? {
            if let (Some(ip), Some(mask)) =
                (interface.address.ip_addr(), interface.address.netmask())
            {
                ranges.push(IpNet::with_netmask(ip, mask)?);
            }
        }
        Ok(ranges)
    }
}

impl SystemRoutes {
    fn apply(&mut self, desired: Desired) -> Result<()> {
        #[cfg(windows)]
        let desired = {
            let mut routes = desired.routes;
            for default in ["0.0.0.0/0", "::/0"] {
                let prefix: IpNet = default.parse()?;
                if let Some(source) = routes.remove(&prefix) {
                    for half in prefix.subnets(1)? {
                        routes.entry(half).or_insert(source);
                    }
                }
            }
            Desired { routes, ..desired }
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !self.applied.protected.is_empty()
            && self.guard_check.elapsed().as_secs() >= 1
            && Self::installed_guards(&self.adapter.name)? != self.applied.protected
        {
            self.protect(&self.applied.protected)?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.release_unused_tables()?;
        let protected = self
            .applied
            .protected
            .union(&desired.protected)
            .copied()
            .collect();
        if self.applied.protected != protected {
            self.protect(&protected)?;
            self.applied.protected = protected;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.applied.routes != desired.routes || self.guard_check.elapsed().as_secs() >= 1 {
            self.sync_neighbors(&desired.routes)?;
            self.guard_check = std::time::Instant::now();
        }
        if self.applied == desired {
            return Ok(());
        }
        for &addr in &desired.addresses {
            if self.applied.addresses.contains(&addr) {
                continue;
            }
            self.address(addr, true)?;
            self.applied.addresses.insert(addr);
        }
        let obsolete = self
            .applied
            .routes
            .iter()
            .filter(|(net, source)| desired.routes.get(net) != Some(*source))
            .map(|(&net, &source)| (net, source))
            .collect::<Vec<_>>();
        for (net, source) in obsolete {
            self.route(net, source, false)?;
            self.applied.routes.remove(&net);
        }
        for (&net, &source) in &desired.routes {
            if self.applied.routes.contains_key(&net) {
                continue;
            }
            self.route(net, source, true)?;
            self.applied.routes.insert(net, source);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.release_unused_tables()?;
        if self.applied.protected != desired.protected {
            self.protect(&desired.protected)?;
            self.applied.protected = desired.protected;
        }
        let removed = self
            .applied
            .addresses
            .difference(&desired.addresses)
            .copied()
            .collect::<Vec<_>>();
        for addr in removed {
            self.address(addr, false)?;
            self.applied.addresses.remove(&addr);
        }
        Ok(())
    }
}

fn run(mut command: Command) -> Result<()> {
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "Route operation failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl SystemRoutes {
    fn installed_guards(name: &str) -> Result<BTreeSet<IpNet>> {
        let output = Command::new("nft")
            .args(["-j", "list", "tables"])
            .output()
            .context("Start nft to inspect exit guards")?;
        ensure!(
            output.status.success(),
            "Cannot enumerate network filter tables"
        );
        let meta: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let table = format!("meshtern_{name}");
        if !meta["nftables"]
            .as_array()
            .context("Missing nftables list")?
            .iter()
            .any(|v| v["table"]["family"] == "inet" && v["table"]["name"] == table)
        {
            return Ok(BTreeSet::new());
        }
        let output = Command::new("nft")
            .args(["-j", "list", "table", "inet", &table])
            .output()?;
        ensure!(
            output.status.success(),
            "Cannot inspect managed exit filter"
        );
        let meta: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let mut result = BTreeSet::new();
        for item in meta["nftables"]
            .as_array()
            .context("Missing nftables rules")?
        {
            if let Some(net) = item["rule"]["comment"]
                .as_str()
                .and_then(|v| v.strip_prefix("MeshTern "))
            {
                result.insert(net.parse()?);
            }
        }
        ensure!(
            !result.is_empty(),
            "Network filter table {table} is already in use"
        );
        Ok(result)
    }

    fn ip(&self, ipv6: bool) -> Command {
        let mut cmd = Command::new("ip");
        cmd.arg(match ipv6 {
            true => "-6",
            false => "-4",
        });
        cmd
    }

    fn address(&self, addr: IpAddr, add: bool) -> Result<()> {
        let mut cmd = self.ip(addr.is_ipv6());
        cmd.args([
            "addr",
            match add {
                true => "add",
                false => "del",
            },
            &IpNet::from(addr).to_string(),
            "dev",
            &self.adapter.name,
        ]);
        if add && addr.is_ipv6() {
            cmd.arg("nodad");
        }
        run(cmd)
    }

    // With arp_filter=1 Linux checks the reverse route from the physical IP.
    // Keep that lookup on-link. Exit guards still block unmarked physical traffic.
    fn sync_neighbors(&mut self, routes: &BTreeMap<IpNet, IpAddr>) -> Result<()> {
        let mut needed = BTreeSet::new();
        if routes
            .keys()
            .any(|net| net.addr().is_ipv4() && net.prefix_len() < 32)
        {
            for lan in self.adapter.local_subnets()? {
                if lan.addr().is_ipv4()
                    && lan.prefix_len() < 32
                    && routes.keys().any(|net| net.contains(&lan))
                {
                    needed.insert(lan);
                }
            }
        }
        let changes = self
            .neighbors
            .symmetric_difference(&needed)
            .copied()
            .collect::<Vec<_>>();
        for lan in changes {
            let add = needed.contains(&lan);
            let mut cmd = self.ip(false);
            cmd.args([
                "rule",
                match add {
                    true => "add",
                    false => "del",
                },
                "pref",
                "12431",
                "from",
                &lan.addr().to_string(),
                "to",
                &lan.trunc().to_string(),
                "lookup",
                "main",
                "protocol",
                "242",
            ]);
            run(cmd)?;
            if add {
                self.neighbors.insert(lan);
                continue;
            }
            self.neighbors.remove(&lan);
        }
        Ok(())
    }

    // The routing policy is shared by all agents in this network namespace.
    fn lock_tables() -> Result<std::fs::File> {
        let namespace = std::fs::File::open("/proc/self/ns/net")?;
        namespace.lock()?;
        Ok(namespace)
    }

    fn table(&self, v6: bool) -> Result<()> {
        let rules = self
            .ip(v6)
            .args(["rule", "show", "pref", "12432"])
            .output()?;
        ensure!(
            rules.status.success(),
            "Cannot inspect policy routing rules"
        );
        let current = String::from_utf8(rules.stdout)?;
        if !current.is_empty() {
            ensure!(
                current.contains("not ")
                    && current.contains("fwmark 0x4d54")
                    && current.contains("lookup 53191"),
                "Routing policy priority 12432 is in use"
            );
            return Ok(());
        }
        let mut command = self.ip(v6);
        command.args([
            "rule", "add", "pref", "12432", "not", "fwmark", "0x4d54", "table", "53191",
        ]);
        run(command)
    }

    fn release_unused_tables(&mut self) -> Result<()> {
        for v6 in [false, true] {
            if !self.tables.contains(&v6)
                || self.applied.routes.keys().any(|n| n.addr().is_ipv6() == v6)
            {
                continue;
            }
            let _lock = Self::lock_tables()?;
            let routes = self
                .ip(v6)
                .args(["-j", "route", "show", "table", "all"])
                .output()?;
            ensure!(routes.status.success(), "Cannot inspect policy routes");
            let routes: Vec<serde_json::Value> = serde_json::from_slice(&routes.stdout)?;
            let mut managed = routes
                .iter()
                .filter(|r| r["table"] == "53191" || r["table"] == 53191);
            if managed.clone().any(|r| r["dev"] == self.adapter.name) {
                let mut cmd = self.ip(v6);
                cmd.args([
                    "route",
                    "flush",
                    "table",
                    "53191",
                    "dev",
                    &self.adapter.name,
                    "proto",
                    "186",
                ]);
                run(cmd)?;
            }
            if !managed.any(|r| r["dev"] != self.adapter.name) {
                let mut cmd = self.ip(v6);
                cmd.args([
                    "rule", "del", "pref", "12432", "not", "fwmark", "0x4d54", "table", "53191",
                ]);
                run(cmd)?;
            }
            self.tables.remove(&v6);
        }
        Ok(())
    }

    fn route(&mut self, net: IpNet, addr: IpAddr, add: bool) -> Result<()> {
        let v6 = net.addr().is_ipv6();
        let _lock = Self::lock_tables()?;
        if add && !self.tables.contains(&v6) {
            self.table(v6)?;
            self.tables.insert(v6);
        }
        let mut cmd = self.ip(v6);
        cmd.args([
            "route",
            match add {
                true => "add",
                false => "del",
            },
            &net.to_string(),
            "table",
            "53191",
            "proto",
            "186",
            "metric",
            "50",
            "dev",
            &self.adapter.name,
            "src",
            &addr.to_string(),
        ]);
        run(cmd)
    }

    // Replace all affected prefixes in one transaction, independently of the tunnel lifetime.
    fn protect(&self, ranges: &BTreeSet<IpNet>) -> Result<()> {
        use std::{io::Write, process::Stdio};
        let table = format!("meshtern_{}", self.adapter.name);
        let mut batch = format!("add table inet {table}\ndelete table inet {table}\n");
        if !ranges.is_empty() {
            batch.push_str(&format!(
                r#"table inet {table} {{
    chain output {{
        type filter hook output priority filter; policy accept;
        meta mark {MARK} accept
        oifname {{ "lo", "{}" }} accept
"#,
                self.adapter.name
            ));
            for net in ranges {
                let family = match net {
                    IpNet::V4(_) => "ip",
                    IpNet::V6(_) => "ip6",
                };
                batch.push_str(&format!(
                    "        {family} daddr {net} drop comment \"MeshTern {net}\"\n"
                ));
            }
            batch.push_str("    }\n}\n");
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(batch.as_bytes())?;
        let result = child.wait_with_output()?;
        ensure!(
            result.status.success(),
            "Cannot apply exit guards: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        );
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for SystemRoutes {
    fn drop(&mut self) {
        self.applied.routes.clear();
        if let Err(error) = self.release_unused_tables() {
            eprintln!("Cannot release routing policy: {error:#}");
        }
        if let Err(error) = self.sync_neighbors(&BTreeMap::new()) {
            eprintln!("Cannot remove neighbor rules: {error:#}");
        }
    }
}

#[cfg(windows)]
impl SystemRoutes {
    fn address(&self, addr: IpAddr, add: bool) -> Result<()> {
        let dev = &self.dev;
        if !add {
            return Ok(dev.remove_address(addr)?);
        }
        match addr {
            IpAddr::V4(ip) => dev.add_address_v4(ip, 32)?,
            IpAddr::V6(ip) => dev.add_address_v6(ip, 128)?,
        }
        Ok(())
    }

    fn route(&self, net: IpNet, _addr: IpAddr, add: bool) -> Result<()> {
        use std::os::windows::process::CommandExt;
        let family = match net.addr().is_ipv4() {
            true => "ipv4",
            false => "ipv6",
        };
        let mut cmd = Command::new("netsh.exe");
        cmd.creation_flags(0x08000000).args([
            "interface",
            family,
            match add {
                true => "add",
                false => "delete",
            },
            "route",
            &net.to_string(),
            &self.adapter.name,
            "store=active",
        ]);
        run(cmd)
    }

    fn protect(&self, ranges: &BTreeSet<IpNet>) -> Result<()> {
        super::windows::apply(&self.adapter.name, ranges)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Uplink {
    addr: SocketAddr,
    #[cfg(unix)]
    vpn_service: bool,
    #[cfg(windows)]
    index: u32,
    #[cfg(windows)]
    other_index: u32,
}

impl Uplink {
    pub(super) async fn local_endpoint(self, listen: SocketAddr) -> std::io::Result<SocketAddr> {
        if !listen.ip().is_unspecified() {
            return Ok(listen);
        }
        let bind = match self.addr {
            SocketAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        let probe = tokio::net::UdpSocket::bind(SocketAddr::new(bind, 0)).await?;
        #[cfg(windows)]
        crate::client::configure_udp(&probe)?;
        self.pin(&probe, self.addr.is_ipv6())?;
        probe.connect(self.addr).await?;
        Ok(SocketAddr::new(probe.local_addr()?.ip(), listen.port()))
    }

    pub fn new(addr: SocketAddr, _tun: &Interface) -> Result<Self> {
        Ok(Self {
            addr,
            #[cfg(unix)]
            vpn_service: _tun.vpn_network.is_some(),
            #[cfg(windows)]
            index: super::windows::physical_interface(addr, _tun.adapter.index)?,
            #[cfg(windows)]
            other_index: super::windows::default_interface(!addr.is_ipv6(), _tun.adapter.index)
                .unwrap_or_default(),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn pin(self, socket: &impl std::os::fd::AsFd, _v6: bool) -> std::io::Result<()> {
        // VpnService excludes the application UID, including every engine socket.
        if self.vpn_service {
            return Ok(());
        }
        socket2::SockRef::from(socket).set_mark(MARK)
    }

    #[cfg(windows)]
    pub fn pin(
        self,
        socket: &impl std::os::windows::io::AsRawSocket,
        v6: bool,
    ) -> std::io::Result<()> {
        let index = match v6 == self.addr.is_ipv6() {
            true => self.index,
            false => self.other_index,
        };
        super::windows::pin(socket, index, v6)
    }

    #[cfg(windows)]
    pub(super) fn pin_other_family(
        self,
        socket: &impl std::os::windows::io::AsRawSocket,
    ) -> std::io::Result<()> {
        // Index zero releases the previous pin when this family loses its default route.
        self.pin(socket, !self.addr.is_ipv6())
    }
}

pub async fn channel(p: &Profile, uplink: Option<Uplink>) -> Result<ControlClient<Channel>> {
    let Some(uplink) = uplink else {
        return p.channel().await;
    };
    let addr = uplink.addr;
    let transport = p
        .endpoint()?
        .connect_with_connector(tower::service_fn(move |_| async move {
            let socket = match addr.is_ipv4() {
                true => tokio::net::TcpSocket::new_v4()?,
                false => tokio::net::TcpSocket::new_v6()?,
            };
            uplink.pin(&socket, addr.is_ipv6())?;
            let stream = socket.connect(addr).await?;
            stream.set_nodelay(true)?;
            std::io::Result::Ok(hyper_util::rt::TokioIo::new(stream))
        }))
        .await?;
    Ok(ControlClient::new(transport).max_decoding_message_size(16 * 1024 * 1024))
}
