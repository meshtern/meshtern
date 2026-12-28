use crate::{client::Profile, wire::control_client::ControlClient};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    process::Command,
    sync::Arc,
};
use tonic::transport::Channel;
use tun_rs::AsyncDevice;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub const MARK: u32 = 0x4d54;

#[derive(Default, Debug, PartialEq, Eq)]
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
    pub(super) name: String,
    #[cfg(windows)]
    index: u32,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    tables: BTreeSet<bool>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    neighbors: BTreeSet<IpNet>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    guard_check: std::time::Instant,
    pub(super) applied: Desired,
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
                protected: Self::installed_guards(name)?,
                ..Desired::default()
            }
        };
        #[cfg(windows)]
        let applied = Desired {
            protected: super::windows::restore(name)?,
            ..Desired::default()
        };
        Ok(Self {
            dev: tokio::sync::watch::Sender::new(Some(dev)),
            vpn_network: None,
            name: name.into(),
            #[cfg(windows)]
            index: super::windows::interface_index(name)?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            tables: BTreeSet::new(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            neighbors: BTreeSet::new(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            guard_check: std::time::Instant::now(),
            applied,
        })
    }

    #[cfg(unix)]
    pub(super) fn vpn_service(network: PhysicalNetwork) -> Self {
        Self {
            dev: tokio::sync::watch::Sender::new(None),
            vpn_network: Some(network),
            name: "VpnService".into(),
            tables: BTreeSet::new(),
            neighbors: BTreeSet::new(),
            guard_check: std::time::Instant::now(),
            applied: Desired::default(),
        }
    }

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
        if let Some(network) = &self.vpn_network {
            return Ok(network.subnets.clone());
        }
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

    pub fn apply(&mut self, desired: Desired) -> Result<()> {
        if self.vpn_network.is_some() {
            self.applied = desired;
            return Ok(());
        }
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
            && Self::installed_guards(&self.name)? != self.applied.protected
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
impl Interface {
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
            &self.name,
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
            for lan in self.local_subnets()? {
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
            if managed.clone().any(|r| r["dev"] == self.name) {
                let mut cmd = self.ip(v6);
                cmd.args([
                    "route", "flush", "table", "53191", "dev", &self.name, "proto", "186",
                ]);
                run(cmd)?;
            }
            if !managed.any(|r| r["dev"] != self.name) {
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
            &self.name,
            "src",
            &addr.to_string(),
        ]);
        run(cmd)
    }

    // Replace all affected prefixes in one transaction, independently of the tunnel lifetime.
    fn protect(&self, ranges: &BTreeSet<IpNet>) -> Result<()> {
        use std::{io::Write, process::Stdio};
        let table = format!("meshtern_{}", self.name);
        let mut batch = format!("add table inet {table}\ndelete table inet {table}\n");
        if !ranges.is_empty() {
            batch.push_str(&format!(
                r#"table inet {table} {{
    chain output {{
        type filter hook output priority filter; policy accept;
        meta mark {MARK} accept
        oifname {{ "lo", "{}" }} accept
"#,
                self.name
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
impl Drop for Interface {
    fn drop(&mut self) {
        if self.vpn_network.is_some() {
            return;
        }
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
impl Interface {
    fn address(&self, addr: IpAddr, add: bool) -> Result<()> {
        let device = self.dev.borrow();
        let dev = device.as_ref().context("Missing Wintun adapter")?;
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
            &self.name,
            "store=active",
        ]);
        run(cmd)
    }

    fn protect(&self, ranges: &BTreeSet<IpNet>) -> Result<()> {
        super::windows::apply(&self.name, ranges)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Uplink {
    addr: SocketAddr,
    #[cfg(unix)]
    vpn_service: bool,
    #[cfg(windows)]
    index: u32,
}

impl Uplink {
    pub fn new(addr: SocketAddr, _tun: &Interface) -> Result<Self> {
        Ok(Self {
            addr,
            #[cfg(unix)]
            vpn_service: _tun.vpn_network.is_some(),
            #[cfg(windows)]
            index: super::windows::physical_interface(addr, _tun.index)?,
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
        super::windows::pin(socket, self.index, v6)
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
