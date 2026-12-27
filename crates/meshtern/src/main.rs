use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, builder::BoolishValueParser};
use ipnet::IpNet;
#[cfg(feature = "engine")]
use meshtern::engine::{self, Action};
use meshtern::{
    api, auth,
    client::{Profile, Remote},
    control::{self, Center},
    identity::Issuer,
    store::{Store, id, write_file},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::net::TcpListener;

#[cfg(all(windows, feature = "engine"))]
mod windows;

#[derive(Parser)]
#[command(
    name = "meshtern",
    version,
    about = "MeshTern community control center and agent"
)]
struct Options {
    /// State directory. Keep control and device directories separate.
    #[arg(
        long,
        env = "MESHTERN_HOME",
        default_value = ".meshtern",
        global = true
    )]
    home: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Connection {
    /// Management URL (defaults to https://localhost:3001).
    #[arg(long, visible_alias = "url", env = "MESHTERN_URL")]
    server: Option<String>,
    #[arg(long, env = "MESHTERN_GRPC", default_value = "https://localhost:28444")]
    grpc: String,
    #[arg(long, env = "MESHTERN_CA")]
    ca: Option<PathBuf>,
}

impl Connection {
    fn server(&self, plain_http: bool) -> &str {
        match (self.server.as_deref(), plain_http) {
            (Some(server), _) => server.trim_end_matches('/'),
            (None, true) => "http://127.0.0.1:3000",
            (None, false) => "https://localhost:3001",
        }
    }

    fn load(self, home: &Path) -> Result<Remote> {
        let https = self.server(false).to_owned();
        let ca = fs::read_to_string(self.ca.unwrap_or_else(|| home.join("ca.pem")))
            .context("Supply the deployment CA using --ca")?;
        Ok(Remote {
            ca,
            https,
            grpc: self.grpc,
        })
    }
}

#[cfg(feature = "engine")]
#[derive(Args)]
struct Desktop {
    #[command(flatten)]
    connection: Connection,
    #[arg(long, env = "COMPUTERNAME", default_value = "workstation")]
    name: String,
    #[arg(long, default_value = "MeshTern")]
    tun: String,
    #[arg(long, default_value = "0.0.0.0:31000")]
    listen: SocketAddr,
    #[arg(long)]
    advertise: Option<SocketAddr>,
    /// User-readable IPC directory. Keep device profiles in the private service home.
    #[arg(long)]
    ipc: Option<PathBuf>,
    #[cfg(windows)]
    #[arg(long)]
    windows_service: bool,
}

#[cfg(feature = "engine")]
impl Desktop {
    async fn run(
        self,
        home: PathBuf,
        ready: impl FnOnce() -> Result<()>,
        stop: impl Future<Output = ()>,
    ) -> Result<()> {
        meshtern::store::directory(&home)?;
        let _guard = lock(&home)?;
        let config = engine::desktop::Config {
            remote: self.connection.load(&home)?,
            ipc: self.ipc.unwrap_or_else(|| home.join("ipc")),
            home,
            name: self.name,
            tun: self.tun,
            listen: self.listen,
            advertise: self.advertise,
        };
        engine::desktop::serve(config, ready, stop).await
    }
}

#[derive(Args)]
struct Account {
    #[arg(long, conflicts_with = "legacy_login")]
    tenant: Option<String>,
    login: String,
    // Previous releases accepted TENANT LOGIN as positional arguments.
    #[arg(hide = true)]
    legacy_login: Option<String>,
}

impl Account {
    fn into_parts(self) -> (Option<String>, String) {
        match self.legacy_login {
            Some(login) => (Some(self.login), login),
            None => (self.tenant, self.login),
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create a single-server deployment, CA, and local operator token.
    Init {
        #[arg(long, value_delimiter = ',', default_value = "localhost,127.0.0.1")]
        hosts: Vec<String>,
    },
    /// Start the management service and the mTLS device stream.
    Serve {
        /// Management address. Defaults to MESHTERN_BIND (127.0.0.1) and MESHTERN_PORT
        /// or MESHTERN_HTTPS_PORT (3001) / MESHTERN_HTTP_PORT (3000).
        #[arg(long, env = "MESHTERN_HTTPS")]
        https: Option<SocketAddr>,
        /// Serve HTTP behind a TLS reverse proxy. Device gRPC still requires mTLS.
        #[arg(
            long,
            env = "MESHTERN_PLAIN_HTTP",
            default_value_t = false,
            value_parser = BoolishValueParser::new()
        )]
        plain_http: bool,
        /// Control and discovery address. Defaults to MESHTERN_BIND and MESHTERN_CONTROL_PORT (28444).
        #[arg(long, env = "MESHTERN_GRPC_ADDR")]
        grpc: Option<SocketAddr>,
        /// Comma-separated proxy IPs or CIDRs trusted to forward client addresses.
        #[arg(long, env = "MESHTERN_TRUSTED_PROXIES", default_value = "", value_parser = parse_proxies)]
        trusted_proxies: Arc<[IpNet]>,
        /// Serve the built admin console on the management listener.
        #[arg(long, env = "MESHTERN_WEB")]
        web: Option<PathBuf>,
    },
    /// Use a consistent SQLite backup for offline recovery.
    Backup { destination: PathBuf },
    /// Restore offline, invalidating all previously issued permissions.
    Recover { backup: PathBuf },
    /// Reactivate the first verified administrator after offline recovery.
    RecoverAdmin(Account),
    /// Call a path relative to /api/v1 with JSON supplied by file or standard input.
    Api {
        #[command(flatten)]
        connection: Connection,
        /// Default to http://127.0.0.1:3000 unless a management URL is specified.
        #[arg(
            long,
            env = "MESHTERN_PLAIN_HTTP",
            default_value_t = false,
            value_parser = BoolishValueParser::new()
        )]
        plain_http: bool,
        method: reqwest::Method,
        path: String,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        if_match: Option<u64>,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        delegation: Option<String>,
    },
    /// Sign in locally using MESHTERN_PASSWORD and optionally MESHTERN_OTP.
    Login {
        #[command(flatten)]
        connection: Connection,
        #[command(flatten)]
        account: Account,
    },
    /// Redeem MESHTERN_ENROLLMENT_KEY, retrying the same request after approval.
    Enroll {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        endpoint: Option<SocketAddr>,
    },
    /// Rotate the control and data keys together over mutual TLS.
    Rotate,
    /// Announce a new reachable UDP endpoint.
    Announce { endpoint: SocketAddr },
    /// Employee sign-in, device enrollment and background connectivity.
    #[cfg(feature = "engine")]
    Desktop(Desktop),
    /// Run the foreground tunnel service for a registered device.
    #[cfg(feature = "engine")]
    Agent {
        #[arg(long, default_value = "mt0")]
        tun: String,
        #[arg(long, default_value = "0.0.0.0:31000")]
        listen: SocketAddr,
        #[arg(long)]
        advertise: Option<String>,
    },
    /// Show local network and service status.
    #[cfg(feature = "engine")]
    Status,
    #[cfg(feature = "engine")]
    Connect,
    #[cfg(feature = "engine")]
    Disconnect,
    /// Select an authorized exit. Omit the ID to clear the personal choice.
    #[cfg(feature = "engine")]
    Exit { resource: Option<String> },
    /// Print redacted diagnostics. Optionally check one authorized resource.
    #[cfg(feature = "engine")]
    Diagnose { resource: Option<String> },
}

fn listen_address(address: Option<SocketAddr>, ports: &[&str], default: u16) -> Result<SocketAddr> {
    if let Some(address) = address {
        return Ok(address);
    }
    let bind = std::env::var_os("MESHTERN_BIND").unwrap_or_else(|| "127.0.0.1".into());
    let ip = bind
        .to_string_lossy()
        .parse()
        .context("Invalid MESHTERN_BIND")?;
    for name in ports {
        if let Some(value) = std::env::var_os(name) {
            let port = value
                .to_string_lossy()
                .parse()
                .with_context(|| format!("Invalid {name}"))?;
            return Ok(SocketAddr::new(ip, port));
        }
    }
    Ok(SocketAddr::new(ip, default))
}

fn parse_proxies(input: &str) -> Result<Arc<[IpNet]>> {
    input
        .split_terminator(',')
        .map(str::trim)
        .map(|value| {
            value
                .parse::<IpNet>()
                .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
                .with_context(|| format!("Invalid proxy IP or CIDR: {value}"))
        })
        .collect()
}

fn lock(home: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(home.join("server.lock"))?;
    file.try_lock().context("Stop the running service first")?;
    Ok(file)
}

fn password() -> Result<String> {
    std::env::var("MESHTERN_PASSWORD").context("Set MESHTERN_PASSWORD")
}

fn print_json(value: impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn main() -> Result<()> {
    control::configure_tls();
    let options = Options::parse();
    #[cfg(all(windows, feature = "engine"))]
    if matches!(&options.command, Command::Desktop(desktop) if desktop.windows_service) {
        return windows::dispatch();
    }
    run(options)
}

#[tokio::main(worker_threads = 4)]
async fn run(options: Options) -> Result<()> {
    let Options { home, command } = options;
    match command {
        #[cfg(feature = "engine")]
        Command::Desktop(options) => {
            options
                .run(home, || Ok(()), async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
        }
        #[cfg(feature = "engine")]
        Command::Agent {
            tun,
            listen,
            advertise,
        } => {
            let advertise = match advertise {
                Some(endpoint) => Some(
                    tokio::net::lookup_host(endpoint)
                        .await?
                        .min_by_key(|addr| addr.is_ipv4() != listen.is_ipv4())
                        .context("No address found for the advertised endpoint")?,
                ),
                None => None,
            };
            let _guard = lock(&home)?;
            engine::run(&home, &tun, listen, advertise).await
        }
        #[cfg(feature = "engine")]
        Command::Status => print_json(engine::call(&home, Action::Status).await?),
        #[cfg(feature = "engine")]
        Command::Connect => print_json(engine::call(&home, Action::Connect).await?),
        #[cfg(feature = "engine")]
        Command::Disconnect => print_json(engine::call(&home, Action::Disconnect).await?),
        #[cfg(feature = "engine")]
        Command::Exit { resource } => {
            print_json(engine::call(&home, Action::Exit { resource }).await?)
        }
        #[cfg(feature = "engine")]
        Command::Diagnose { resource } => {
            print_json(engine::call(&home, Action::Diagnose { resource }).await?)
        }
        Command::Init { hosts } => {
            Store::create(&home)?;
            Issuer::init(&home, hosts)?;
            print_json(
                json!({"ca":home.join("ca.pem"),"operator_token_file":home.join("operator.token")}),
            )
        }
        Command::Serve {
            https,
            plain_http,
            grpc,
            trusted_proxies,
            web,
        } => {
            let (protocol, port, default) = match plain_http {
                true => ("HTTP", "MESHTERN_HTTP_PORT", 3000),
                false => ("HTTPS", "MESHTERN_HTTPS_PORT", 3001),
            };
            let https = listen_address(https, &["MESHTERN_PORT", port], default)?;
            let grpc = listen_address(grpc, &["MESHTERN_CONTROL_PORT"], 28444)?;
            let _guard = lock(&home)?;
            let mut c = Center::new(Store::open(&home)?, Issuer::load(&home)?);
            c.trusted_proxies = trusted_proxies;
            if let (Ok(login), Ok(password)) = (
                std::env::var("MESHTERN_ADMIN_USER"),
                std::env::var("MESHTERN_ADMIN_PASSWORD"),
            ) {
                let input = auth::TenantInput {
                    name: std::env::var("MESHTERN_ORG_NAME").unwrap_or_else(|_| "MeshTern".into()),
                    login,
                    password,
                };
                c.store.change(|db| auth::bootstrap(db, input, None))?;
            }
            let http = TcpListener::bind(https).await?;
            let rpc = TcpListener::bind(grpc).await?;
            c.control_port = rpc.local_addr()?.port();
            let public_endpoint = |name| {
                std::env::var(name)
                    .ok()
                    .as_deref()
                    .map(meshtern::satellites::https_url)
                    .transpose()
                    .with_context(|| format!("Invalid {name}"))
            };
            c.public_grpc = public_endpoint("MESHTERN_PUBLIC_GRPC")?;
            c.public_url = public_endpoint("MESHTERN_PUBLIC_URL")?;
            eprintln!(
                "MeshTern {protocol} {} / gRPC {}",
                http.local_addr()?,
                rpc.local_addr()?
            );
            tokio::select! {
                r=api::listen(c.clone(),home.clone(),http,web,plain_http)=>r,
                r=control::listen(c,home.clone(),rpc)=>r,
                r=tokio::signal::ctrl_c()=>Ok(r?),
            }
        }
        Command::Backup { destination } => Store::open(&home)?.backup(&destination),
        Command::Recover { backup } => {
            meshtern::store::directory(&home)?;
            let _guard = lock(&home)?;
            Store::recover(&home, &backup)?;
            print_json(json!({"epoch":Store::open(&home)?.epoch,"approval_required":true}))
        }
        Command::RecoverAdmin(account) => {
            let _guard = lock(&home)?;
            let store = Store::open(&home)?;
            let (tenant, login) = account.into_parts();
            Ok(auth::recovery_admin(
                &store,
                &auth::resolve_tenant(&store, tenant)?,
                &login,
                &password()?,
            )?)
        }
        Command::Api {
            connection,
            plain_http,
            method,
            path,
            input,
            token_file,
            if_match,
            idempotency_key,
            delegation,
        } => {
            let uri = reqwest::Url::parse(&format!(
                "{}/api/v1/{}",
                connection.server(plain_http),
                path.trim_start_matches('/')
            ))?;
            let client = match uri.scheme() {
                "http" => {
                    ensure!(
                        matches!(uri.host_str(), Some("127.0.0.1" | "[::1]" | "localhost")),
                        "Plain HTTP is only supported for local API calls"
                    );
                    reqwest::Client::builder()
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(std::time::Duration::from_secs(15))
                        .build()?
                }
                _ => connection.load(&home)?.http()?,
            };
            let mut req = client
                .request(method, uri)
                .header("idempotency-key", idempotency_key.unwrap_or_else(id));
            if let Some(rev) = if_match {
                req = req.header("if-match", rev);
            }
            if let Some(grant) = delegation {
                req = req.header("x-meshtern-delegation", grant);
            }
            let token = match token_file {
                Some(path) => Some(fs::read_to_string(path)?),
                None => std::env::var("MESHTERN_TOKEN")
                    .ok()
                    .or_else(|| fs::read_to_string(home.join("session.token")).ok()),
            };
            if let Some(token) = token {
                req = req.bearer_auth(token.trim());
            }
            if let Some(path) = input {
                let body = match path == Path::new("-") {
                    true => {
                        let mut content = String::new();
                        std::io::stdin().read_to_string(&mut content)?;
                        content
                    }
                    false => fs::read_to_string(path)?,
                };
                req = req.json(&serde_json::from_str::<Value>(&body)?);
            }
            let response = req.send().await?;
            let status = response.status();
            let body = response.text().await?;
            if !status.is_success() {
                bail!("{status} {body}")
            }
            if !body.is_empty() {
                print_json(serde_json::from_str::<Value>(&body)?)?;
            }
            Ok(())
        }
        Command::Login {
            connection,
            account,
        } => {
            let (tenant, login) = account.into_parts();
            let remote = connection.load(&home)?;
            let session: auth::Session = remote
                .post(
                    "login",
                    json!({"tenant":tenant,"login":login,"password":password()?,
                "code":std::env::var("MESHTERN_OTP").ok()}),
                )
                .await?;
            meshtern::store::directory(&home)?;
            write_file(&home.join("session.token"), format!("{}\n", session.token))?;
            print_json(session.actor)
        }
        Command::Enroll {
            connection,
            tenant,
            name,
            endpoint,
        } => {
            let key =
                std::env::var("MESHTERN_ENROLLMENT_KEY").context("Set MESHTERN_ENROLLMENT_KEY")?;
            ensure!(
                !home.join("issuer.json").exists(),
                "Use a separate device home"
            );
            let r = Profile::enroll(&home, connection.load(&home)?, tenant, name, endpoint, key)
                .await?;
            print_json(
                json!({"status":r.status,"device":r.device,"request":r.request,"memberships":r.memberships}),
            )
        }
        Command::Rotate => {
            let r = Profile::load(&home)?.rotate(&home).await?;
            print_json(json!({"device":r.device,"binding":r.binding,"memberships":r.memberships}))
        }
        Command::Announce { endpoint } => {
            let mut rpc = Profile::load(&home)?.channel().await?;
            let r = rpc
                .announce(meshtern::wire::Endpoint {
                    socket: endpoint.to_string(),
                })
                .await?;
            print_json(json!({"policy_rev":r.into_inner().policy_rev}))
        }
    }
}
