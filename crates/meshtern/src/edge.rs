use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use meshtern::client::{Profile, Remote};
#[cfg(feature = "engine")]
use meshtern::engine::{self, Action};
use serde_json::json;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub(super) struct Connection {
    /// Management URL (defaults to https://localhost:3001).
    #[arg(long, visible_alias = "url", env = "MESHTERN_URL")]
    server: Option<String>,
    #[arg(long, env = "MESHTERN_GRPC")]
    grpc: Option<String>,
    #[arg(long, env = "MESHTERN_CA")]
    ca: Option<PathBuf>,
}

impl Connection {
    pub(super) fn server(&self, plain_http: bool) -> &str {
        match (self.server.as_deref(), plain_http) {
            (Some(server), _) => server.trim_end_matches('/'),
            (None, true) => "http://127.0.0.1:3000",
            (None, false) => "https://localhost:3001",
        }
    }

    pub(super) fn load(self, home: &Path) -> Result<Remote> {
        let remote = self
            .load_optional_ca(home)?
            .context("Supply the deployment CA using --ca")?;
        ensure!(!remote.ca.is_empty(), "Supply the deployment CA using --ca");
        Ok(remote)
    }

    pub(super) fn load_optional_ca(self, home: &Path) -> Result<Option<Remote>> {
        let https = self.server(false).to_owned();
        let explicit_ca = self.ca.is_some();
        let ca = match fs::read_to_string(self.ca.unwrap_or_else(|| home.join("ca.pem"))) {
            Ok(pem) => pem,
            Err(error) if !explicit_ca && error.kind() == std::io::ErrorKind::NotFound => {
                String::new()
            }
            Err(error) => return Err(error).context("Supply the deployment CA using --ca"),
        };
        ensure!(!explicit_ca || !ca.trim().is_empty(), "INVALID_CA");
        if self.server.is_none() && ca.is_empty() {
            return Ok(None);
        }
        let grpc = match self
            .grpc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(value) => {
                let url = reqwest::Url::parse(value).context("INVALID_URL")?;
                ensure!(
                    url.scheme() == "https"
                        && url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.path() == "/"
                        && url.query().is_none()
                        && url.fragment().is_none(),
                    "INVALID_URL"
                );
                url.origin().ascii_serialization()
            }
            None => String::new(),
        };
        Ok(Some(Remote { ca, https, grpc }))
    }
}

#[derive(Subcommand)]
pub(super) enum Command {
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
    /// Run the foreground tunnel service for a registered device.
    #[cfg(feature = "engine")]
    Agent {
        #[arg(long, default_value = "mt0")]
        tun: String,
        #[arg(long, default_value = "0.0.0.0:31000")]
        listen: SocketAddr,
        #[arg(long)]
        advertise: Option<String>,
        #[cfg(feature = "wireguard")]
        #[arg(long, env = "MESHTERN_WG_LISTEN")]
        wg_listen: Option<SocketAddr>,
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

impl Command {
    pub(super) async fn run(self, home: PathBuf) -> Result<()> {
        match self {
            Command::Enroll {
                connection,
                tenant,
                name,
                endpoint,
            } => {
                let key = std::env::var("MESHTERN_ENROLLMENT_KEY")
                    .context("Set MESHTERN_ENROLLMENT_KEY")?;
                ensure!(
                    !home.join("issuer.json").exists(),
                    "Use a separate device home"
                );
                let remote = match (&connection.grpc, &connection.ca) {
                    (Some(_), Some(_)) => connection.load(&home)?,
                    _ => connection
                        .load_optional_ca(&home)?
                        .context("Supply the server URL using --server")?,
                };
                let r = Profile::enroll(&home, remote, tenant, name, endpoint, key).await?;
                print_json(
                    json!({"status":r.status,"device":r.device,"request":r.request,"memberships":r.memberships}),
                )
            }
            Command::Rotate => {
                let r = Profile::load(&home)?.rotate(&home).await?;
                print_json(
                    json!({"device":r.device,"binding":r.binding,"memberships":r.memberships}),
                )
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
            #[cfg(feature = "engine")]
            Command::Agent {
                tun,
                listen,
                advertise,
                #[cfg(feature = "wireguard")]
                wg_listen,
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
                engine::run(
                    &home,
                    &tun,
                    listen,
                    advertise,
                    #[cfg(feature = "wireguard")]
                    wg_listen,
                )
                .await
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
        }
    }
}

pub(super) fn lock(home: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(home.join("server.lock"))?;
    file.try_lock().context("Stop the running service first")?;
    Ok(file)
}

pub(super) fn print_json(value: impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
