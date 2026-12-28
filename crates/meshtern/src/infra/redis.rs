use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    fmt,
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::{Instant, timeout_at},
};

const TIMEOUT: Duration = Duration::from_millis(750);
const MAX_VALUE: usize = 64 * 1024;

pub struct Redis {
    host: String,
    port: u16,
    tls: Option<Arc<ClientConfig>>,
    auth: Option<(String, String)>,
    db: Option<String>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    connection: Option<Connection>,
    retry_at: Option<Instant>,
}

impl fmt::Debug for Redis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redis")
            .field("tls", &self.tls.is_some())
            .field("port", &self.port)
            .field("db", &self.db)
            .finish_non_exhaustive()
    }
}

fn credential(encoded: &str) -> Option<String> {
    let mut bytes = encoded.bytes();
    let mut decoded = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push((high * 16 + low) as u8);
            continue;
        }
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok()
}

impl Redis {
    pub fn parse(input: &str) -> Result<Self> {
        let invalid = || anyhow::anyhow!("Invalid Redis URL");
        let url = reqwest::Url::parse(input).map_err(|_| invalid())?;
        ensure!(
            matches!(url.scheme(), "redis" | "rediss")
                && url.query().is_none()
                && url.fragment().is_none()
                && url.port() != Some(0)
                && !input.contains(char::is_whitespace),
            "Invalid Redis URL"
        );
        let host = url.host_str().ok_or_else(invalid)?.trim_matches(['[', ']']);
        ServerName::try_from(host).map_err(|_| invalid())?;
        let auth = match url.password() {
            Some(password) => Some((
                credential(url.username()).ok_or_else(invalid)?,
                credential(password).ok_or_else(invalid)?,
            )),
            None if url.username().is_empty() => None,
            None => return Err(invalid()),
        };
        let db = match url.path() {
            "" | "/" => None,
            path => {
                let db = path.strip_prefix('/').ok_or_else(invalid)?;
                ensure!(db.bytes().all(|b| b.is_ascii_digit()), "Invalid Redis URL");
                Some(db.parse::<u32>().map_err(|_| invalid())?.to_string())
            }
        };
        let tls = match url.scheme() {
            "rediss" => {
                let mut roots = RootCertStore::empty();
                match std::env::var_os("SSL_CERT_FILE").filter(|path| !path.is_empty()) {
                    Some(path) => {
                        let pem = std::fs::read(path).context("Cannot read Redis SSL_CERT_FILE")?;
                        roots.add_parsable_certificates(
                            CertificateDer::pem_slice_iter(&pem).flatten(),
                        );
                        ensure!(
                            !roots.is_empty(),
                            "No valid certificates in Redis SSL_CERT_FILE"
                        );
                    }
                    None => {
                        for path in [
                            "/etc/ssl/certs/ca-certificates.crt",
                            "/etc/pki/tls/certs/ca-bundle.crt",
                            "/etc/ssl/cert.pem",
                            "/etc/ssl/ca-bundle.pem",
                        ] {
                            if let Ok(certs) = CertificateDer::pem_file_iter(path) {
                                roots.add_parsable_certificates(certs.flatten());
                                if !roots.is_empty() {
                                    break;
                                }
                            }
                        }
                        ensure!(
                            !roots.is_empty(),
                            "No trusted system CA certificates for Redis TLS"
                        );
                    }
                }
                crate::client::configure_tls();
                Some(Arc::new(
                    ClientConfig::builder_with_provider(
                        rustls::crypto::CryptoProvider::get_default()
                            .unwrap()
                            .clone(),
                    )
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
                ))
            }
            _ => None,
        };
        Ok(Self {
            host: host.to_owned(),
            port: url.port().unwrap_or(6379),
            tls,
            auth,
            db,
            state: Mutex::default(),
        })
    }

    async fn connect(&self) -> Result<Connection> {
        let socket = TcpStream::connect((self.host.as_str(), self.port)).await?;
        socket.set_nodelay(true)?;
        let tls = match &self.tls {
            Some(config) => Some(ClientConnection::new(
                config.clone(),
                ServerName::try_from(self.host.clone())?,
            )?),
            None => None,
        };
        let mut connection = Connection { socket, tls };
        if let Some((user, password)) = &self.auth {
            let reply = match user.is_empty() {
                true => connection.execute(&["AUTH", password]).await?,
                false => connection.execute(&["AUTH", user, password]).await?,
            };
            ensure!(reply == Reply::Ok, "Redis authentication failed");
        }
        if let Some(db) = &self.db {
            ensure!(
                connection.execute(&["SELECT", db]).await? == Reply::Ok,
                "Redis SELECT failed"
            );
        }
        Ok(connection)
    }

    async fn command(&self, args: &[&str]) -> Result<Reply> {
        let deadline = Instant::now() + TIMEOUT;
        let mut state = timeout_at(deadline, self.state.lock()).await?;
        ensure!(
            state.retry_at.is_none_or(|at| at <= Instant::now()),
            "Redis unavailable"
        );
        // Cancellation or a timeout can leave a partial frame or an already
        // executed command. Only reuse the connection after a complete reply.
        let result = timeout_at(deadline, async {
            if let Some(mut connection) = state.connection.take()
                && let Ok(reply) = connection.execute(args).await
            {
                return Ok((connection, reply));
            }
            let mut connection = self.connect().await?;
            let reply = connection.execute(args).await?;
            Ok::<_, anyhow::Error>((connection, reply))
        })
        .await;
        if let Ok(Ok((connection, reply))) = result {
            state.connection = Some(connection);
            state.retry_at = None;
            return Ok(reply);
        }
        state.retry_at = Some(Instant::now() + Duration::from_secs(1));
        anyhow::bail!("Redis unavailable")
    }

    pub async fn ping(&self) -> Result<()> {
        ensure!(
            self.command(&["PING"]).await? == Reply::Pong,
            "Invalid Redis reply"
        );
        Ok(())
    }

    pub async fn get(&self, key: &str) -> Result<Option<String>> {
        self.command(&["GET", key]).await?.bulk()
    }

    pub(crate) async fn get_del(&self, key: &str) -> Result<Option<String>> {
        self.command(&["GETDEL", key]).await?.bulk()
    }

    pub async fn set_ex(&self, key: &str, value: &str, seconds: u64) -> Result<()> {
        ensure!(
            seconds > 0 && value.len() <= MAX_VALUE,
            "Invalid Redis value or TTL"
        );
        let reply = self
            .command(&["SET", key, value, "EX", &seconds.to_string()])
            .await?;
        ensure!(reply == Reply::Ok, "Invalid Redis reply");
        Ok(())
    }

    pub async fn del(&self, key: &str) -> Result<()> {
        ensure!(
            matches!(self.command(&["DEL", key]).await?, Reply::Integer(_)),
            "Invalid Redis reply"
        );
        Ok(())
    }

    pub async fn increment(&self, key: &str, seconds: u64) -> Result<u64> {
        const SCRIPT: &str = "local n = redis.call('INCR', KEYS[1]); \
            if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end; return n";
        ensure!(seconds > 0, "Invalid Redis TTL");
        match self
            .command(&["EVAL", SCRIPT, "1", key, &seconds.to_string()])
            .await?
        {
            Reply::Integer(count) => Ok(count),
            _ => anyhow::bail!("Invalid Redis counter"),
        }
    }
}

#[derive(PartialEq)]
enum Reply {
    Ok,
    Pong,
    Integer(u64),
    Bulk(Option<String>),
}

impl Reply {
    fn bulk(self) -> Result<Option<String>> {
        match self {
            Self::Bulk(value) => Ok(value),
            _ => anyhow::bail!("Invalid Redis reply"),
        }
    }

    fn parse(buf: &[u8]) -> Result<Option<Self>> {
        let Some(end) = buf.windows(2).position(|w| w == b"\r\n") else {
            ensure!(buf.len() <= 64, "Invalid Redis header");
            return Ok(None);
        };
        let header = std::str::from_utf8(&buf[..end])?;
        let body = &buf[end + 2..];
        if let Some(size) = header.strip_prefix('$').filter(|s| *s != "-1") {
            let size = size.parse::<usize>()?;
            ensure!(size <= MAX_VALUE, "Oversized Redis reply");
            if body.len() < size + 2 {
                return Ok(None);
            }
            ensure!(&body[size..] == b"\r\n", "Invalid Redis bulk string");
            return Ok(Some(Self::Bulk(Some(
                std::str::from_utf8(&body[..size])?.to_owned(),
            ))));
        }
        ensure!(body.is_empty(), "Unexpected Redis data");
        Ok(Some(match header {
            "+OK" => Self::Ok,
            "+PONG" => Self::Pong,
            "$-1" => Self::Bulk(None),
            _ => Self::Integer(
                header
                    .strip_prefix(':')
                    .ok_or_else(|| anyhow::anyhow!("Redis error"))?
                    .parse()?,
            ),
        }))
    }
}

// tokio-rustls is engine-only. Drive rustls over Tokio directly so a
// center-only build also verifies the server certificate for rediss://.
struct Connection {
    socket: TcpStream,
    tls: Option<ClientConnection>,
}

impl Connection {
    async fn execute(&mut self, args: &[&str]) -> Result<Reply> {
        let mut request = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            write!(request, "${}\r\n{arg}\r\n", arg.len())?;
        }
        match &mut self.tls {
            Some(tls) => tls.writer().write_all(&request)?,
            None => self.socket.write_all(&request).await?,
        }
        let mut reply = Vec::new();
        let mut buf = [0; 4096];
        loop {
            if let Some(tls) = &mut self.tls {
                let mut out = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut out)?;
                }
                self.socket.write_all(&out).await?;
            }
            let n = self.socket.read(&mut buf).await?;
            ensure!(n != 0, "Redis disconnected");
            match &mut self.tls {
                Some(tls) => {
                    let mut incoming = &buf[..n];
                    while !incoming.is_empty() {
                        tls.read_tls(&mut incoming)?;
                        let count = tls.process_new_packets()?.plaintext_bytes_to_read();
                        let start = reply.len();
                        reply.resize(start + count, 0);
                        tls.reader().read_exact(&mut reply[start..])?;
                    }
                }
                None => reply.extend_from_slice(&buf[..n]),
            }
            if let Some(response) = Reply::parse(&reply)? {
                return Ok(response);
            }
        }
    }
}
