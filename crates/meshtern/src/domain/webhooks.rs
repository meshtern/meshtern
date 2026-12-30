use crate::{
    error::{Result, invalid},
    limits::RateLimit,
    store::{Store, now},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use reqwest::{Client, Url};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinSet};

const MAX_DELIVERIES: usize = 32;

pub(crate) const EVENTS: [&str; 5] = [
    "satellite.offline",
    "device.pending",
    "cert.renew_failed",
    "auth.failed_burst",
    "device.revoked",
];
pub(crate) const FORMATS: [&str; 6] = [
    "generic", "feishu", "dingtalk", "telegram", "bark", "gotify",
];

fn allowed(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return std::env::var("MESHTERN_ALLOW_LOOPBACK_WEBHOOKS").as_deref() == Ok("1");
    }
    if ip.is_multicast() || ip.is_unspecified() {
        return false;
    }
    match ip {
        IpAddr::V4(v) => {
            v.octets()[0] != 0
                && !v.is_link_local()
                && !v.is_broadcast()
                && v != Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v) => {
            !v.is_unicast_link_local() && v != Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
        }
    }
}

pub(crate) fn validate_url(raw: &str) -> Result<Url> {
    let bad = || invalid("INVALID_WEBHOOK_URL");
    if raw.len() > 512 || raw.contains(['\\', '\n', '\r', '\t']) || raw.trim() != raw {
        return Err(bad());
    }
    let url = Url::parse(raw).map_err(|_| bad())?;
    let authority = raw
        .split_once("://")
        .ok_or_else(bad)?
        .1
        .split(['/', '?', '#'])
        .next()
        .unwrap();
    if !matches!(url.scheme(), "https" | "http")
        || authority.is_empty()
        || authority.contains('@')
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(bad());
    }
    let host = url.host_str().ok_or_else(bad)?.trim_matches(['[', ']']);
    if host.trim_end_matches('.').is_empty() || host.parse::<IpAddr>().is_ok_and(|ip| !allowed(ip))
    {
        return Err(bad());
    }
    Ok(url)
}

#[derive(Serialize)]
pub(crate) struct Event {
    pub tenant: String,
    pub event: String,
    pub object: String,
    pub timestamp: i64,
}

impl Event {
    pub fn new(tenant: &str, event: &str, object: &str) -> Self {
        Self {
            tenant: tenant.into(),
            event: event.into(),
            object: object.into(),
            timestamp: now(),
        }
    }
}

pub(crate) struct Queue {
    tx: mpsc::Sender<Event>,
    rx: Mutex<Option<mpsc::Receiver<Event>>>,
    burst: RateLimit<(String, String)>,
}

impl Queue {
    pub fn new(store: &Store) -> Self {
        let (tx, rx) = mpsc::channel(256);
        store.subscribe_alerts(&tx);
        let queue = Self {
            tx,
            rx: Mutex::new(Some(rx)),
            burst: RateLimit::new(1, Duration::from_secs(300)),
        };
        queue.start(store);
        queue
    }

    pub fn start(&self, store: &Store) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Some(mut rx) = self.rx.lock().take() else {
            return;
        };
        let store = store.clone();
        runtime.spawn(async move {
            let mut deliveries = JoinSet::new();
            loop {
                let event = tokio::select! {
                    Some(_) = deliveries.join_next() => continue,
                    event = rx.recv(), if deliveries.len() < MAX_DELIVERIES => {
                        let Some(event) = event else { break };
                        Arc::new(event)
                    }
                };
                let hooks = store.read(|db| {
                    let mut query = db.prepare_cached("SELECT w.id,w.url,w.format,w.secret,w.updated_at FROM webhook w
                        JOIN tenant t ON t.id=w.tenant AND t.status='active'
                        WHERE w.tenant=? AND w.enabled AND ? IN (SELECT value FROM json_each(w.events_json))
                        AND w.created_at<=?")?;
                    Ok(query.query_map(params![event.tenant,event.event,event.timestamp], Hook::row)?
                        .collect::<rusqlite::Result<Vec<_>>>()?)
                });
                let Ok(hooks) = hooks else { continue };
                for hook in hooks {
                    if deliveries.len() == MAX_DELIVERIES {
                        deliveries.join_next().await;
                    }
                    let store = store.clone();
                    let event = event.clone();
                    deliveries.spawn(async move { hook.deliver(&store, &event, true).await });
                }
            }
            while deliveries.join_next().await.is_some() {}
        });
    }

    pub fn emit(&self, tenant: &str, event: &str, object: &str) {
        let _ = self.tx.try_send(Event::new(tenant, event, object));
    }

    pub fn failed_burst(&self, tenant: &str, key: &str) {
        if self.burst.take((tenant.into(), key.into())).is_ok() {
            self.emit(tenant, "auth.failed_burst", key);
        }
    }
}

pub(crate) struct Hook {
    id: String,
    url: String,
    format: String,
    secret: Option<String>,
    updated: i64,
}

#[derive(Serialize)]
pub(crate) struct Outcome {
    ok: bool,
    status: Option<u16>,
    error: Option<&'static str>,
}

fn sign(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

impl Hook {
    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            url: r.get(1)?,
            format: r.get(2)?,
            secret: r.get(3)?,
            updated: r.get(4)?,
        })
    }

    pub fn load(db: &Connection, t: &str, id: &str) -> Result<Self> {
        Ok(db.query_row(
            "SELECT id,url,format,secret,updated_at FROM webhook WHERE tenant=? AND id=?",
            params![t, id],
            Self::row,
        )?)
    }

    fn payload(&self, url: &mut Url, event: &Event, at: i64) -> Value {
        let text = format!("MeshTern {} · {}", event.event, event.object);
        match self.format.as_str() {
            "feishu" => {
                let mut body = json!({"msg_type":"text","content":{"text":text}});
                if let Some(secret) = &self.secret {
                    let timestamp = (at / 1000).to_string();
                    body["sign"] = json!(
                        STANDARD.encode(sign(format!("{timestamp}\n{secret}").as_bytes(), b""))
                    );
                    body["timestamp"] = json!(timestamp);
                }
                body
            }
            "dingtalk" => {
                if let Some(secret) = &self.secret {
                    let sig = sign(secret.as_bytes(), format!("{at}\n{secret}").as_bytes());
                    url.query_pairs_mut()
                        .append_pair("timestamp", &at.to_string())
                        .append_pair("sign", &STANDARD.encode(sig));
                }
                json!({"msgtype":"text","text":{"content":text}})
            }
            "telegram" => json!({"text":text}),
            "bark" => json!({"title":"MeshTern","body":text}),
            "gotify" => json!({"title":"MeshTern","message":text,"priority":5}),
            _ => json!(event),
        }
    }

    async fn attempt(&self, event: &Event) -> std::result::Result<u16, &'static str> {
        let mut url = validate_url(&self.url).map_err(|_| "blocked address")?;
        let host = url.host_str().unwrap().trim_matches(['[', ']']);
        let port = url.port_or_known_default().unwrap();
        let addresses = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| "DNS failure")?
            .collect::<Vec<_>>();
        if addresses.is_empty() || !addresses.iter().all(|a| allowed(a.ip())) {
            return Err("blocked address");
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host, &addresses)
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "transport error")?;
        let body = self.payload(&mut url, event, now()).to_string();
        let mut request = client.post(url).header("Content-Type", "application/json");
        if self.format == "generic"
            && let Some(secret) = &self.secret
        {
            let sig = data_encoding::HEXLOWER.encode(&sign(secret.as_bytes(), body.as_bytes()));
            request = request.header("X-MeshTern-Signature-256", format!("sha256={sig}"));
        }
        Ok(request
            .body(body)
            .send()
            .await
            .map_err(|_| "transport error")?
            .status()
            .as_u16())
    }

    pub async fn deliver(&self, store: &Store, event: &Event, retry: bool) -> Result<Outcome> {
        let mut delays = [1, 3].into_iter();
        let outcome = loop {
            if retry && !store.read(|db| Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM webhook w JOIN tenant t ON t.id=w.tenant
                 WHERE t.status='active' AND w.tenant=? AND w.id=? AND w.enabled AND w.updated_at=?)",
                params![event.tenant,self.id,self.updated], |r|r.get::<_,bool>(0))?))? {
                return Err(crate::error::MISSING);
            }
            let result = tokio::time::timeout(Duration::from_secs(5), self.attempt(event))
                .await
                .unwrap_or(Err("timeout"));
            if retry
                && matches!(
                    result,
                    Ok(500..=599) | Err("timeout" | "transport error" | "DNS failure")
                )
                && let Some(delay) = delays.next()
            {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                continue;
            }
            break match result {
                Ok(code) => {
                    let ok = (200..300).contains(&code);
                    Outcome {
                        ok,
                        status: Some(code),
                        error: (!ok).then_some("HTTP error"),
                    }
                }
                Err(message) => Outcome {
                    ok: false,
                    status: None,
                    error: Some(message),
                },
            };
        };
        store.write(|db| {
            db.execute("UPDATE webhook SET last_status=?,last_error=?,last_sent_at=? WHERE tenant=? AND id=? AND updated_at=?",
                params![outcome.status,outcome.error,now(),event.tenant,self.id,self.updated])?;
            Ok(())
        })?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queued_hook_rechecks_tenant_before_delivery() -> anyhow::Result<()> {
        let home = tempfile::tempdir()?;
        let store = Store::create(home.path())?;
        let hook = store.change(|db| {
            db.execute(
                "INSERT INTO tenant(id,name,creation,digest) VALUES('org','Org','org','org')",
                [],
            )?;
            db.execute(
                "INSERT INTO webhook(tenant,id,name,url,events_json,created_at,updated_at)
                VALUES('org','hook','notify','http://127.0.0.1:0','[]',0,0)",
                [],
            )?;
            Hook::load(db, "org", "hook")
        })?;
        let event = Event::new("org", "device.pending", "pending");
        for status in ["suspended", "deleted"] {
            store.change(|db| {
                db.execute("UPDATE tenant SET status=? WHERE id='org'", [status])?;
                Ok(())
            })?;
            let result = hook.deliver(&store, &event, true).await;
            assert_eq!(result.err().unwrap().0, 404);
        }
        Ok(())
    }

    #[test]
    fn payloads_and_signatures_are_provider_specific() {
        assert_eq!(
            data_encoding::HEXLOWER.encode(&sign(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let event = Event::new("tenant", "device.pending", "device");
        for format in FORMATS {
            let hook = Hook {
                id: "id".into(),
                url: "https://example.org/hook".into(),
                format: format.into(),
                secret: Some("key".into()),
                updated: 0,
            };
            let mut url = validate_url(&hook.url).unwrap();
            let payload = hook.payload(&mut url, &event, 1_700_000_000_000);
            assert!(payload.to_string().contains("device.pending"));
            match format {
                "generic" => assert_eq!(payload, json!(event)),
                "feishu" => {
                    assert_eq!(payload["msg_type"], "text");
                    assert_eq!(payload["timestamp"], "1700000000");
                    assert_eq!(
                        payload["sign"],
                        "q6Oev4Wrs23QSZVkmQVsgFJ6N6asqz82R5NA5r3kxD0="
                    );
                }
                "dingtalk" => {
                    assert_eq!(payload["msgtype"], "text");
                    let pairs = url
                        .query_pairs()
                        .collect::<std::collections::BTreeMap<_, _>>();
                    assert_eq!(pairs["timestamp"], "1700000000000");
                    assert_eq!(
                        pairs["sign"],
                        "J/e3ja90z6G1KhzBfvEan5y1e/s+VfdKf8Ov6XOE5WU="
                    );
                }
                "telegram" => assert!(payload["text"].is_string()),
                "bark" => assert!(payload["body"].is_string()),
                "gotify" => assert!(payload["message"].is_string()),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn addresses_and_url_authority_are_validated() {
        for (ip, url) in [
            (
                "100.100.100.200",
                "http://100.100.100.200/latest/meta-data/",
            ),
            ("fd00:ec2::254", "http://[fd00:ec2::254]/latest/meta-data/"),
            ("::ffff:100.100.100.200", "http://[::ffff:100.100.100.200]/"),
        ] {
            assert!(!allowed(ip.parse().unwrap()), "{ip}");
            assert!(validate_url(url).is_err(), "{url}");
        }
        for url in [
            "ftp://example.org",
            "https://user:pass@example.org",
            "https://@example.org",
            "https://example.org/#frag",
            "http://0.1.2.3",
            "http://[::]",
            "http://[fe80::1]",
            "http://169.254.169.254",
            "http://224.0.0.1",
            "http://[ff02::1]",
            "http://[::ffff:169.254.0.1]",
        ] {
            assert!(validate_url(url).is_err(), "{url}");
        }
        if std::env::var("MESHTERN_ALLOW_LOOPBACK_WEBHOOKS").as_deref() != Ok("1") {
            for url in [
                "http://127.0.0.1",
                "http://127.1",
                "http://[::1]",
                "http://[::ffff:127.0.0.1]",
            ] {
                assert!(validate_url(url).is_err(), "{url}");
            }
        }
        assert!(validate_url("https://192.168.1.2:8080/hook").is_ok());
    }
}
