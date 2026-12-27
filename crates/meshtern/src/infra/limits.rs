use crate::error::{RATE_LIMITED, Result};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub(crate) struct Limits {
    pub source: RateLimit<IpAddr>,
    pub public: RateLimit<()>,
    login: Mutex<HashMap<String, VecDeque<Instant>>>,
    pub mfa: RateLimit<IpAddr>,
    pub passwords: Arc<Semaphore>,
    pub sync: RateLimit<String>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            source: RateLimit::new(60, Duration::from_millis(250)),
            public: RateLimit::new(256, Duration::from_millis(10)),
            login: Mutex::default(),
            mfa: RateLimit::new(8, Duration::from_secs(10)),
            passwords: Arc::new(Semaphore::new(8)),
            sync: RateLimit::new(6, Duration::from_secs(2)),
        }
    }
}

impl Limits {
    pub fn take_login(&self, tenant: &str, per_minute: u32) -> Result<()> {
        let mut logins = self.login.lock();
        let attempts = logins.entry(tenant.to_owned()).or_default();
        let now = Instant::now();
        while attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            attempts.pop_front();
        }
        if attempts.len() >= per_minute as usize {
            return Err(RATE_LIMITED);
        }
        attempts.push_back(now);
        Ok(())
    }
}

pub(crate) struct RateLimit<K> {
    burst: u32,
    interval: Duration,
    state: Mutex<Buckets<K>>,
}

struct Buckets<K> {
    next: HashMap<K, Instant>,
    sweep: Instant,
}

impl<K: Eq + Hash> RateLimit<K> {
    fn new(burst: u32, interval: Duration) -> Self {
        Self {
            burst,
            interval,
            state: Mutex::new(Buckets {
                next: HashMap::new(),
                sweep: Instant::now(),
            }),
        }
    }

    pub fn take(&self, key: K) -> Result<()> {
        self.take_at(key, Instant::now())
    }

    fn take_at(&self, key: K, now: Instant) -> Result<()> {
        let mut buckets = self.state.lock();
        if now >= buckets.sweep {
            buckets.next.retain(|_, due| *due > now);
            buckets.sweep = now + Duration::from_secs(1);
        }
        if buckets.next.len() >= 8192 && !buckets.next.contains_key(&key) {
            return Err(RATE_LIMITED);
        }
        // Each accepted request consumes one refill interval. A rejection never extends the wait.
        let due = buckets.next.entry(key).or_insert(now);
        let next = now.max(*due) + self.interval;
        if next > now + self.interval * self.burst {
            return Err(RATE_LIMITED);
        }
        *due = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_are_isolated_and_rejections_do_not_extend_the_wait() -> Result<()> {
        let limit = RateLimit::new(2, Duration::from_secs(1));
        let now = Instant::now();
        limit.take_at("one", now)?;
        limit.take_at("one", now)?;
        assert_eq!(limit.take_at("one", now).unwrap_err().0, RATE_LIMITED.0);
        limit.take_at("two", now)?;
        let next = now + Duration::from_secs(1);
        limit.take_at("one", next)?;
        assert!(limit.take_at("one", next).is_err());
        limit.take_at("three", next + Duration::from_secs(2))?;
        assert_eq!(limit.state.lock().next.len(), 1);
        Ok(())
    }

    #[cfg(feature = "engine")]
    #[tokio::test]
    async fn public_routes_share_the_canonical_peer_budget_before_writing() -> anyhow::Result<()> {
        use crate::{api, control::Center, identity::Issuer, store::Store};
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use std::net::SocketAddr;
        use tower::ServiceExt;

        let dir = tempfile::tempdir()?;
        let store = Store::create(dir.path())?;
        Issuer::init(dir.path(), vec!["localhost".into()])?;
        let mut center = Center::new(store.clone(), Issuer::load(dir.path())?);
        Arc::get_mut(&mut center.limits).unwrap().source =
            RateLimit::new(1, Duration::from_secs(60));
        let router = api::router(center);
        let post = |path: &str, peer: &str| {
            router.clone().oneshot(
                Request::post(format!("/api/v1/{path}"))
                    .extension(ConnectInfo(peer.parse::<SocketAddr>().unwrap()))
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        assert_eq!(post("challenge", "127.0.0.1:1234").await?.status(), 200);
        for path in [
            "challenge",
            "oidc/start",
            "oidc/complete",
            "login",
            "enroll",
        ] {
            let reply = post(path, "[::ffff:127.0.0.1]:2345").await?;
            assert_eq!(reply.status(), RATE_LIMITED.0, "{path}");
        }
        assert_eq!(post("challenge", "127.0.0.2:1234").await?.status(), 200);
        let rows = store.read(|db| {
            Ok(db.query_row("SELECT count(*) FROM challenge", [], |r| {
                r.get::<_, usize>(0)
            })?)
        })?;
        assert_eq!(rows, 2);
        Ok(())
    }
}
