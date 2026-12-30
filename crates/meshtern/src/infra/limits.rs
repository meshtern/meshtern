#[cfg(feature = "center")]
use crate::{
    control::Redis,
    error::{RATE_LIMITED, Result},
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    hash::Hash,
    time::{Duration, Instant},
};
#[cfg(feature = "center")]
use std::{collections::VecDeque, net::IpAddr, sync::Arc};
#[cfg(feature = "center")]
use tokio::sync::Semaphore;

#[cfg(feature = "center")]
pub(crate) struct Limits {
    pub source: RateLimit<IpAddr>,
    pub public: RateLimit<()>,
    login: Mutex<LoginWindows>,
    captcha: Mutex<LoginWindows>,
    pub login_lockout_audit: RateLimit<(String, IpAddr)>,
    pub metrics: RateLimit<IpAddr>,
    pub backup: Arc<Semaphore>,
    pub mfa: RateLimit<IpAddr>,
    pub me_auth: RateLimit<String>,
    pub passwords: Arc<Semaphore>,
    pub sync: RateLimit<String>,
    pub challenge: RateLimit<String>,
    pub list_networks: RateLimit<String>,
    pub switch_network: RateLimit<String>,
}

#[cfg(feature = "center")]
struct LoginWindows {
    attempts: HashMap<(String, IpAddr), VecDeque<Instant>>,
    sweep: Instant,
}

#[cfg(feature = "center")]
impl Default for Limits {
    fn default() -> Self {
        Self {
            source: RateLimit::new(60, Duration::from_millis(250)),
            public: RateLimit::new(256, Duration::from_millis(10)),
            login: Mutex::default(),
            captcha: Mutex::default(),
            login_lockout_audit: RateLimit::new(1, Duration::from_secs(60)),
            metrics: RateLimit::new(30, Duration::from_secs(1)),
            backup: Arc::new(Semaphore::new(1)),
            mfa: RateLimit::new(8, Duration::from_secs(10)),
            me_auth: RateLimit::new(8, Duration::from_secs(10)),
            passwords: Arc::new(Semaphore::new(8)),
            sync: RateLimit::new(6, Duration::from_secs(2)),
            challenge: RateLimit::new(6, Duration::from_secs(10)),
            list_networks: RateLimit::new(10, Duration::from_secs(2)),
            switch_network: RateLimit::new(3, Duration::from_secs(60)),
        }
    }
}

#[cfg(feature = "center")]
impl Limits {
    pub async fn take_login(
        &self,
        tenant: &str,
        ip: IpAddr,
        per_minute: u32,
        redis: Option<&Redis>,
    ) -> Result<()> {
        self.login
            .lock()
            .take((tenant.to_owned(), ip), per_minute)?;
        distributed(redis, "login", format!("{tenant}:{ip}"), per_minute, 60).await
    }

    pub async fn take_captcha(
        &self,
        tenant: &str,
        ip: IpAddr,
        per_minute: u32,
        redis: Option<&Redis>,
    ) -> Result<()> {
        self.captcha
            .lock()
            .take((tenant.to_owned(), ip), per_minute)?;
        distributed(redis, "captcha", format!("{tenant}:{ip}"), per_minute, 60).await
    }
}

#[cfg(feature = "center")]
impl Default for LoginWindows {
    fn default() -> Self {
        Self {
            attempts: HashMap::new(),
            sweep: Instant::now(),
        }
    }
}

#[cfg(feature = "center")]
impl LoginWindows {
    fn take(&mut self, key: (String, IpAddr), per_minute: u32) -> Result<()> {
        let now = Instant::now();
        if now >= self.sweep {
            self.attempts.retain(|_, entries| {
                entries
                    .back()
                    .is_some_and(|at| now.duration_since(*at) < Duration::from_secs(60))
            });
            self.sweep = now + Duration::from_secs(1);
        }
        if self.attempts.len() >= 8192 && !self.attempts.contains_key(&key) {
            return Err(RATE_LIMITED);
        }
        let attempts = self.attempts.entry(key).or_default();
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

#[cfg(feature = "center")]
async fn distributed(
    redis: Option<&Redis>,
    scope: &str,
    key: impl std::fmt::Display,
    limit: u32,
    seconds: u64,
) -> Result<()> {
    if let Some(redis) = redis
        && let Ok(count) = redis
            .increment(&format!("meshtern:rl:{scope}:{key}"), seconds)
            .await
        && count > u64::from(limit)
    {
        return Err(RATE_LIMITED);
    }
    Ok(())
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
    pub(crate) fn new(burst: u32, interval: Duration) -> Self {
        Self {
            burst,
            interval,
            state: Mutex::new(Buckets {
                next: HashMap::new(),
                sweep: Instant::now(),
            }),
        }
    }

    #[cfg(feature = "center")]
    pub async fn take_shared(
        &self,
        key: K,
        redis: Option<&Redis>,
        scope: &str,
        name: impl std::fmt::Display,
    ) -> Result<()> {
        self.take(key)?;
        let window = self.interval * self.burst;
        distributed(
            redis,
            scope,
            name,
            self.burst,
            window.as_millis().div_ceil(1000) as u64,
        )
        .await
    }

    #[cfg(feature = "center")]
    pub fn take(&self, key: K) -> Result<()> {
        self.allow(key, Instant::now())
            .then_some(())
            .ok_or(RATE_LIMITED)
    }

    pub(crate) fn has_budget(&self, key: &K, now: Instant) -> bool {
        let buckets = self.state.lock();
        let due = buckets.next.get(key).copied().unwrap_or(now);
        now.max(due) + self.interval <= now + self.interval * self.burst
    }

    pub(crate) fn allow(&self, key: K, now: Instant) -> bool {
        let mut buckets = self.state.lock();
        if now >= buckets.sweep {
            buckets.next.retain(|_, due| *due > now);
            buckets.sweep = now + Duration::from_secs(1);
        }
        if buckets.next.len() >= 8192 && !buckets.next.contains_key(&key) {
            return false;
        }
        // Each accepted request consumes one refill interval. A rejection never extends the wait.
        let due = buckets.next.entry(key).or_insert(now);
        let next = now.max(*due) + self.interval;
        if next > now + self.interval * self.burst {
            return false;
        }
        *due = next;
        true
    }
}

#[cfg(all(test, feature = "center"))]
mod tests {
    use super::*;

    #[test]
    fn bursts_are_isolated_and_rejections_do_not_extend_the_wait() {
        let limit = RateLimit::new(2, Duration::from_secs(1));
        let now = Instant::now();
        assert!(limit.allow("one", now));
        assert!(limit.allow("one", now));
        assert!(!limit.allow("one", now));
        assert!(limit.allow("two", now));
        let next = now + Duration::from_secs(1);
        assert!(limit.allow("one", next));
        assert!(!limit.allow("one", next));
        assert!(limit.allow("three", next + Duration::from_secs(2)));
        assert_eq!(limit.state.lock().next.len(), 1);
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
