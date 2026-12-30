use crate::{
    auth::{self, Actor},
    control::Center,
    error::{MISSING, Result, conflict, invalid},
    policy::Transport,
    satellites::https_url,
    store::{advance, audit, audit_event, audit_source_ip, json_column, now},
};
use anyhow::Context;
use ipnet::IpNet;
use reqwest::Url;
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Arc,
};

pub fn parse_proxies(input: &str) -> anyhow::Result<Arc<[IpNet]>> {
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

pub(crate) struct Settings {
    pub public_url: Option<Url>,
    pub public_grpc: Option<Url>,
    pub trusted_proxies: Arc<[IpNet]>,
    pub captcha_mode: String,
    pub captcha_threshold: u32,
    require_admin_mfa: bool,
    min_password_len: u32,
    session_ttl_hours: u32,
    pub default_transports: BTreeSet<Transport>,
    max_lease_secs: u32,
    default_approval: String,
    default_language: String,
    default_timezone: String,
    pub max_enrollment_key_ttl_secs: u32,
    pub login_rate_per_min: u32,
    pub oidc_enabled: bool,
    audit_retention_days: u32,
    pub auto_rotate_certs: bool,
    updated_at: i64,
}

pub(crate) type Runtime = BTreeMap<String, Arc<Settings>>;

impl Center {
    fn load_settings(&self, db: &Connection) -> Result<Runtime> {
        let mut query = db.prepare_cached(
            "SELECT tenant,public_url,public_grpc,trusted_proxies,captcha_mode,captcha_threshold,
                    require_admin_mfa,min_password_len,session_ttl_hours,default_transports,
                    max_lease_secs,default_approval,default_language,oidc_enabled,updated_at,
                    default_timezone,max_enrollment_key_ttl_secs,login_rate_per_min,audit_retention_days,auto_rotate_certs
             FROM settings",
        )?;
        let mut rows = query.query([])?;
        let mut result = Runtime::new();
        while let Some(row) = rows.next()? {
            let endpoint = |index, default: &Option<Url>| -> Result<Option<Url>> {
                let value: Option<String> = row.get(index)?;
                Ok(value
                    .as_deref()
                    .map(https_url)
                    .transpose()?
                    .or_else(|| default.clone()))
            };
            let proxies: String = row.get(3)?;
            let settings = Settings {
                public_url: endpoint(1, &self.public_url)?,
                public_grpc: endpoint(2, &self.public_grpc)?,
                trusted_proxies: match proxies.is_empty() {
                    true => self.trusted_proxies.clone(),
                    false => json_column::<Vec<IpNet>>(row, 3)?.into(),
                },
                captcha_mode: row.get(4)?,
                captcha_threshold: row.get(5)?,
                require_admin_mfa: row.get(6)?,
                min_password_len: row.get(7)?,
                session_ttl_hours: row.get(8)?,
                default_transports: json_column(row, 9)?,
                max_lease_secs: row.get(10)?,
                default_approval: row.get(11)?,
                default_language: row.get(12)?,
                oidc_enabled: row.get(13)?,
                updated_at: row.get(14)?,
                default_timezone: row.get(15)?,
                max_enrollment_key_ttl_secs: row.get(16)?,
                login_rate_per_min: row.get(17)?,
                audit_retention_days: row.get(18)?,
                auto_rotate_certs: row.get(19)?,
            };
            result.insert(row.get(0)?, Arc::new(settings));
        }
        Ok(result)
    }

    pub(crate) fn runtime(&self) -> Result<parking_lot::MappedRwLockReadGuard<'_, Runtime>> {
        let mut guard = self.settings.read();
        if guard.is_none() {
            drop(guard);
            let mut slot = self.settings.write();
            if slot.is_none() {
                *slot = Some(self.store.read(|db| self.load_settings(db))?);
            }
            guard = parking_lot::RwLockWriteGuard::downgrade(slot);
        }
        Ok(parking_lot::RwLockReadGuard::map(guard, |v| {
            v.as_ref().unwrap()
        }))
    }

    pub(crate) fn tenant_settings(&self, t: &str) -> Result<Arc<Settings>> {
        self.runtime()?.get(t).cloned().ok_or(MISSING)
    }

    pub(crate) fn update_settings(&self, actor: &Actor, input: Update) -> Result<Value> {
        actor.require_global("settings:write")?;
        let t = &actor.tenant;
        let mut slot = self.settings.write();
        let (updated, response) = self.store.change(|db| {
            let current = self.load_settings(db)?;
            input.save(db, actor, current.get(t).ok_or(MISSING)?)?;
            let updated = self.load_settings(db)?;
            let response = updated[t].payload(db, t)?;
            Ok((updated, response))
        })?;
        *slot = Some(updated);
        Ok(response)
    }
}

impl Settings {
    pub(crate) fn grpc_address(&self) -> Option<String> {
        self.public_grpc
            .as_ref()
            .map(|url| url.as_str().trim_end_matches('/').to_owned())
    }

    pub(crate) fn endpoints(&self) -> Value {
        let address = |url: &Url| url.as_str().trim_end_matches('/').to_owned();
        json!({
            "public_url": self.public_url.as_ref().map(address),
            "public_grpc": self.grpc_address(),
        })
    }

    pub(crate) fn defaults(&self) -> Value {
        json!({
            "default_transports": self.default_transports,
            "max_lease_secs": self.max_lease_secs,
            "default_approval": self.default_approval,
            "default_language": self.default_language,
            "default_timezone": self.default_timezone,
            "max_enrollment_key_ttl_secs": self.max_enrollment_key_ttl_secs,
        })
    }

    pub(crate) fn payload(&self, db: &Connection, t: &str) -> Result<Value> {
        let (organization, configured): (String, bool) = db.query_row(
            "SELECT name,EXISTS(SELECT 1 FROM provider WHERE tenant=t.id) FROM tenant t WHERE id=?",
            [t],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut response = json!({
            "organization": organization,
            "version": env!("CARGO_PKG_VERSION"),
            "oidc_configured": configured,
            "trusted_proxies": self.trusted_proxies.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
            "captcha_mode": self.captcha_mode,
            "captcha_threshold": self.captcha_threshold,
            "require_admin_mfa": self.require_admin_mfa,
            "min_password_len": self.min_password_len,
            "session_ttl_hours": self.session_ttl_hours,
            "login_rate_per_min": self.login_rate_per_min,
            "oidc_enabled": self.oidc_enabled,
            "audit_retention_days": self.audit_retention_days,
            "auto_rotate_certs":self.auto_rotate_certs,
            "updated_at": self.updated_at,
        });
        for fields in [self.endpoints(), self.defaults()] {
            response
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
        }
        Ok(response)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    organization: Option<String>,
    #[serde(default, deserialize_with = "endpoint_override")]
    public_url: Option<String>,
    #[serde(default, deserialize_with = "endpoint_override")]
    public_grpc: Option<String>,
    trusted_proxies: Option<String>,
    captcha_mode: Option<String>,
    captcha_threshold: Option<u32>,
    require_admin_mfa: Option<bool>,
    min_password_len: Option<u32>,
    session_ttl_hours: Option<u32>,
    default_transports: Option<BTreeSet<Transport>>,
    max_lease_secs: Option<u32>,
    default_approval: Option<String>,
    default_language: Option<String>,
    default_timezone: Option<String>,
    max_enrollment_key_ttl_secs: Option<u32>,
    login_rate_per_min: Option<u32>,
    oidc_enabled: Option<bool>,
    audit_retention_days: Option<u32>,
    auto_rotate_certs: Option<bool>,
}

fn endpoint_override<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Ok(Some(Option::<String>::deserialize(d)?.unwrap_or_default()))
}

impl Update {
    fn save(self, db: &Connection, actor: &Actor, current: &Settings) -> Result<()> {
        if self
            .captcha_mode
            .as_deref()
            .is_some_and(|v| !matches!(v, "off" | "on_failure" | "always"))
            || self
                .captcha_threshold
                .is_some_and(|v| !(1..=20).contains(&v))
            || self
                .min_password_len
                .is_some_and(|v| !(8..=128).contains(&v))
            || self
                .session_ttl_hours
                .is_some_and(|v| !(1..=720).contains(&v))
            || self
                .max_lease_secs
                .is_some_and(|v| !(1..=2_592_000).contains(&v))
            || self
                .default_transports
                .as_ref()
                .is_some_and(BTreeSet::is_empty)
            || self
                .default_approval
                .as_deref()
                .is_some_and(|v| !matches!(v, "manual" | "auto" | "deny"))
            || self
                .default_language
                .as_deref()
                .is_some_and(|v| !matches!(v, "zh-CN" | "en-US"))
            || self
                .default_timezone
                .as_ref()
                .is_some_and(|v| v.parse::<chrono_tz::Tz>().is_err())
            || self
                .max_enrollment_key_ttl_secs
                .is_some_and(|v| !(300..=2_592_000).contains(&v))
            || self
                .login_rate_per_min
                .is_some_and(|v| !(5..=300).contains(&v))
            || self
                .audit_retention_days
                .is_some_and(|v| !(7..=3650).contains(&v))
        {
            return Err(invalid("INVALID_SETTINGS"));
        }
        let proxies = self
            .trusted_proxies
            .as_deref()
            .map(parse_proxies)
            .transpose()
            .map_err(|_| invalid("INVALID_TRUSTED_PROXIES"))?;
        let proxies = proxies.filter(|value| value != &current.trusted_proxies);
        let change_mfa = self
            .require_admin_mfa
            .is_some_and(|v| v != current.require_admin_mfa);
        let change_oidc = self.oidc_enabled.is_some_and(|v| v != current.oidc_enabled);
        if proxies.is_some()
            || change_mfa
            || change_oidc
            || self
                .captcha_mode
                .as_ref()
                .is_some_and(|v| v != &current.captcha_mode)
            || self
                .captcha_threshold
                .is_some_and(|v| v != current.captcha_threshold)
            || self
                .min_password_len
                .is_some_and(|v| v != current.min_password_len)
            || self
                .session_ttl_hours
                .is_some_and(|v| v != current.session_ttl_hours)
            || self
                .login_rate_per_min
                .is_some_and(|v| v != current.login_rate_per_min)
            || self
                .auto_rotate_certs
                .is_some_and(|v| v != current.auto_rotate_certs)
        {
            actor.require_global("settings:admin")?;
        }
        let retention = self
            .audit_retention_days
            .filter(|days| *days != current.audit_retention_days);
        if retention.is_some() {
            actor
                .require_global("audit:admin")
                .or_else(|_| actor.require_global("settings:admin"))?;
        }
        let t = &actor.tenant;
        if let Some(name) = self.organization {
            auth::label(&name)?;
            db.execute("UPDATE tenant SET name=? WHERE id=?", params![name, t])?;
        }
        if change_mfa && self.require_admin_mfa == Some(true) {
            if !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM account WHERE tenant=? AND role='admin' AND active=1
                 AND (expires IS NULL OR expires>?) AND totp IS NOT NULL)",
                params![t, now()],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(conflict("ADMIN_MFA_NOT_CONFIGURED"));
            }
            db.execute(
                "DELETE FROM session WHERE tenant=?1 AND mfa=0 AND account IN
                 (SELECT id FROM account WHERE tenant=?1 AND role='admin')",
                [t],
            )?;
        }
        if change_oidc && self.oidc_enabled == Some(false) {
            db.execute("DELETE FROM oidc_flow WHERE tenant=?", [t])?;
            db.execute("DELETE FROM session WHERE tenant=? AND method='oidc'", [t])?;
        }
        if self.max_lease_secs.is_some() {
            advance(db, t)?;
        }
        db.execute(
            "UPDATE settings SET public_url=nullif(coalesce(?,public_url),''),
             public_grpc=nullif(coalesce(?,public_grpc),''),trusted_proxies=coalesce(?,trusted_proxies),
             captcha_mode=coalesce(?,captcha_mode),captcha_threshold=coalesce(?,captcha_threshold),
             require_admin_mfa=coalesce(?,require_admin_mfa),min_password_len=coalesce(?,min_password_len),
             session_ttl_hours=coalesce(?,session_ttl_hours),default_transports=coalesce(?,default_transports),
             max_lease_secs=coalesce(?,max_lease_secs),default_approval=coalesce(?,default_approval),
             default_language=coalesce(?,default_language),oidc_enabled=coalesce(?,oidc_enabled),
             default_timezone=coalesce(?,default_timezone),
             max_enrollment_key_ttl_secs=coalesce(?,max_enrollment_key_ttl_secs),
             login_rate_per_min=coalesce(?,login_rate_per_min),
             audit_retention_days=coalesce(?,audit_retention_days),
             auto_rotate_certs=coalesce(?,auto_rotate_certs),
             updated_at=? WHERE tenant=?",
            params![
                self.public_url, self.public_grpc, proxies.as_deref().map(serde_json::to_string).transpose()?,
                self.captcha_mode, self.captcha_threshold, self.require_admin_mfa, self.min_password_len,
                self.session_ttl_hours, self.default_transports.map(|v| serde_json::to_string(&v)).transpose()?,
                self.max_lease_secs, self.default_approval, self.default_language, self.oidc_enabled,
                self.default_timezone, self.max_enrollment_key_ttl_secs, self.login_rate_per_min, self.audit_retention_days, self.auto_rotate_certs, now(), t,
            ],
        )?;
        if let Some(days) = retention {
            prune_audit(db, t, days, &actor.id)?;
        }
        audit(db, t, &actor.id, "settings.updated", t)
    }
}

impl Center {
    pub(crate) fn prune_expired_audit(&self) -> Result<()> {
        self.store.write(|db| {
            let mut query = db.prepare_cached(
                "SELECT s.tenant,s.audit_retention_days FROM settings s
                 JOIN tenant t ON s.tenant=t.id WHERE t.status='active'",
            )?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                prune_audit(db, &row.get::<_, String>(0)?, row.get(1)?, "system")?;
            }
            Ok(())
        })
    }
}

fn prune_audit(db: &Connection, tenant: &str, retention_days: u32, actor: &str) -> Result<()> {
    let deleted = db.execute(
        "DELETE FROM audit WHERE tenant=? AND at_ms<?",
        params![tenant, now() - i64::from(retention_days) * 86_400_000],
    )?;
    if deleted > 0 {
        audit_event(
            db,
            tenant,
            actor,
            "audit.pruned",
            tenant,
            "ok",
            &audit_source_ip(),
            &json!({"retention_days":retention_days, "deleted":deleted}),
        )?;
    }
    Ok(())
}
