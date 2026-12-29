use anyhow::Result;
use meshtern::{
    auth::{Actor, TenantInput, create_tenant},
    enroll::{self, KeyInput, Registration},
    identity::{Intent, Issuer, Keys, Proof},
    network::{self, NetworkInput, PoolInput},
    store::{Store, id, now},
};
use std::sync::Arc;
use tempfile::TempDir;

pub struct Lab {
    pub store: Store,
    pub ca: Issuer,
    pub admin: Actor,
    pub network: String,
    pub _dir: Arc<TempDir>,
}

impl Lab {
    pub fn new(cidr: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let store = Store::create(dir.path())?;
        Issuer::init(dir.path(), vec!["localhost".into(), "127.0.0.1".into()])?;
        let admin = create_tenant(
            &store,
            TenantInput {
                name: "Acme".into(),
                login: "owner".into(),
                password: id(),
            },
            "Acme",
        )?;
        Self::with_admin(store, Arc::new(dir), admin, cidr)
    }

    // Reproduce a pre-upgrade database with a second tenant for isolation tests.
    #[allow(
        dead_code,
        reason = "Only management and scale tests use multiple tenants"
    )]
    pub fn organization(store: Store, dir: Arc<TempDir>, name: &str, cidr: &str) -> Result<Self> {
        let tenant = id();
        let owner = id();
        let admin = store.change(|db| {
            db.execute(
                "INSERT INTO tenant(id,name,creation,digest) VALUES(?1,?2,?2,?1)",
                [tenant.as_str(), name],
            )?;
            db.execute(
                "INSERT INTO rbac_role(tenant,id,name,builtin,permissions,resource_scopes,updated_at)
                 SELECT ?1,id,name,builtin,permissions,resource_scopes,updated_at
                 FROM rbac_role WHERE builtin=1 AND tenant=(SELECT id FROM tenant WHERE name='Acme')",
                [&tenant],
            )?;
            db.execute(
                "INSERT INTO account(tenant,id,login,role,groups_json,scope_json)
                 VALUES(?,?,'owner','admin','[]','[]')",
                [&tenant, &owner],
            )?;
            meshtern::auth::account(db, &tenant, &owner)
        })?;
        Self::with_admin(store, dir, admin, cidr)
    }

    fn with_admin(store: Store, dir: Arc<TempDir>, admin: Actor, cidr: &str) -> Result<Self> {
        let ca = Issuer::load(dir.path())?;
        let network = store.change(|db| {
            network::create(
                db,
                &admin,
                NetworkInput {
                    name: "office".into(),
                    initial_policy: Default::default(),
                    pool: PoolInput {
                        cidr: cidr.parse().unwrap(),
                        expand: None,
                        group: String::new(),
                    },
                },
            )
        })?;
        Ok(Self {
            store,
            ca,
            admin,
            network,
            _dir: dir,
        })
    }

    pub fn key(&self, uses: u32, kind: &str) -> Result<String> {
        Ok(self.store.change(|db| {
            enroll::issue_key(
                db,
                &self.admin,
                &KeyInput {
                    owner: self.admin.id.clone(),
                    networks: [self.network.clone()].into(),
                    kind: kind.into(),
                    expires: Some(now() + 60_000),
                    uses,
                    manual: false,
                },
            )
        })?)
    }

    pub fn register(&self, key: &str, keys: &Keys, request: &str) -> Result<Registration> {
        let body = Intent {
            tenant: Some(self.admin.tenant.clone()),
            request: request.into(),
            name: request.into(),
            os: "linux".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            endpoint: None,
            data_key: keys.public.clone(),
            csr: keys.csr.clone(),
            rotation: None,
        };
        let challenge = enroll::challenge(&self.store, &self.ca)?;
        Ok(enroll::register(
            &self.store,
            &self.ca,
            Proof::create(body, key.into(), challenge, keys, None)?,
        )?)
    }
}
