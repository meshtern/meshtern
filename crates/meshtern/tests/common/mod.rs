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
        Issuer::init(dir.path(), vec!["localhost".into()])?;
        Self::organization(store, Arc::new(dir), "Acme", cidr)
    }

    pub fn organization(store: Store, dir: Arc<TempDir>, name: &str, cidr: &str) -> Result<Self> {
        let ca = Issuer::load(dir.path())?;
        let admin = create_tenant(
            &store,
            TenantInput {
                name: name.into(),
                login: "owner".into(),
                password: id(),
            },
            name,
        )?;
        let network = store.change(|db| {
            network::create(
                db,
                &admin,
                NetworkInput {
                    name: "office".into(),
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
                    expires: now() + 60_000,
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
