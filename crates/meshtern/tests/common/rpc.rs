use super::Lab;
use anyhow::Result;
use meshtern::{
    client::{Profile, Remote},
    control::{self, Center},
    identity::{Intent, Issuer, Keys},
};
use tokio::net::TcpListener;

impl Lab {
    pub async fn start(&self) -> Result<Remote> {
        control::configure_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let home = self._dir.path();
        let issuer = Issuer::load(home)?;
        let url = format!("https://localhost:{}", listener.local_addr()?.port());
        tokio::spawn(control::listen(
            Center::new(self.store.clone(), issuer),
            home.into(),
            listener,
        ));
        Ok(Remote {
            https: url.clone(),
            grpc: url,
            ca: std::fs::read_to_string(home.join("ca.pem"))?,
        })
    }

    pub fn profile(&self, remote: &Remote, key: &str, name: &str) -> Result<Profile> {
        let keys = Keys::generate()?;
        let registration = self.register(key, &keys, name)?;
        let intent = Intent {
            tenant: self.admin.tenant.clone(),
            name: name.into(),
            os: "linux".into(),
            version: "0.2.0".into(),
            csr: keys.csr.clone(),
            data_key: keys.public.clone(),
            request: name.into(),
            endpoint: None,
            rotation: None,
        };
        Ok(Profile {
            keys,
            intent,
            registration,
            remote: remote.clone(),
        })
    }
}
