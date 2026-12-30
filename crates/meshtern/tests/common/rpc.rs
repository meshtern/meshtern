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
        Ok(self.start_with_center().await?.0)
    }

    pub async fn start_with_center(&self) -> Result<(Remote, Center)> {
        control::configure_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let home = self._dir.path();
        let issuer = Issuer::load(home)?;
        let url = format!("https://localhost:{}", listener.local_addr()?.port());
        let http = TcpListener::bind("127.0.0.1:0").await?;
        let https = format!("https://localhost:{}", http.local_addr()?.port());
        let mut center = Center::new(self.store.clone(), issuer);
        center.control_port = listener.local_addr()?.port();
        tokio::spawn(meshtern::api::listen(
            center.clone(),
            home.into(),
            http,
            None,
            false,
        ));
        tokio::spawn(control::listen(center.clone(), home.into(), listener));
        Ok((
            Remote {
                https,
                grpc: url,
                ca: std::fs::read_to_string(home.join("ca.pem"))?,
            },
            center,
        ))
    }

    pub fn profile(&self, remote: &Remote, key: &str, name: &str) -> Result<Profile> {
        let keys = Keys::generate()?;
        let registration = self.register(key, &keys, name)?;
        let intent = Intent {
            tenant: Some(self.admin.tenant.clone()),
            name: name.into(),
            os: "linux".into(),
            version: env!("CARGO_PKG_VERSION").into(),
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
