#[cfg(feature = "center")]
use crate::store::{digest, directory, secret, write_file};
use anyhow::Result;
#[cfg(feature = "center")]
use anyhow::ensure;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
#[cfg(feature = "center")]
use rcgen::{
    BasicConstraints, Certificate, CertificateSigningRequestParams, ExtendedKeyUsagePurpose, IsCa,
    KeyUsagePurpose, PublicKeyData,
};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use ring::signature::Ed25519KeyPair;
#[cfg(feature = "center")]
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use snow::Builder;
use std::net::SocketAddr;
#[cfg(feature = "center")]
use std::{fs, path::Path};
use time::{Duration, OffsetDateTime};

pub fn noise() -> Builder<'static> {
    Builder::new(
        "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .expect("fixed Noise suite"),
    )
}

pub fn tunnel_host(device: &str) -> String {
    format!("{device}.meshtern.invalid")
}

fn params(name: &str, hosts: Vec<String>) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(hosts)?;
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    p.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(365);
    Ok(p)
}

#[cfg(feature = "center")]
#[derive(Serialize, Deserialize)]
struct Secrets {
    ca: String,
    signing: String,
    data: String,
    public: String,
    operator_hash: String,
}

#[cfg(feature = "center")]
pub struct Issuer {
    ca: Certificate,
    pub(crate) ca_pem: String,
    ca_key: KeyPair,
    data: Vec<u8>,
    pub public: String,
    pub signer: jsonwebtoken::EncodingKey,
    pub verify_key: String,
    pub operator_hash: String,
}

#[cfg(feature = "center")]
impl Issuer {
    pub fn init(home: &Path, hosts: Vec<String>) -> Result<()> {
        directory(home)?;
        ensure!(!home.join("issuer.json").exists(), "Already initialized");
        let key = KeyPair::generate()?;
        let mut authority = params("MeshTern device authority", vec![])?;
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        authority.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
        authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = authority.self_signed(&key)?;
        let server = KeyPair::generate()?;
        let mut leaf = params("MeshTern", hosts)?;
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = leaf.signed_by(&server, &ca, &key)?;
        let data = noise().generate_keypair()?;
        let operator = secret();
        let secrets = Secrets {
            ca: key.serialize_pem(),
            signing: KeyPair::generate_for(&PKCS_ED25519)?.serialize_pem(),
            data: B64.encode(data.private),
            public: B64.encode(data.public),
            operator_hash: digest(&operator),
        };
        write_file(&home.join("issuer.json"), serde_json::to_vec(&secrets)?)?;
        write_file(&home.join("operator.token"), format!("{operator}\n"))?;
        write_file(&home.join("ca.pem"), ca.pem())?;
        write_file(&home.join("server.key"), server.serialize_pem())?;
        write_file(&home.join("server.pem"), cert.pem())
    }

    pub fn load(home: &Path) -> Result<Self> {
        let secrets: Secrets = serde_json::from_slice(&fs::read(home.join("issuer.json"))?)?;
        let ca_key = KeyPair::from_pem(&secrets.ca)?;
        let ca_pem = fs::read_to_string(home.join("ca.pem"))?;
        let ca = CertificateParams::from_ca_cert_pem(&ca_pem)?.self_signed(&ca_key)?;
        let signing = KeyPair::from_pem(&secrets.signing)?;
        Ok(Self {
            ca,
            ca_pem,
            ca_key,
            data: B64.decode(secrets.data)?,
            public: secrets.public,
            signer: jsonwebtoken::EncodingKey::from_ed_pem(secrets.signing.as_bytes())?,
            verify_key: signing.public_key_pem(),
            operator_hash: secrets.operator_hash,
        })
    }

    pub fn issue(&self, csr: &str, device: &str) -> Result<(String, String)> {
        let mut request = CertificateSigningRequestParams::from_pem(csr)?;
        let mut leaf = params(device, vec![])?;
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        request.params = leaf;
        let cert = request.signed_by(&self.ca, &self.ca_key)?;
        Ok((cert.pem(), digest(cert.der())))
    }

    pub fn tunnel_certificate(&self, csr: &str, device: &str) -> Result<String> {
        let mut request = CertificateSigningRequestParams::from_pem(csr)?;
        let mut leaf = params(device, vec![tunnel_host(device)])?;
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        request.params = leaf;
        Ok(request.signed_by(&self.ca, &self.ca_key)?.pem())
    }

    pub fn verify(&self, proof: &Proof, previous: Option<(&str, &str)>) -> Result<()> {
        let transcript = proof.transcript()?;
        check_control(&proof.intent.csr, &transcript, &proof.control)?;
        self.check_data(&transcript, &proof.intent.data_key, &proof.data)?;
        if let Some((csr, data_key)) = previous {
            check_control(csr, &transcript, &proof.old_control)?;
            self.check_data(&transcript, data_key, &proof.old_data)?;
        }
        Ok(())
    }

    fn check_data(&self, context: &[u8], expected: &str, proof: &str) -> Result<()> {
        let mut state = noise()
            .local_private_key(&self.data)?
            .prologue(context)?
            .build_responder()?;
        state.read_message(&B64.decode(proof)?, &mut [])?;
        ensure!(
            state.get_remote_static() == Some(B64.decode(expected)?.as_slice()),
            "Unbound key"
        );
        Ok(())
    }
}

#[cfg(feature = "center")]
fn check_control(csr: &str, message: &[u8], signature: &str) -> Result<()> {
    let request = CertificateSigningRequestParams::from_pem(csr)?;
    ensure!(
        request.public_key.algorithm() == &PKCS_ED25519,
        "Ed25519 required"
    );
    UnparsedPublicKey::new(&ED25519, request.public_key.der_bytes())
        .verify(message, &B64.decode(signature)?)
        .map_err(|_| anyhow::anyhow!("Invalid control proof"))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Keys {
    pub control: String,
    pub data: String,
    pub public: String,
    pub csr: String,
}

impl Keys {
    pub fn generate() -> Result<Self> {
        let key = KeyPair::generate_for(&PKCS_ED25519)?;
        let csr = params("MeshTern device", vec![])?
            .serialize_request(&key)?
            .pem()?;
        let data = noise().generate_keypair()?;
        Ok(Self {
            control: key.serialize_pem(),
            data: B64.encode(data.private),
            public: B64.encode(data.public),
            csr,
        })
    }

    fn sign(&self, context: &[u8], recipient: &str) -> Result<(String, String)> {
        let key = KeyPair::from_pem(&self.control)?;
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(key.serialized_der())
            .map_err(|_| anyhow::anyhow!("Invalid control key"))?;
        let data = B64.decode(&self.data)?;
        let remote = B64.decode(recipient)?;
        let mut state = noise()
            .local_private_key(&data)?
            .remote_public_key(&remote)?
            .prologue(context)?
            .build_initiator()?;
        let mut buf = [0; 128];
        let n = state.write_message(&[], &mut buf)?;
        Ok((B64.encode(pair.sign(context)), B64.encode(&buf[..n])))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub request: String,
    pub name: String,
    pub os: String,
    pub version: String,
    pub endpoint: Option<SocketAddr>,
    pub data_key: String,
    pub csr: String,
    pub rotation: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: String,
    pub public: String,
    pub epoch: u64,
}

#[derive(Serialize, Deserialize)]
pub struct Proof {
    pub intent: Intent,
    pub nonce: String,
    pub epoch: u64,
    pub credential: String,
    pub control: String,
    pub data: String,
    pub old_control: String,
    pub old_data: String,
}

impl Proof {
    fn transcript(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "meshtern/enroll/v1",
            &self.intent,
            &self.nonce,
            self.epoch,
            &self.credential,
        ))?)
    }

    pub fn create(
        intent: Intent,
        credential: String,
        challenge: Challenge,
        keys: &Keys,
        previous: Option<&Keys>,
    ) -> Result<Self> {
        let mut proof = Self {
            intent,
            nonce: challenge.nonce,
            epoch: challenge.epoch,
            credential,
            control: String::new(),
            data: String::new(),
            old_control: String::new(),
            old_data: String::new(),
        };
        let transcript = proof.transcript()?;
        (proof.control, proof.data) = keys.sign(&transcript, &challenge.public)?;
        if let Some(old) = previous {
            (proof.old_control, proof.old_data) = old.sign(&transcript, &challenge.public)?;
        }
        Ok(proof)
    }
}
