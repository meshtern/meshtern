#[cfg(feature = "center")]
use crate::store::{digest, directory, secret, write_file};
use anyhow::Result;
#[cfg(feature = "center")]
use anyhow::ensure;
#[cfg(any(feature = "center", feature = "wireguard"))]
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
#[cfg(feature = "center")]
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ED25519, PublicKeyData,
};
#[cfg(feature = "center")]
use ring::signature::{ED25519, UnparsedPublicKey};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rustls::pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use snow::Builder;
use std::net::SocketAddr;
#[cfg(feature = "center")]
use std::{fs, path::Path};
#[cfg(feature = "center")]
use time::{Duration, OffsetDateTime};

#[cfg(any(feature = "center", feature = "wireguard"))]
pub(crate) fn wireguard_public(private: [u8; 32]) -> String {
    B64_STANDARD
        .encode(curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(private).to_bytes())
}

#[cfg(any(feature = "center", feature = "wireguard"))]
pub(crate) fn wireguard_key(value: &str) -> Option<[u8; 32]> {
    use curve25519_dalek::montgomery::MontgomeryPoint;

    const MODULUS: [u8; 32] = {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };
    let bytes: [u8; 32] = B64_STANDARD.decode(value).ok()?.try_into().ok()?;
    if bytes.iter().rev().ge(MODULUS.iter().rev()) {
        return None;
    }
    // Clamping sets bit 254, so this fixed public scalar clears the cofactor.
    (MontgomeryPoint(bytes).mul_clamped([0; 32]).to_bytes() != [0; 32]).then_some(bytes)
}

#[cfg(all(test, any(feature = "center", feature = "wireguard")))]
#[test]
fn wireguard_keys_must_be_canonical_and_contributory() {
    for key in [
        "4Ot6fDtBuK4WVuP68Z/EatoJjeucMrH9hmIFFl9JuAA=",
        "X5yVvKNQjCSx0LFVnIPvWwREXMRYHI6G2CJO3dCfEVc=",
    ] {
        assert_eq!(wireguard_key(key), None);
    }
    for (low, high) in [(0, 0), (1, 0), (0, 0x80)] {
        let mut key = [0; 32];
        key[0] = low;
        key[31] = high;
        assert_eq!(wireguard_key(&B64_STANDARD.encode(key)), None);
    }
    for low in [0xec, 0xed, 0xee, 0xff] {
        let mut key = [0xff; 32];
        key[0] = low;
        key[31] = 0x7f;
        assert_eq!(wireguard_key(&B64_STANDARD.encode(key)), None);
    }
    let public = wireguard_public(rand::random());
    let mut key = wireguard_key(&public).unwrap();
    assert_eq!(B64_STANDARD.encode(key), public);
    key[31] |= 0x80;
    assert_eq!(wireguard_key(&B64_STANDARD.encode(key)), None);
}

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

#[cfg(feature = "center")]
#[derive(Debug, Serialize)]
pub struct CertMeta {
    pub fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub days_remaining: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<String>,
}

#[cfg(feature = "center")]
pub fn cert_metadata(pem: &str) -> Result<CertMeta> {
    use rustls::pki_types::CertificateDer;
    use sha2::{Digest, Sha256};
    let der = CertificateDer::from_pem_slice(pem.as_bytes())?;
    let cert = CertificateParams::from_ca_cert_der(&der)?;
    let not_after = cert.not_after.unix_timestamp() * 1000;
    Ok(CertMeta {
        fingerprint: format!("{:x}", Sha256::digest(der)),
        not_before: cert.not_before.unix_timestamp() * 1000,
        not_after,
        days_remaining: (not_after - crate::store::now()).div_euclid(86_400_000),
        sans: cert
            .subject_alt_names
            .into_iter()
            .filter_map(|name| match name {
                rcgen::SanType::DnsName(value) => Some(value.to_string()),
                rcgen::SanType::IpAddress(ip) => Some(ip.to_string()),
                _ => None,
            })
            .collect(),
    })
}

#[cfg(feature = "center")]
fn server_hosts(hosts: Vec<String>) -> Result<Vec<String>> {
    ensure!((1..=32).contains(&hosts.len()), "INVALID_HOSTS");
    let mut result = Vec::new();
    for host in hosts {
        let host = host.trim();
        let host = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => {
                ensure!(
                    host.len() <= 253
                        && host.split('.').all(|part| (1..=63).contains(&part.len())
                            && !part.starts_with('-')
                            && !part.ends_with('-')
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
                        && host.bytes().any(|b| b.is_ascii_alphabetic()),
                    "INVALID_HOSTS"
                );
                host.to_ascii_lowercase()
            }
        };
        if !result.contains(&host) {
            result.push(host);
        }
    }
    Ok(result)
}

#[cfg(feature = "center")]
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

    pub fn reissue_server(&self, home: &Path, hosts: Vec<String>) -> Result<CertMeta> {
        let mut leaf = params("MeshTern", server_hosts(hosts)?)?;
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate()?;
        let pem = leaf.signed_by(&key, &self.ca, &self.ca_key)?.pem();
        let meta = cert_metadata(&pem)?;
        let path = home.join("server.key");
        let prior = fs::read(&path)?;
        write_file(&path, key.serialize_pem())?;
        if let Err(error) = write_file(&home.join("server.pem"), pem) {
            write_file(&path, prior)?;
            return Err(error);
        }
        Ok(meta)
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

fn pem(label: &str, der: &[u8]) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in der.chunks(48) {
        base64::engine::general_purpose::STANDARD.encode_string(chunk, &mut out);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

impl Keys {
    pub fn generate() -> Result<Self> {
        let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .map_err(|_| anyhow::anyhow!("Control key generation failed"))?;
        let pair = Ed25519KeyPair::from_pkcs8(key.as_ref())
            .map_err(|_| anyhow::anyhow!("Invalid control key"))?;
        // PKCS#10 with an empty subject and attributes. The issuer assigns the device name.
        let algorithm = b"\x30\x05\x06\x03\x2b\x65\x70";
        let info = [
            b"\x30\x33\x02\x01\x00\x30\x00\x30\x2a".as_slice(),
            algorithm,
            b"\x03\x21\x00",
            pair.public_key().as_ref(),
            b"\xa0\x00",
        ]
        .concat();
        let signature = pair.sign(&info);
        let request = [
            b"\x30\x7f".as_slice(),
            &info,
            algorithm,
            b"\x03\x41\x00",
            signature.as_ref(),
        ]
        .concat();
        let csr = pem("CERTIFICATE REQUEST", &request);
        let data = noise().generate_keypair()?;
        Ok(Self {
            control: pem("PRIVATE KEY", key.as_ref()),
            data: B64.encode(data.private),
            public: B64.encode(data.public),
            csr,
        })
    }

    fn sign(&self, context: &[u8], recipient: &str) -> Result<(String, String)> {
        let key = PrivatePkcs8KeyDer::from_pem_slice(self.control.as_bytes())?;
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(key.secret_pkcs8_der())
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
