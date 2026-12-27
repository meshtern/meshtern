use anyhow::Result;
use hmac::{Hmac, Mac};
use meshtern::store::now;

pub fn code(secret: &[u8]) -> Result<String> {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret)?;
    mac.update(&(now() / 30_000).to_be_bytes());
    let output = mac.finalize().into_bytes();
    let offset = usize::from(output[19] & 15);
    let digits = u32::from_be_bytes(output[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    Ok(format!("{:06}", digits % 1_000_000))
}
