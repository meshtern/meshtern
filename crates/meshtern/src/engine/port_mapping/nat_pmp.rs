use super::{Grant, LEASE_SECONDS, REQUEST_TIMEOUT, Time, connected, public_ip};
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::{net::UdpSocket, time::timeout};

pub(super) struct Mapping {
    local: SocketAddrV4,
    gateway: SocketAddrV4,
    assigned: Option<u16>,
}

impl Mapping {
    pub fn new(local: SocketAddrV4, gateway: SocketAddrV4) -> Self {
        Self {
            local,
            gateway,
            assigned: None,
        }
    }

    fn request(&self, suggested: u16, seconds: u32) -> [u8; 12] {
        let mut request = [0; 12];
        request[1] = 1; // RFC 6886 UDP
        request[4..6].copy_from_slice(&self.local.port().to_be_bytes());
        request[6..8].copy_from_slice(&suggested.to_be_bytes());
        request[8..].copy_from_slice(&seconds.to_be_bytes());
        request
    }

    pub async fn refresh(&mut self) -> Option<Grant> {
        timeout(REQUEST_TIMEOUT, self.map()).await.ok()?
    }

    async fn map(&mut self) -> Option<Grant> {
        let socket = connected(*self.local.ip(), self.gateway).await?;
        socket.send(&[0, 0]).await.ok()?;
        let address = reply::<4>(&socket, 128).await?;
        let ip = Ipv4Addr::from(address.data);
        if !address.success || !public_ip(ip) {
            return None;
        }

        let request = self.request(self.assigned.unwrap_or_default(), LEASE_SECONDS);
        let start = Time::sample();
        socket.send(&request).await.ok()?;
        // An interrupted exchange may already have installed this local UDP port.
        self.assigned.get_or_insert(0);
        let mapped = reply::<8>(&socket, 129).await?;
        if !mapped.success {
            self.assigned = self.assigned.filter(|port| *port != 0);
            return None;
        }
        if mapped.data[..2] != self.local.port().to_be_bytes()
            || mapped.epoch.checked_sub(address.epoch)? > 2
        {
            return None;
        }
        let port = u16::from_be_bytes([mapped.data[2], mapped.data[3]]);
        let seconds = u32::from_be_bytes(mapped.data[4..].try_into().ok()?);
        let grant = Grant::new(start, ip, port, seconds)?;
        self.assigned = Some(port);
        Some(grant)
    }

    pub async fn release(&self) {
        if self.assigned.is_some()
            && let Some(socket) = connected(*self.local.ip(), self.gateway).await
        {
            // Deletion names the internal port only. Internal port zero would delete all mappings.
            let _ = socket.send(&self.request(0, 0)).await;
        }
    }
}

struct Reply<const N: usize> {
    success: bool,
    epoch: u32,
    data: [u8; N],
}

async fn reply<const N: usize>(socket: &UdpSocket, opcode: u8) -> Option<Reply<N>> {
    let mut bytes = [0; 17];
    let size = socket.recv(&mut bytes).await.ok()?;
    if size != 8 + N || bytes[..2] != [0, opcode] {
        return None;
    }
    Some(Reply {
        success: bytes[2..4] == [0, 0],
        epoch: u32::from_be_bytes(bytes[4..8].try_into().ok()?),
        data: bytes[8..size].try_into().ok()?,
    })
}
