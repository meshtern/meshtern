use crate::{event, now, policy::Outbound};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use easytier_core::{
    packet::{PEER_MANAGER_HEADER_SIZE, ZCPacket},
    socket::udp::{UdpSession, UdpSessionLayer, UdpSessionSocket, VirtualUdpSocket},
    tunnel::{SplitTunnel, udp::UdpTunnelUpgrader},
};
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use snow::{Builder, Keypair, StatelessTransportState};
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

pub struct Socket {
    pub udp: UdpSocket,
    pub candidates: RwLock<HashSet<SocketAddr>>,
}

#[async_trait]
impl VirtualUdpSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn allows_session_source(&self, addr: SocketAddr) -> bool {
        self.candidates.read().unwrap().contains(&addr)
    }

    async fn send_to(&self, bytes: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.udp.send_to(bytes, addr).await
    }

    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.udp.recv_from(bytes).await
    }
}

#[derive(Clone, Deserialize)]
pub struct Peer {
    pub ip: Ipv4Addr,
    pub endpoint: SocketAddr,
    pub key: [u8; 32],
    pub binding: u64,
    pub initiate: bool,
}

pub struct Local {
    pub ip: Ipv4Addr,
    pub binding: u64,
    pub key: Keypair,
    pub layer: UdpSessionLayer<Socket>,
}

pub struct Incoming {
    pub peer: Ipv4Addr,
    pub link: u64,
    pub packet: Vec<u8>,
}

fn noise() -> Builder<'static> {
    Builder::new("Noise_IK_25519_ChaChaPoly_SHA256".parse().unwrap())
}

pub fn keypair() -> Result<Keypair> {
    Ok(noise().generate_keypair()?)
}

fn frame(bytes: &[u8]) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(bytes);
    packet.fill_peer_manager_hdr(0, 0, 0);
    packet
}

fn payload(packet: &ZCPacket) -> Result<&[u8]> {
    ensure!(
        packet.udp_payload().len() >= PEER_MANAGER_HEADER_SIZE,
        "short tunnel frame"
    );
    Ok(packet.payload())
}

async fn authenticate(
    tunnel: &mut SplitTunnel,
    local: &Local,
    peer: &Peer,
    dialing: bool,
) -> Result<StatelessTransportState> {
    let here = (local.ip, local.binding);
    let there = (peer.ip, peer.binding);
    let (src, dst) = match dialing {
        true => (here, there),
        false => (there, here),
    };
    let context = format!("meshtern-p0/{}/{}/{}/{}", src.0, src.1, dst.0, dst.1);
    let builder = noise()
        .local_private_key(&local.key.private)?
        .prologue(context.as_bytes())?;
    let mut state = match dialing {
        true => builder.remote_public_key(&peer.key)?.build_initiator()?,
        false => builder.build_responder()?,
    };
    let mut buf = [0; 2048];
    if dialing {
        let size = state.write_message(&[], &mut buf)?;
        tunnel.1.send(frame(&buf[..size])).await?;
    }
    let message = tunnel.0.next().await.context("handshake EOF")??;
    state.read_message(payload(&message)?, &mut buf)?;
    ensure!(
        state.get_remote_static() == Some(&peer.key[..]),
        "unapproved binding"
    );
    if !dialing {
        let size = state.write_message(&[], &mut buf)?;
        tunnel.1.send(frame(&buf[..size])).await?;
    }
    Ok(state.into_stateless_transport_mode()?)
}

pub async fn run(
    local: Arc<Local>,
    peer: Peer,
    accepted: Option<UdpSession>,
    link: u64,
    mut outbound: mpsc::Receiver<Outbound>,
    inbound: mpsc::Sender<Incoming>,
) -> Result<()> {
    let dialing = accepted.is_none();
    let session = match accepted {
        Some(session) => session,
        None => local.layer.connect(peer.endpoint).await?,
    };
    ensure!(session.peer_addr()? == peer.endpoint, "unexpected endpoint");
    let mut tunnel = UdpTunnelUpgrader::new(Default::default())
        .upgrade(session)?
        .split();
    let cipher = timeout(
        Duration::from_secs(3),
        authenticate(&mut tunnel, &local, &peer, dialing),
    )
    .await?
    .context("identity")?;
    event(
        "connected",
        json!({"peer":peer.ip,"link":link,"binding":peer.binding}),
    );
    let mut nonce = 0u64;
    let mut received = 0;
    let mut buf = [0; 2048];
    loop {
        tokio::select! {
            Some(out) = outbound.recv() => {
                if let Some(reply) = out.reply
                    && reply.upgrade().is_none_or(|deadline| now() >= *deadline)
                {
                    event("retired_reply", json!({"peer":peer.ip}));
                    continue;
                }
                nonce = nonce.checked_add(1).context("session exhausted")?;
                buf[..8].copy_from_slice(&nonce.to_be_bytes());
                let size = cipher.write_message(nonce, &out.packet, &mut buf[8..])?;
                tunnel.1.send(frame(&buf[..8+size])).await?;
            }
            item = tunnel.0.next() => {
                let packet = item.context("tunnel closed")??;
                let bytes = payload(&packet)?;
                let Some((header, ciphertext)) = bytes.split_first_chunk::<8>() else { continue };
                let number = u64::from_be_bytes(*header);
                if number <= received { continue; }
                let Ok(size) = cipher.read_message(number, ciphertext, &mut buf) else { continue };
                received = number;
                inbound.send(Incoming {peer: peer.ip, link, packet: buf[..size].to_vec()}).await?;
            }
        }
    }
}
