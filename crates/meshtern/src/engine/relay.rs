use super::transport::{Business, Hop, Kind, ReplayWindow};
use crate::{
    identity::noise,
    policy::{Peer, Transit},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use prost::Message;
use snow::{HandshakeState, StatelessTransportState};

/// The route header is visible to the hops. Only the endpoints have this state.
#[derive(Default)]
pub struct EndToEnd {
    pending: Option<HandshakeState>,
    cipher: Option<StatelessTransportState>,
    sent: u64,
    received: ReplayWindow,
    last_rx: i64,
    pub(super) last_tx: i64,
}

impl EndToEnd {
    pub fn available(&self, tick: i64) -> bool {
        self.cipher.is_some() && tick - self.last_rx < 3200
    }

    pub fn poll(
        &mut self,
        route: &str,
        private: &[u8],
        target: &Peer,
        tick: i64,
    ) -> Result<Option<Hop>> {
        if tick - self.last_tx < 700 && self.last_tx != 0 {
            return Ok(None);
        }
        if self.available(tick) {
            return self.seal(route, &Business::default(), tick).map(Some);
        }
        let remote = B64.decode(&target.data_key)?;
        let mut ik = noise()
            .local_private_key(private)?
            .remote_public_key(&remote)?
            .prologue(route.as_bytes())?
            .build_initiator()?;
        let mut buf = [0; 256];
        let n = ik.write_message(&[], &mut buf)?;
        self.pending = Some(ik);
        self.last_tx = tick;
        Ok(Some(Hop {
            kind: Kind::Open.into(),
            route: route.into(),
            payload: buf[..n].to_vec(),
            ..Default::default()
        }))
    }

    pub fn accept(&mut self, hop: &Hop, private: &[u8], source: &Peer, tick: i64) -> Result<Hop> {
        let mut ik = noise()
            .local_private_key(private)?
            .prologue(hop.route.as_bytes())?
            .build_responder()?;
        let mut buf = [0; 256];
        ik.read_message(&hop.payload, &mut buf)?;
        ensure!(
            ik.get_remote_static() == Some(B64.decode(&source.data_key)?.as_slice()),
            "Wrong end-to-end identity"
        );
        let n = ik.write_message(&[], &mut buf)?;
        self.install(ik, tick)?;
        Ok(Hop {
            kind: Kind::Accept.into(),
            route: hop.route.clone(),
            payload: buf[..n].to_vec(),
            reverse: true,
            nonce: 0,
        })
    }

    pub fn finish(&mut self, hop: &Hop, tick: i64) -> Result<()> {
        let mut ik = self.pending.take().context("No pending session")?;
        ik.read_message(&hop.payload, &mut [0; 128])?;
        self.install(ik, tick)
    }

    fn install(&mut self, ik: HandshakeState, tick: i64) -> Result<()> {
        self.cipher = Some(ik.into_stateless_transport_mode()?);
        self.received = ReplayWindow::default();
        self.sent = 0;
        self.last_rx = tick;
        self.last_tx = tick;
        Ok(())
    }

    pub fn seal(&mut self, route: &str, business: &Business, tick: i64) -> Result<Hop> {
        let cipher = self
            .cipher
            .as_ref()
            .context("Pending end-to-end handshake")?;
        self.sent = self
            .sent
            .checked_add(1)
            .context("End-to-end session exhausted")?;
        let mut buf = vec![0; business.encoded_len() + 16];
        let n = cipher.write_message(self.sent, &business.encode_to_vec(), &mut buf)?;
        buf.truncate(n);
        self.last_tx = tick;
        Ok(Hop {
            kind: Kind::Sealed.into(),
            route: route.into(),
            reverse: business.reply,
            payload: buf,
            nonce: self.sent,
        })
    }

    pub fn open(&mut self, hop: &Hop, tick: i64) -> Result<Business> {
        let cipher = self.cipher.as_ref().context("No end-to-end state")?;
        let mut buf = vec![0; hop.payload.len()];
        let n = cipher.read_message(hop.nonce, &hop.payload, &mut buf)?;
        let body = Business::decode(&buf[..n])?;
        ensure!(body.reply == hop.reverse, "Direction mismatch");
        ensure!(self.received.accept(hop.nonce), "Stale relay datagram");
        self.last_rx = tick;
        Ok(body)
    }
}

#[derive(Default)]
pub struct Meter {
    pub bytes: u64,
    window: i64,
    used: u64,
}

impl Meter {
    pub fn admit(&mut self, permit: &Transit, hop: &Hop, tick: i64) -> bool {
        if tick - self.window >= 1000 {
            self.window = tick;
            self.used = 0;
        }
        let size = hop.encoded_len() as u64;
        if size > permit.bytes_per_second.saturating_sub(self.used)
            || size > permit.quota_bytes.saturating_sub(self.bytes)
        {
            return false;
        }
        self.bytes += size;
        self.used += size;
        true
    }
}
