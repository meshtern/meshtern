use super::transport::{Business, Hop, Kind, ReplayWindow};
use crate::{
    identity::noise,
    policy::{Grant, Peer, Service},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use prost::Message;
use snow::{HandshakeState, StatelessTransportState};

use std::collections::{BTreeSet, VecDeque};

struct Pending {
    nonce: u64,
    sent: i64,
    handshake: HandshakeState,
}

/// The route header is visible to the hops. Only the endpoints have this state.
#[derive(Default)]
pub struct EndToEnd {
    pending: VecDeque<Pending>,
    cipher: Option<StatelessTransportState>,
    sent: u64,
    received: ReplayWindow,
    last_rx: i64,
    pub(super) last_tx: i64,
    last_poll: i64,
    probes: [i64; 5],
    next_probe: usize,
    last_echo: u64,
    pub(super) router_services: Option<BTreeSet<Service>>,
    pub(super) rtt_ms: Option<i64>,
}

impl EndToEnd {
    pub fn available(&self, tick: i64) -> bool {
        self.cipher.is_some() && tick - self.last_rx < 3200
    }

    pub(super) fn probe(&mut self, route: &str, tick: i64) -> Result<Hop> {
        let probe = Business {
            flow: tick as u64,
            ..Default::default()
        };
        let hop = self.seal(route, &probe, tick)?;
        self.last_poll = tick;
        self.probes[self.next_probe] = tick;
        self.next_probe = (self.next_probe + 1) % self.probes.len();
        Ok(hop)
    }

    pub fn poll(
        &mut self,
        route: &str,
        private: &[u8],
        target: &Peer,
        tick: i64,
    ) -> Result<Option<Hop>> {
        let interval = if self.available(tick) { 700 } else { 1200 };
        if tick - self.last_poll < interval && self.last_poll != 0 {
            return Ok(None);
        }
        if self.available(tick) {
            return self.probe(route, tick).map(Some);
        }
        self.last_poll = tick;
        let remote = B64.decode(&target.data_key)?;
        let mut ik = noise()
            .local_private_key(private)?
            .remote_public_key(&remote)?
            .prologue(route.as_bytes())?
            .build_initiator()?;
        let mut buf = [0; 256];
        let n = ik.write_message(&[], &mut buf)?;
        let nonce = rand::random::<std::num::NonZeroU64>().get();
        if self.pending.len() == 2 {
            self.pending.pop_front();
        }
        self.pending.push_back(Pending {
            nonce,
            sent: tick,
            handshake: ik,
        });
        self.last_tx = tick;
        Ok(Some(Hop {
            kind: Kind::Open.into(),
            nonce,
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
            nonce: hop.nonce,
        })
    }

    pub fn finish(&mut self, hop: &Hop, tick: i64) -> Result<()> {
        let index = self
            .pending
            .iter()
            .position(|p| p.nonce == hop.nonce)
            .context("No pending session")?;
        // Snow rolls back failed reads. Keep the slot until authentication succeeds.
        self.pending[index]
            .handshake
            .read_message(&hop.payload, &mut [])?;
        let pending = self.pending.drain(..=index).next_back().unwrap();
        self.install(pending.handshake, tick)?;
        self.rtt_ms = Some((tick - pending.sent).max(0));
        Ok(())
    }

    fn install(&mut self, ik: HandshakeState, tick: i64) -> Result<()> {
        self.cipher = Some(ik.into_stateless_transport_mode()?);
        self.received = ReplayWindow::default();
        self.probes.fill(0);
        self.last_echo = 0;
        self.router_services = None;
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

    pub(super) fn device_ready(&self, grant: &Grant) -> bool {
        self.last_echo != 0
            && self
                .router_services
                .as_ref()
                .is_none_or(|active| !active.is_disjoint(&grant.services))
    }

    pub(super) fn open_for(&mut self, hop: &Hop, grant: &Grant, tick: i64) -> Result<Business> {
        let previous = self.last_echo;
        let body = self.open(hop, tick)?;
        // Older peers return a plain echo. Only a newer matched echo may narrow the grant.
        if self.last_echo > previous && body.generation == grant.generation {
            let active = grant.services.iter().filter(|s| {
                s.router_service()
                    .is_some_and(|name| body.router_services.contains(&name))
            });
            self.router_services = Some(active.copied().collect());
        }
        Ok(body)
    }

    pub fn open(&mut self, hop: &Hop, tick: i64) -> Result<Business> {
        let cipher = self.cipher.as_ref().context("No end-to-end state")?;
        let mut buf = vec![0; hop.payload.len()];
        let n = cipher.read_message(hop.nonce, &hop.payload, &mut buf)?;
        let body = Business::decode(&buf[..n])?;
        ensure!(body.reply == hop.reverse, "Direction mismatch");
        ensure!(self.received.accept(hop.nonce), "Stale relay datagram");
        self.last_rx = tick;
        if body.reply
            && body.flow != 0
            && body.packet.is_empty()
            && body.dns.is_empty()
            && body.forwarding.is_none()
            && let Some(sent) = self.probes.iter_mut().find(|t| **t as u64 == body.flow)
        {
            self.last_echo = self.last_echo.max(body.flow);
            self.rtt_ms = Some((tick - *sent).max(0));
            *sent = 0;
        }
        Ok(body)
    }
}

#[derive(Default)]
pub(super) struct BandwidthLimiter {
    pub rate: Option<u64>,
    tick: i64,
    // Milli-bytes retain fractional credits even with one packet per millisecond.
    credit: u64,
}

impl BandwidthLimiter {
    pub fn configure(&mut self, rate: Option<u64>, tick: i64) {
        if self.rate == rate {
            return;
        }
        self.rate = rate;
        self.tick = tick;
        self.credit = self.capacity();
    }

    fn capacity(&self) -> u64 {
        self.rate
            .unwrap_or_default()
            .max(16 * 1024)
            .saturating_mul(1000)
    }

    pub fn admit(&mut self, bytes: u64, tick: i64) -> bool {
        let Some(rate) = self.rate else {
            return true;
        };
        let elapsed = tick.saturating_sub(self.tick).max(0) as u64;
        self.tick = self.tick.max(tick);
        self.credit = self
            .credit
            .saturating_add(rate.saturating_mul(elapsed))
            .min(self.capacity());
        let Some(remaining) = self.credit.checked_sub(bytes * 1000) else {
            return false;
        };
        self.credit = remaining;
        true
    }
}

#[derive(Default)]
pub struct Meter {
    pub bytes: u64,
    rate: BandwidthLimiter,
}

impl Meter {
    pub fn admit(&mut self, rate: u64, size: u64, tick: i64) -> bool {
        self.rate.configure(Some(rate), tick);
        self.rate.admit(size, tick)
    }
}

#[cfg(test)]
mod tests {
    use super::BandwidthLimiter;

    #[test]
    fn token_bucket_preserves_fractional_refills_and_live_configuration() {
        let mut limiter = BandwidthLimiter::default();
        assert!(limiter.admit(100_000, 0));
        limiter.configure(Some(1024), 0);
        assert!(limiter.admit(16 * 1024, 0));
        limiter.configure(Some(1024), 0);
        assert!(!limiter.admit(1, 0));
        for tick in 1..=1000 {
            assert!(limiter.admit(1, tick));
        }
        assert!(limiter.admit(24, 1000));
        assert!(!limiter.admit(1, 1000));
        limiter.configure(Some(32_768), 1000);
        assert!(limiter.admit(32_768, 1000));
        assert!(!limiter.admit(16_385, 1500));
        assert!(limiter.admit(16_384, 1500));
        assert!(!limiter.admit(32_769, 10_000));
        limiter.configure(None, 10_000);
        assert!(limiter.admit(100_000, 10_000));
    }
}
