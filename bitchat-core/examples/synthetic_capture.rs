//! Writes `tests/vectors/synthetic-rx.log`: a stand-in for a real iPhone capture, signed with
//! made-up keys so no real bitchat identity is published. It has the same shape as the frames the
//! App Store build sent on 2026-12-10: two devices whose announces carry capabilities 0x0329 and
//! one neighbour, direct (TTL 7) and relayed (TTL 6) copies of the same signed announce, nickname
//! changes under the same keys, and short signed public messages.
//!
//! cargo run -p bitchat-core --example synthetic_capture > bitchat-core/tests/vectors/synthetic-rx.log

use bitchat_core::packet::msg_type;
use bitchat_core::sign::{self, SigningKey};
use bitchat_core::{Announce, Packet, Payload, peer_id};

struct Device {
    noise: [u8; 32],
    key: SigningKey,
}

impl Device {
    fn new(noise: u8, seed: u8) -> Self {
        Device { noise: [noise; 32], key: SigningKey::from_bytes(&[seed; 32]) }
    }

    /// Signed frame with TTL 7, plus the relayed copy (TTL 6, same signature) when `relayed`.
    fn frames(&self, msg_type: u8, ts: u64, body: &[u8], relayed: bool) -> Vec<Vec<u8>> {
        let mut p = Packet {
            version: 1,
            msg_type,
            ttl: 7,
            timestamp: ts,
            sender_id: peer_id(&self.noise),
            recipient_id: None,
            route: &[],
            payload: Payload::Plain(body),
            signature: None,
            is_rsr: false,
        };
        let mut scratch = [0u8; 2048];
        let sig = sign::sign(&p, &self.key, &mut scratch).unwrap();
        p.signature = Some(&sig);
        let mut out = vec![];
        for ttl in if relayed { &[7, 6][..] } else { &[7][..] } {
            let mut buf = [0u8; 512];
            let n = Packet { ttl: *ttl, ..p }.encode(&mut buf, false).unwrap();
            out.push(buf[..n].to_vec());
        }
        out
    }

    fn announce(&self, nickname: &str, neighbor: &Device, ts: u64, relayed: bool) -> Vec<Vec<u8>> {
        let signing = self.key.verifying_key().to_bytes();
        let neighbors = peer_id(&neighbor.noise);
        let a = Announce {
            nickname,
            noise_public_key: &self.noise,
            signing_public_key: &signing,
            direct_neighbors: &neighbors,
            capabilities: Some(0x0329),
            bridge_geohash: None,
        };
        let mut tlv = [0u8; 256];
        let n = a.encode(&mut tlv).unwrap();
        self.frames(msg_type::ANNOUNCE, ts, &tlv[..n], relayed)
    }
}

fn main() {
    enum Event<'d> {
        Announce(&'d Device, &'static str, &'d Device, bool),
        Message(&'static str),
    }
    let (a, b) = (&Device::new(0xa1, 0x11), &Device::new(0xb2, 0x22));

    let mut events: Vec<Event> = ["a", "al", "alp", "alpha"].map(|n| Event::Announce(a, n, b, true)).into();
    events.push(Event::Announce(b, "bravo", a, false));
    for text in ["hello mesh", "is anyone there", "the flipper is listening", "short", "ünïcödé ✓", "last one"] {
        events.push(Event::Message(text));
        events.push(Event::Announce(b, "bravo", a, true));
    }

    for (i, e) in events.iter().enumerate() {
        let ts = 1_764_460_800_000 + 3_000 * i as u64;
        let frames = match *e {
            Event::Announce(d, nick, neighbor, relayed) => d.announce(nick, neighbor, ts, relayed),
            Event::Message(text) => a.frames(msg_type::MESSAGE, ts, text.as_bytes(), false),
        };
        for f in frames {
            let hex: String = f.iter().map(|b| format!("{b:02x}")).collect();
            println!("{} {hex}", ts / 1000);
        }
    }
}
