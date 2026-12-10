//! ANNOUNCE (type 0x01) payload: 1-byte tag, 1-byte length TLVs (`bitchat/Protocols/Packets.swift`).

use crate::Error;
use sha2::{Digest, Sha256};

const NICKNAME: u8 = 0x01;
const NOISE_KEY: u8 = 0x02;
const SIGNING_KEY: u8 = 0x03;
const NEIGHBORS: u8 = 0x04;
const CAPABILITIES: u8 = 0x05;
const BRIDGE_GEOHASH: u8 = 0x06;

/// Peer ID = first 8 bytes of SHA-256 of the Noise (X25519) static public key.
/// iOS rejects an announce whose sender ID does not match its key.
pub fn peer_id(noise_public_key: &[u8]) -> [u8; 8] {
    Sha256::digest(noise_public_key)[..8].try_into().unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Announce<'a> {
    pub nickname: &'a str,
    /// X25519 static key, 32 bytes in practice; the decoder, like iOS, does not check the length.
    pub noise_public_key: &'a [u8],
    /// Ed25519 key that signs this peer's packets, 32 bytes in practice.
    pub signing_public_key: &'a [u8],
    /// Up to 10 peer IDs, 8 bytes each; empty when absent.
    pub direct_neighbors: &'a [u8],
    /// `PeerCapabilities` bits. Leave `None`: the prekeys/privateMedia bits make iOS start a Noise handshake.
    pub capabilities: Option<u64>,
    pub bridge_geohash: Option<&'a str>,
}

impl<'a> Announce<'a> {
    /// Same rules as iOS: unknown tags are skipped, a truncated value fails the whole announce,
    /// fewer than 2 trailing bytes are ignored, and tags 0x01..0x03 must all be present.
    pub fn decode(data: &'a [u8]) -> Result<Self, Error> {
        let (mut nickname, mut noise, mut signing) = (None, None, None);
        let mut a = Announce {
            nickname: "",
            noise_public_key: &[],
            signing_public_key: &[],
            direct_neighbors: &[],
            capabilities: None,
            bridge_geohash: None,
        };
        let mut rest = data;
        while let [tag, len, tail @ ..] = rest {
            let value = tail.get(..*len as usize).ok_or(Error::Truncated)?;
            rest = &tail[value.len()..];
            match *tag {
                NICKNAME => nickname = core::str::from_utf8(value).ok(),
                NOISE_KEY => noise = Some(value),
                SIGNING_KEY => signing = Some(value),
                NEIGHBORS if !value.is_empty() && value.len() % 8 == 0 => a.direct_neighbors = value,
                CAPABILITIES => {
                    a.capabilities = Some(value.iter().take(8).enumerate().fold(0, |acc, (i, &b)| acc | (b as u64) << (8 * i)))
                }
                BRIDGE_GEOHASH if value.len() <= 12 => a.bridge_geohash = core::str::from_utf8(value).ok(),
                _ => {}
            }
        }
        a.nickname = nickname.ok_or(Error::MissingField)?;
        a.noise_public_key = noise.ok_or(Error::MissingField)?;
        a.signing_public_key = signing.ok_or(Error::MissingField)?;
        Ok(a)
    }

    /// Writes the TLVs into `out` and returns their length. Optional fields iOS would not send are left out.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut pos = 0;
        let mut put = |tag: u8, value: &[u8]| -> Result<(), Error> {
            let len = u8::try_from(value.len()).map_err(|_| Error::TooLarge)?;
            let dst = out.get_mut(pos..pos + 2 + value.len()).ok_or(Error::BufferTooSmall)?;
            dst[0] = tag;
            dst[1] = len;
            dst[2..].copy_from_slice(value);
            pos += dst.len();
            Ok(())
        };
        put(NICKNAME, self.nickname.as_bytes())?;
        put(NOISE_KEY, self.noise_public_key)?;
        put(SIGNING_KEY, self.signing_public_key)?;
        let neighbors = &self.direct_neighbors[..self.direct_neighbors.len().min(10 * 8)];
        if !neighbors.is_empty() && neighbors.len() % 8 == 0 {
            put(NEIGHBORS, neighbors)?;
        }
        if let Some(caps) = self.capabilities {
            // Minimal little-endian, at least one byte.
            let bytes = caps.to_le_bytes();
            let n = (8 - caps.leading_zeros() as usize / 8).max(1);
            put(CAPABILITIES, &bytes[..n])?;
        }
        if let Some(cell) = self.bridge_geohash.filter(|c| (1..=12).contains(&c.len())) {
            put(BRIDGE_GEOHASH, cell.as_bytes())?;
        }
        Ok(pos)
    }
}
