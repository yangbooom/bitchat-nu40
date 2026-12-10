//! Ed25519 (RFC 8032) packet signatures, as `BitchatPacket.toBinaryDataForSigning` builds the signed bytes.

use crate::{Error, Packet, padding};
use ed25519_dalek::{Signature, Signer, VerifyingKey};

pub use ed25519_dalek::SigningKey;

/// The bytes a packet's signature covers, written into `out`: the frame with TTL 0, no signature,
/// RSR clear and no wire padding, then padded with the legacy signing rule.
pub fn signing_preimage(packet: &Packet, out: &mut [u8]) -> Result<usize, Error> {
    let n = unsigned(packet).encode(out, false)?;
    padding::pad(out, n, padding::signing_block_size(n))
}

/// Signs `packet` (its own `signature` field is ignored). `scratch` must fit the padded preimage.
pub fn sign(packet: &Packet, key: &SigningKey, scratch: &mut [u8]) -> Result<[u8; 64], Error> {
    let n = signing_preimage(packet, scratch)?;
    Ok(key.sign(&scratch[..n]).to_bytes())
}

/// Checks `packet.signature` against `public_key`. Also accepts the wire-padded preimage
/// that iOS 2.0.0/2.1.0 signed, as current iOS does.
pub fn verify(packet: &Packet, public_key: &[u8], scratch: &mut [u8]) -> Result<(), Error> {
    let sig = Signature::from_bytes(packet.signature.ok_or(Error::BadSignature)?);
    let key = <&[u8; 32]>::try_from(public_key).map_err(|_| Error::BadKey)?;
    let key = VerifyingKey::from_bytes(key).map_err(|_| Error::BadKey)?;
    let n = unsigned(packet).encode(scratch, false)?;
    for target in [padding::signing_block_size(n), padding::block_size(n)] {
        let len = padding::pad(scratch, n, target)?;
        if key.verify_strict(&scratch[..len], &sig).is_ok() {
            return Ok(());
        }
    }
    Err(Error::BadSignature)
}

fn unsigned<'a>(packet: &Packet<'a>) -> Packet<'a> {
    Packet { ttl: 0, signature: None, is_rsr: false, ..*packet }
}
