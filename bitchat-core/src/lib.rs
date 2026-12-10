//! bitchat protocol core: no hardware, no allocator, so it runs on the NU40 and tests on the host.
#![cfg_attr(not(test), no_std)]

pub mod announce;
pub mod fragment;
pub mod packet;
pub mod padding;
pub mod sign;

pub use announce::{Announce, peer_id};
pub use packet::{Packet, Payload};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Frame ends before a field it declares.
    Truncated,
    /// Version byte is not 1 or 2.
    BadVersion,
    /// Bytes left over after the signature (and padding).
    TrailingBytes,
    /// Route on a v1 frame, not a whole number of hops, or over 255 hops.
    BadRoute,
    /// Payload does not fit the version's length field.
    TooLarge,
    /// Output buffer too small to encode into.
    BufferTooSmall,
    /// Announce lacks the nickname (or it is not UTF-8), the Noise key, or the signing key.
    MissingField,
    /// Public key is not a valid 32-byte Ed25519 key.
    BadKey,
    /// Signature missing or does not verify.
    BadSignature,
    /// Fragment header out of range: total 0 or over 10000, index >= total, no data, or nested fragment.
    BadFragment,
    /// Fragment disagrees with its assembly on total or original type.
    Mismatch,
    /// Compressed payload is not valid raw DEFLATE or inflates to the wrong length.
    BadDeflate,
}
