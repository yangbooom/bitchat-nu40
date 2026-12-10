//! bitchat protocol core: no hardware, no allocator, so it runs on the NU40 and tests on the host.
#![cfg_attr(not(test), no_std)]

pub mod packet;
pub mod padding;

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
}
