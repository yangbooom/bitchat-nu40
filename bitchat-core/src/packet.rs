//! The bitchat frame, as `BitFoundation/BinaryProtocol.swift` encodes it. All integers big-endian.
//!
//! ```text
//! version(1) type(1) ttl(1) timestamp(8) flags(1) payload_len(2 in v1, 4 in v2)
//! sender(8) [recipient(8)] [route: count(1) + count*8, v2 only]
//! [original_len(2|4) if compressed] payload [signature(64)]  [PKCS#7 padding]
//! ```

use crate::{Error, padding};

pub const ID_LEN: usize = 8;
pub const SIGNATURE_LEN: usize = 64;

pub mod flags {
    pub const HAS_RECIPIENT: u8 = 0x01;
    pub const HAS_SIGNATURE: u8 = 0x02;
    pub const IS_COMPRESSED: u8 = 0x04;
    /// v2 only; v1 decoders ignore it.
    pub const HAS_ROUTE: u8 = 0x08;
    pub const IS_RSR: u8 = 0x10;
}

/// Message types from `MessageType.swift`.
pub mod msg_type {
    pub const ANNOUNCE: u8 = 0x01;
    pub const MESSAGE: u8 = 0x02;
    pub const LEAVE: u8 = 0x03;
    pub const NOISE_HANDSHAKE: u8 = 0x10;
    pub const NOISE_ENCRYPTED: u8 = 0x11;
    pub const FRAGMENT: u8 = 0x20;
    pub const REQUEST_SYNC: u8 = 0x21;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    Plain(&'a [u8]),
    /// Raw DEFLATE bytes and the length they inflate to. iOS compresses payloads over 256 bytes.
    Deflate { original_len: u32, data: &'a [u8] },
}

impl<'a> Payload<'a> {
    /// The payload as sent, inflating into `scratch` when the frame was compressed.
    /// Fails if the stream is bad, does not fit `scratch`, or inflates to a length other than declared.
    pub fn bytes<'s>(&self, scratch: &'s mut [u8]) -> Result<&'s [u8], Error>
    where
        'a: 's,
    {
        match *self {
            Payload::Plain(p) => Ok(p),
            Payload::Deflate { original_len, data } => {
                let out = scratch.get_mut(..original_len as usize).ok_or(Error::BufferTooSmall)?;
                // Raw DEFLATE (RFC 1951): Apple's COMPRESSION_ZLIB has no zlib header or adler32.
                match miniz_oxide::inflate::decompress_slice_iter_to_slice(out, core::iter::once(data), false, true) {
                    Ok(n) if n == out.len() => Ok(out),
                    _ => Err(Error::BadDeflate),
                }
            }
        }
    }
}

/// A decoded frame, borrowing from the buffer it was decoded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub version: u8,
    pub msg_type: u8,
    pub ttl: u8,
    /// Milliseconds since the Unix epoch.
    pub timestamp: u64,
    pub sender_id: [u8; ID_LEN],
    pub recipient_id: Option<[u8; ID_LEN]>,
    /// Source route, `ID_LEN` bytes per hop; empty when there is none.
    pub route: &'a [u8],
    pub payload: Payload<'a>,
    pub signature: Option<&'a [u8; SIGNATURE_LEN]>,
    pub is_rsr: bool,
}

fn header_len(version: u8) -> Result<usize, Error> {
    match version {
        1 => Ok(14),
        2 => Ok(16),
        _ => Err(Error::BadVersion),
    }
}

impl<'a> Packet<'a> {
    pub fn route_hops(&self) -> impl Iterator<Item = &'a [u8]> {
        self.route.chunks_exact(ID_LEN)
    }

    /// Decodes a frame with or without its padding.
    pub fn decode(data: &'a [u8]) -> Result<Self, Error> {
        Self::decode_exact(data).or_else(|err| match padding::unpadded_len(data) {
            Some(len) => Self::decode_exact(&data[..len]),
            None => Err(err),
        })
    }

    fn decode_exact(data: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader { data, pos: 0 };
        let version = r.u8()?;
        let header = header_len(version)?;
        if data.len() < header + ID_LEN {
            return Err(Error::Truncated);
        }
        let msg_type = r.u8()?;
        let ttl = r.u8()?;
        let timestamp = u64::from_be_bytes(*r.array()?);
        let flags = r.u8()?;
        let payload_len = r.len_field(version)?;

        let sender_id = *r.array()?;
        let recipient_id = if flags & flags::HAS_RECIPIENT != 0 { Some(*r.array()?) } else { None };
        let route = if version >= 2 && flags & flags::HAS_ROUTE != 0 {
            let hops = r.u8()? as usize;
            r.take(hops * ID_LEN)?
        } else {
            &[]
        };
        let payload = if flags & flags::IS_COMPRESSED != 0 {
            let field = if version == 2 { 4 } else { 2 };
            let deflated = payload_len.checked_sub(field).filter(|&n| n > 0).ok_or(Error::Truncated)?;
            let original_len = r.len_field(version)? as u32;
            Payload::Deflate { original_len, data: r.take(deflated)? }
        } else {
            Payload::Plain(r.take(payload_len)?)
        };
        let signature = if flags & flags::HAS_SIGNATURE != 0 { Some(r.array()?) } else { None };

        if r.pos != data.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(Packet {
            version,
            msg_type,
            ttl,
            timestamp,
            sender_id,
            recipient_id,
            route,
            payload,
            signature,
            is_rsr: flags & flags::IS_RSR != 0,
        })
    }

    /// Writes the frame into `out` and returns its length, padded when `pad` is set.
    pub fn encode(&self, out: &mut [u8], pad: bool) -> Result<usize, Error> {
        let header = header_len(self.version)?;
        if !self.route.is_empty() && (self.version < 2 || self.route.len() % ID_LEN != 0 || self.route.len() / ID_LEN > 255) {
            return Err(Error::BadRoute);
        }
        let (body, original_len) = match self.payload {
            Payload::Plain(p) => (p, None),
            Payload::Deflate { original_len, data } => (data, Some(original_len)),
        };
        let field = header - 12;
        let payload_len = body.len() + if original_len.is_some() { field } else { 0 };
        let max = if self.version == 2 { u32::MAX as usize } else { u16::MAX as usize };
        if payload_len > max {
            return Err(Error::TooLarge);
        }

        let mut flags = 0;
        if self.recipient_id.is_some() { flags |= flags::HAS_RECIPIENT; }
        if self.signature.is_some() { flags |= flags::HAS_SIGNATURE; }
        if original_len.is_some() { flags |= flags::IS_COMPRESSED; }
        if !self.route.is_empty() { flags |= flags::HAS_ROUTE; }
        if self.is_rsr { flags |= flags::IS_RSR; }

        let mut w = Writer { out, pos: 0 };
        w.put(&[self.version, self.msg_type, self.ttl])?;
        w.put(&self.timestamp.to_be_bytes())?;
        w.put(&[flags])?;
        w.len_field(self.version, payload_len)?;
        w.put(&self.sender_id)?;
        if let Some(id) = &self.recipient_id { w.put(id)?; }
        if !self.route.is_empty() {
            w.put(&[(self.route.len() / ID_LEN) as u8])?;
            w.put(self.route)?;
        }
        if let Some(n) = original_len { w.len_field(self.version, n as usize)?; }
        w.put(body)?;
        if let Some(sig) = self.signature { w.put(sig)?; }

        let len = w.pos;
        if pad { padding::pad(w.out, len, padding::block_size(len)) } else { Ok(len) }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.data.len()).ok_or(Error::Truncated)?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn len_field(&mut self, version: u8) -> Result<usize, Error> {
        Ok(if version == 2 {
            u32::from_be_bytes(*self.array()?) as usize
        } else {
            u16::from_be_bytes(*self.array()?) as usize
        })
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self.pos + bytes.len();
        self.out.get_mut(self.pos..end).ok_or(Error::BufferTooSmall)?.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
    fn len_field(&mut self, version: u8, n: usize) -> Result<(), Error> {
        if version == 2 { self.put(&(n as u32).to_be_bytes()) } else { self.put(&(n as u16).to_be_bytes()) }
    }
}
