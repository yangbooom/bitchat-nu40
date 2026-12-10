//! FRAGMENT (type 0x20): a large frame split across several packets, and their reassembly.
//! Rules follow `bitchat/Services/BLE/BLEFragmentAssemblyBuffer.swift`.
//!
//! ```text
//! payload: id(8) index(u16) total(u16) original_type(1) slice-of-the-encoded-original-frame
//! ```

use crate::{Error, packet::msg_type};

/// iOS drops an assembly 30 s after its last fragment.
pub const TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment<'a> {
    pub id: [u8; 8],
    pub index: u16,
    pub total: u16,
    pub original_type: u8,
    pub data: &'a [u8],
}

impl<'a> Fragment<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self, Error> {
        let [id @ .., i0, i1, t0, t1, original_type] = payload.get(..13).ok_or(Error::Truncated)? else { unreachable!() };
        let (index, total) = (u16::from_be_bytes([*i0, *i1]), u16::from_be_bytes([*t0, *t1]));
        let data = &payload[13..];
        if total == 0 || total > 10_000 || index >= total || data.is_empty() || *original_type == msg_type::FRAGMENT {
            return Err(Error::BadFragment);
        }
        Ok(Fragment { id: id.try_into().unwrap(), index, total, original_type: *original_type, data })
    }
}

/// Fixed-size reassembly: `SLOTS` assemblies at once, each up to `BYTES` bytes in at most `PARTS` fragments.
/// A new assembly takes a free slot or evicts the one that went quiet longest.
///
/// Fragments carry no signature and their sender ID is not authenticated, so anyone in radio range
/// can flood the slots. Evicting the quietest assembly lets real traffic through again as soon as a
/// flood stops; refusing new assemblies instead would block it for the whole timeout, and a
/// per-sender cap does nothing against spoofed sender IDs. Always verify the reassembled frame's
/// signature before trusting it.
pub struct Reassembler<const SLOTS: usize, const BYTES: usize, const PARTS: usize> {
    slots: [Slot<BYTES, PARTS>; SLOTS],
}

#[derive(Clone, Copy)]
struct Slot<const BYTES: usize, const PARTS: usize> {
    used: bool,
    sender: [u8; 8],
    id: [u8; 8],
    total: u16,
    original_type: u8,
    last_ms: u64,
    len: usize,
    count: usize,
    /// (index, start in `buf`, length), in arrival order.
    parts: [(u16, u16, u16); PARTS],
    buf: [u8; BYTES],
}

impl<const SLOTS: usize, const BYTES: usize, const PARTS: usize> Default for Reassembler<SLOTS, BYTES, PARTS> {
    fn default() -> Self {
        let empty = Slot { used: false, sender: [0; 8], id: [0; 8], total: 0, original_type: 0, last_ms: 0, len: 0, count: 0, parts: [(0, 0, 0); PARTS], buf: [0; BYTES] };
        Reassembler { slots: [empty; SLOTS] }
    }
}

impl<const SLOTS: usize, const BYTES: usize, const PARTS: usize> Reassembler<SLOTS, BYTES, PARTS> {
    /// Adds a fragment from `sender`. When it completes its frame, writes the frame into `out`
    /// and returns its length; decode it and check its type equals `frag.original_type`.
    /// A repeated index is ignored (first wins); a fragment whose total or type disagrees with
    /// its assembly is refused.
    pub fn push(&mut self, sender: [u8; 8], frag: &Fragment, now_ms: u64, out: &mut [u8]) -> Result<Option<usize>, Error> {
        for s in self.slots.iter_mut().filter(|s| s.used && now_ms.saturating_sub(s.last_ms) > TIMEOUT_MS) {
            s.used = false;
        }
        if frag.total as usize > PARTS {
            return Err(Error::TooLarge);
        }

        let slot = match self.slots.iter().position(|s| s.used && s.sender == sender && s.id == frag.id) {
            Some(i) => &mut self.slots[i],
            None => {
                let i = (0..SLOTS).min_by_key(|&i| (self.slots[i].used, self.slots[i].last_ms)).ok_or(Error::TooLarge)?;
                let s = &mut self.slots[i];
                (s.used, s.sender, s.id, s.total, s.original_type, s.len, s.count) = (true, sender, frag.id, frag.total, frag.original_type, 0, 0);
                s
            }
        };
        if slot.total != frag.total || slot.original_type != frag.original_type {
            return Err(Error::Mismatch);
        }
        if slot.parts[..slot.count].iter().any(|p| p.0 == frag.index) {
            return Ok(None);
        }
        let end = slot.len + frag.data.len();
        if end > BYTES {
            // Refuse only this fragment, as iOS does: fragments are unsigned, so dropping the whole
            // assembly would let anyone who copies its sender and ID off the air cancel it.
            return Err(Error::TooLarge);
        }
        slot.buf[slot.len..end].copy_from_slice(frag.data);
        slot.parts[slot.count] = (frag.index, slot.len as u16, frag.data.len() as u16);
        (slot.len, slot.count, slot.last_ms) = (end, slot.count + 1, now_ms);
        if slot.count < slot.total as usize {
            return Ok(None);
        }

        slot.used = false;
        let mut pos = 0;
        for index in 0..slot.total {
            // ponytail: linear scan per index, O(PARTS^2); fine for the few dozen parts a small node buffers.
            let &(_, start, len) = slot.parts[..slot.count].iter().find(|p| p.0 == index).unwrap();
            let (start, len) = (start as usize, len as usize);
            out.get_mut(pos..pos + len).ok_or(Error::BufferTooSmall)?.copy_from_slice(&slot.buf[start..start + len]);
            pos += len;
        }
        Ok(Some(pos))
    }
}
