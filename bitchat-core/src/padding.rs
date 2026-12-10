//! PKCS#7-style frame padding: every pad byte equals the pad length (1..=255).
//! Frames are padded up to the next 256-byte bucket, up to 2048 bytes.

use crate::Error;

/// Smallest 256-byte bucket (up to 2048) that fits `len`; larger frames are not padded.
pub fn block_size(len: usize) -> usize {
    if len == 0 || len > 2048 { len } else { len.div_ceil(256) * 256 }
}

/// Bucket for the Ed25519 signing preimage: the rule from before the 256-byte stride, which
/// iOS 1.x and Android still sign with. The `+16` only picks the bucket; `pad` adds `target - len`.
pub fn signing_block_size(len: usize) -> usize {
    [256, 512, 1024, 2048].into_iter().find(|&b| len + 16 <= b).unwrap_or(len)
}

/// Pads `buf[..len]` up to `target` in place and returns `target`.
/// Leaves the frame as is when it is already `target` long or the gap is over 255 bytes,
/// the same as the iOS encoder.
pub fn pad(buf: &mut [u8], len: usize, target: usize) -> Result<usize, Error> {
    let gap = target.saturating_sub(len);
    if gap == 0 || gap > 255 {
        return Ok(len);
    }
    buf.get_mut(len..target).ok_or(Error::BufferTooSmall)?.fill(gap as u8);
    Ok(target)
}

/// Length without the padding, or `None` when `data` does not end in valid padding.
pub fn unpadded_len(data: &[u8]) -> Option<usize> {
    let n = *data.last()? as usize;
    let start = data.len().checked_sub(n).filter(|_| n > 0)?;
    data[start..].iter().all(|&b| b as usize == n).then_some(start)
}
