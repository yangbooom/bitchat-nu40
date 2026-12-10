//! Replays the official cross-platform golden vectors (iOS / Android / Rust) from
//! permissionlesstech/bitchat `docs/wire-format-test-vectors.json` @ 384ec56d.

use bitchat_core::{Packet, Payload, padding};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/wire-format-test-vectors.json")).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn id(v: &Value) -> [u8; 8] {
    hex(v.as_str().unwrap()).try_into().unwrap()
}

#[test]
fn frames_match_vectors() {
    let v = vectors();
    for f in v["binaryProtocol"]["frames"].as_array().unwrap() {
        let name = f["name"].as_str().unwrap();
        let payload = hex(f["payloadHex"].as_str().unwrap());
        let route: Vec<u8> = f["route"].as_array().map_or(vec![], |hops| hops.iter().flat_map(|h| id(h)).collect());
        let sig: Option<[u8; 64]> = f["signatureHex"].as_str().map(|s| hex(s).try_into().unwrap());
        let expected = Packet {
            version: f["version"].as_u64().unwrap() as u8,
            msg_type: f["type"].as_u64().unwrap() as u8,
            ttl: f["ttl"].as_u64().unwrap() as u8,
            timestamp: f["timestampMillis"].as_u64().unwrap(),
            sender_id: id(&f["senderID"]),
            recipient_id: f.get("recipientID").map(id),
            route: &route,
            payload: Payload::Plain(&payload),
            signature: sig.as_ref(),
            is_rsr: f["isRSR"].as_bool().unwrap(),
        };
        let padded = hex(f["paddedHex"].as_str().unwrap());
        let unpadded = hex(f["unpaddedHex"].as_str().unwrap());

        assert_eq!(Packet::decode(&padded), Ok(expected), "{name}: decode padded");
        assert_eq!(Packet::decode(&unpadded), Ok(expected), "{name}: decode unpadded");

        let mut out = [0u8; 2048];
        let n = expected.encode(&mut out, true).unwrap();
        assert_eq!(out[..n], padded[..], "{name}: encode padded");
        let n = expected.encode(&mut out, false).unwrap();
        assert_eq!(out[..n], unpadded[..], "{name}: encode unpadded");
    }
}

#[test]
fn padding_matches_vectors() {
    let v = vectors();
    for s in v["padding"]["wireBlockSizes"].as_array().unwrap() {
        let len = s["inputLength"].as_u64().unwrap() as usize;
        assert_eq!(padding::block_size(len), s["targetLength"].as_u64().unwrap() as usize, "block_size({len})");
    }
    for s in v["padding"]["pkcs7Samples"].as_array().unwrap() {
        let input = hex(s["inputHex"].as_str().unwrap());
        let target = s["targetLength"].as_u64().unwrap() as usize;
        let mut buf = [0u8; 64];
        buf[..input.len()].copy_from_slice(&input);
        let n = padding::pad(&mut buf, input.len(), target).unwrap();
        assert_eq!(buf[..n], hex(s["paddedHex"].as_str().unwrap())[..]);
    }
}

/// Every truncation and every single-byte corruption of every vector must decode or error, never panic.
#[test]
fn malformed_frames_never_panic() {
    let v = vectors();
    for f in v["binaryProtocol"]["frames"].as_array().unwrap() {
        let frame = hex(f["paddedHex"].as_str().unwrap());
        for len in 0..frame.len() {
            let _ = Packet::decode(&frame[..len]);
        }
        for i in 0..frame.len() {
            for b in [0x00, 0x01, 0x7f, 0xff] {
                let mut bad = frame.clone();
                bad[i] = b;
                let _ = Packet::decode(&bad);
            }
        }
    }
}
