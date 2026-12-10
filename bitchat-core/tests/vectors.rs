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

use bitchat_core::{Announce, peer_id, sign};

fn signing_key(v: &Value) -> sign::SigningKey {
    sign::SigningKey::from_bytes(&hex(v["inputs"]["signingSeed"].as_str().unwrap()).try_into().unwrap())
}

#[test]
fn identity_matches_vectors() {
    let v = vectors();
    let p = &v["peerID"];
    assert_eq!(peer_id(&hex(p["publicKeyHex"].as_str().unwrap())), id(&p["shortPeerID"]));
    assert_eq!(
        signing_key(&v).verifying_key().to_bytes().to_vec(),
        hex(v["inputs"]["signingPublicKey"].as_str().unwrap()),
        "signingSeed is an RFC 8032 seed"
    );
}

#[test]
fn announces_match_vectors() {
    let v = vectors();
    for c in v["announcementPacket"]["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let encoded = hex(c["encodedHex"].as_str().unwrap());
        let noise = hex(c["noisePublicKey"].as_str().unwrap());
        let signing = hex(c["signingPublicKey"].as_str().unwrap());
        let neighbors: Vec<u8> = c["directNeighbors"].as_array().map_or(vec![], |n| n.iter().flat_map(|h| id(h)).collect());
        let expected = Announce {
            nickname: c["nickname"].as_str().unwrap(),
            noise_public_key: &noise,
            signing_public_key: &signing,
            direct_neighbors: &neighbors,
            capabilities: c["capabilitiesRawValue"].as_u64(),
            bridge_geohash: c["bridgeGeohash"].as_str(),
        };
        assert_eq!(Announce::decode(&encoded), Ok(expected), "{name}: decode");
        let mut out = [0u8; 512];
        let n = expected.encode(&mut out).unwrap();
        assert_eq!(out[..n], encoded[..], "{name}: encode");
    }
}

#[test]
fn capabilities_use_minimal_little_endian() {
    let v = vectors();
    let key = [0u8; 32];
    for c in v["peerCapabilities"]["cases"].as_array().unwrap() {
        let raw = c["rawValue"].as_u64().unwrap();
        let want = hex(c["encodedHex"].as_str().unwrap());
        let a = Announce { nickname: "a", noise_public_key: &key, signing_public_key: &key, direct_neighbors: &[], capabilities: Some(raw), bridge_geohash: None };
        let mut out = [0u8; 128];
        let n = a.encode(&mut out).unwrap();
        assert_eq!(out[n - want.len() - 2..n], [&[0x05, want.len() as u8][..], &want].concat()[..], "caps {raw}");
        assert_eq!(Announce::decode(&out[..n]).unwrap().capabilities, Some(raw));
    }
}

#[test]
fn signing_block_sizes_match_vectors() {
    let v = vectors();
    for s in v["padding"]["signingBlockSizes"].as_array().unwrap() {
        let len = s["inputLength"].as_u64().unwrap() as usize;
        assert_eq!(padding::signing_block_size(len), s["targetLength"].as_u64().unwrap() as usize, "{len}");
    }
}

/// Real Ed25519 signatures: rebuild the preimage from the frame as sent and as relayed
/// (different TTL, RSR), verify them, and verify our own signature over the same preimage.
#[test]
fn signatures_match_vectors() {
    let v = vectors();
    let key = signing_key(&v);
    let public = key.verifying_key().to_bytes();
    let mut scratch = [0u8; 2048];
    for c in v["wirePayloadInterop"]["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let preimage = hex(c["signingPreimageHex"].as_str().unwrap());
        let signature = hex(c["signatureHex"].as_str().unwrap());
        for frame_key in ["wireFrameHex", "relayedWireFrameHex"] {
            let frame = hex(c[frame_key].as_str().unwrap());
            let p = Packet::decode(&frame).unwrap_or_else(|e| panic!("{name}/{frame_key}: {e:?}"));
            assert_eq!(p.signature.unwrap()[..], signature[..], "{name}/{frame_key}: signature field");
            let n = sign::signing_preimage(&p, &mut scratch).unwrap();
            assert_eq!(scratch[..n], preimage[..], "{name}/{frame_key}: preimage");
            assert_eq!(sign::verify(&p, &public, &mut scratch), Ok(()), "{name}/{frame_key}: verify");
            // The vector signatures are not RFC 8032 deterministic (CryptoKit randomizes them), so
            // our signature differs byte-wise; it must still verify over the same preimage.
            let ours = sign::sign(&p, &key, &mut scratch).unwrap();
            assert_ne!(ours[..], signature[..], "{name}/{frame_key}: vectors became deterministic, tighten this test");
            assert_eq!(sign::verify(&Packet { signature: Some(&ours), ..p }, &public, &mut scratch), Ok(()), "{name}/{frame_key}: own sig");
        }
        // A flipped payload bit must not verify.
        let mut frame = hex(c["wireFrameHex"].as_str().unwrap());
        frame[40] ^= 1;
        if let Ok(p) = Packet::decode(&frame) {
            assert_eq!(sign::verify(&p, &public, &mut scratch), Err(bitchat_core::Error::BadSignature), "{name}: tampered");
        }
    }
}

/// What the NU40 will send: a signed v1 announce, TTL 7, unpadded, and it must verify after a round trip.
#[test]
fn own_announce_round_trips() {
    let key = sign::SigningKey::from_bytes(&[7; 32]);
    let signing_pub = key.verifying_key().to_bytes();
    let noise_pub = [9u8; 32];
    let mut tlv = [0u8; 128];
    let n = Announce { nickname: "nu40", noise_public_key: &noise_pub, signing_public_key: &signing_pub, direct_neighbors: &[], capabilities: None, bridge_geohash: None }
        .encode(&mut tlv)
        .unwrap();
    let mut p = Packet {
        version: 1,
        msg_type: bitchat_core::packet::msg_type::ANNOUNCE,
        ttl: 7,
        timestamp: 1_764_460_800_000,
        sender_id: peer_id(&noise_pub),
        recipient_id: None,
        route: &[],
        payload: Payload::Plain(&tlv[..n]),
        signature: None,
        is_rsr: false,
    };
    let mut scratch = [0u8; 512];
    let sig = sign::sign(&p, &key, &mut scratch).unwrap();
    p.signature = Some(&sig);
    let mut frame = [0u8; 512];
    let len = p.encode(&mut frame, false).unwrap();

    let got = Packet::decode(&frame[..len]).unwrap();
    let Payload::Plain(body) = got.payload else { panic!("compressed") };
    let a = Announce::decode(body).unwrap();
    assert_eq!(got.sender_id, peer_id(a.noise_public_key));
    assert_eq!(sign::verify(&got, a.signing_public_key, &mut scratch), Ok(()));
}
