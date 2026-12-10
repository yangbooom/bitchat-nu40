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

use bitchat_core::fragment::{Fragment, Reassembler, TIMEOUT_MS};

type Small = Reassembler<2, 2048, 32>;

fn fragment_payloads(v: &Value) -> Vec<Vec<u8>> {
    v["fragmentation"]["fragmentPayloadsHex"].as_array().unwrap().iter().map(|h| hex(h.as_str().unwrap())).collect()
}

/// Pushes fragments in `order`; returns the frame from the push that completed it, if any.
fn reassemble(r: &mut Small, sender: [u8; 8], payloads: &[Vec<u8>], order: &[usize], now: u64) -> Option<Vec<u8>> {
    let mut out = [0u8; 2048];
    let mut done = None;
    for &i in order {
        let f = Fragment::decode(&payloads[i]).unwrap();
        if let Some(n) = r.push(sender, &f, now, &mut out).unwrap() {
            assert!(done.is_none(), "completed twice");
            done = Some(out[..n].to_vec());
        }
    }
    done
}

#[test]
fn fragments_match_vector() {
    let v = vectors();
    let f = &v["fragmentation"];
    let sender = id(&f["senderID"]);
    let inner = hex(f["innerFrameHex"].as_str().unwrap());
    let payloads = fragment_payloads(&v);

    let first = Fragment::decode(&payloads[0]).unwrap();
    assert_eq!(first.id.to_vec(), hex(f["fragmentIDHex"].as_str().unwrap()));
    assert_eq!((first.index, first.total, first.original_type), (0, 3, f["originalType"].as_u64().unwrap() as u8));

    for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0]] {
        let frame = reassemble(&mut Small::default(), sender, &payloads, &order, 0).unwrap();
        assert_eq!(frame, inner, "order {order:?}");
        let p = Packet::decode(&frame).unwrap();
        assert_eq!(p.msg_type, first.original_type);
        let mut scratch = [0u8; 256];
        assert_eq!(p.payload.bytes(&mut scratch).unwrap(), &hex(f["innerPayloadHex"].as_str().unwrap())[..]);
    }

    // A repeated index is ignored, so a duplicate does not complete the frame early.
    assert_eq!(reassemble(&mut Small::default(), sender, &payloads, &[0, 0, 1, 1], 0), None);
    // The same fragment ID from another sender is a separate assembly.
    let mut r = Small::default();
    assert_eq!(reassemble(&mut r, sender, &payloads, &[0, 1], 0), None);
    assert_eq!(reassemble(&mut r, [0xee; 8], &payloads, &[2], 0), None);
    assert_eq!(reassemble(&mut r, sender, &payloads, &[2], 0), Some(inner.clone()));
    // An assembly quiet for longer than the timeout starts over.
    let mut r = Small::default();
    assert_eq!(reassemble(&mut r, sender, &payloads, &[0, 1], 0), None);
    assert_eq!(reassemble(&mut r, sender, &payloads, &[2], TIMEOUT_MS + 1), None);
    assert_eq!(reassemble(&mut r, sender, &payloads, &[0, 1], TIMEOUT_MS + 2), Some(inner));
}

#[test]
fn bad_fragments_are_refused() {
    let v = vectors();
    let payloads = fragment_payloads(&v);
    let mut out = [0u8; 2048];
    let mut r = Small::default();
    r.push([1; 8], &Fragment::decode(&payloads[0]).unwrap(), 0, &mut out).unwrap();

    let mut other_total = payloads[1].clone();
    other_total[11] = 4;
    assert_eq!(r.push([1; 8], &Fragment::decode(&other_total).unwrap(), 0, &mut out), Err(bitchat_core::Error::Mismatch));

    for (byte, value) in [(11, 0), (9, 3), (12, 0x20)] {
        let mut bad = payloads[1].clone();
        bad[byte] = value;
        assert_eq!(Fragment::decode(&bad), Err(bitchat_core::Error::BadFragment), "byte {byte} = {value}");
    }
    assert_eq!(Fragment::decode(&payloads[1][..13]), Err(bitchat_core::Error::BadFragment), "no data");
    assert_eq!(Fragment::decode(&payloads[1][..12]), Err(bitchat_core::Error::Truncated));
    // A fragment too big for the buffer is refused without cancelling the assembly it claims to join.
    // Exactly the 150-byte inner frame: 64 + 64 + 22.
    let mut tiny = Reassembler::<1, 150, 4>::default();
    let sender = id(&v["fragmentation"]["senderID"]);
    let inner = hex(v["fragmentation"]["innerFrameHex"].as_str().unwrap());
    for i in [0, 1] {
        tiny.push(sender, &Fragment::decode(&payloads[i]).unwrap(), 0, &mut out).unwrap();
    }
    let mut big = payloads[2].clone();
    big.extend([0u8; 64]);
    assert_eq!(tiny.push(sender, &Fragment::decode(&big).unwrap(), 0, &mut out), Err(bitchat_core::Error::TooLarge));
    let n = tiny.push(sender, &Fragment::decode(&payloads[2]).unwrap(), 0, &mut out).unwrap().unwrap();
    assert_eq!(out[..n], inner[..], "assembly survived the oversized fragment");

    // More parts than the reassembler can track.
    let mut many = payloads[0].clone();
    many[11] = 33;
    assert_eq!(r.push([2; 8], &Fragment::decode(&many).unwrap(), 0, &mut out), Err(bitchat_core::Error::TooLarge));
}

/// iOS compresses payloads of 100 bytes or more with raw DEFLATE.
#[test]
fn compressed_payloads_inflate() {
    let v = vectors();
    let mut checked = 0;
    for c in v["wirePayloadInterop"]["cases"].as_array().unwrap() {
        let frame = hex(c["wireFrameHex"].as_str().unwrap());
        let p = Packet::decode(&frame).unwrap();
        assert_eq!(matches!(p.payload, Payload::Deflate { .. }), c["isCompressedOnWire"].as_bool().unwrap());
        let mut scratch = [0u8; 1024];
        assert_eq!(p.payload.bytes(&mut scratch).unwrap(), c["payloadUTF8"].as_str().unwrap().as_bytes(), "{}", c["name"]);
        if let Payload::Deflate { original_len, data } = p.payload {
            checked += 1;
            let mut small = [0u8; 8];
            assert_eq!(p.payload.bytes(&mut small), Err(bitchat_core::Error::BufferTooSmall));
            let wrong = Payload::Deflate { original_len: original_len - 1, data };
            assert_eq!(wrong.bytes(&mut scratch), Err(bitchat_core::Error::BadDeflate), "declared length must match");
        }
    }
    assert_eq!(checked, 2);

    // The vectors only use stored blocks; iOS sends Huffman-coded ones. This stream is
    // Python zlib level 9, raw (wbits -15), BTYPE 01.
    let text = b"the mesh is up near the north gate; relay running all evening. the mesh is up near the north gate; relay running all evening.";
    let data = hex("2bc94855c84d2dce50c82c56282d50c84b4d2c5228018ae5e517956428a42796a45a2b14a5e624562a1495e6e565e6a52b24e6e428a496a582d87a60a5e46b0700");
    let mut scratch = [0u8; 256];
    let p = Payload::Deflate { original_len: text.len() as u32, data: &data };
    assert_eq!(p.bytes(&mut scratch).unwrap(), &text[..]);
}

/// Capture-shaped frames from `examples/synthetic_capture.rs` (made-up keys, same shape as what the
/// App Store build sent on 2026-12-10; real captures are kept out of this public repo because they
/// carry a device's long-lived bitchat identity). Every frame must decode, re-encode byte-exact,
/// and carry a valid signature: announces against their own key (direct TTL 7 and relayed TTL 6
/// copies alike), messages against the key their sender announced.
#[test]
fn capture_frames_verify() {
    let mut keys: std::collections::HashMap<[u8; 8], Vec<u8>> = Default::default();
    let (mut announces, mut messages) = (0, 0);
    let mut scratch = [0u8; 2048];
    for line in include_str!("vectors/synthetic-rx.log").lines() {
        let frame = hex(line.split_whitespace().nth(1).unwrap());
        let p = Packet::decode(&frame).unwrap();
        let mut out = [0u8; 512];
        let n = p.encode(&mut out, false).unwrap();
        assert_eq!(out[..n], frame[..], "re-encode");

        let Payload::Plain(body) = p.payload else { panic!("no compressed frames in this capture") };
        match p.msg_type {
            bitchat_core::packet::msg_type::ANNOUNCE => {
                let a = Announce::decode(body).unwrap();
                assert_eq!(p.sender_id, peer_id(a.noise_public_key));
                assert_eq!((a.capabilities, a.direct_neighbors.len()), (Some(0x0329), 8));
                assert_eq!(sign::verify(&p, a.signing_public_key, &mut scratch), Ok(()), "announce from {}", a.nickname);
                let mut tlv = [0u8; 256];
                let n = a.encode(&mut tlv).unwrap();
                assert_eq!(tlv[..n], body[..], "announce TLVs re-encode");
                keys.insert(p.sender_id, a.signing_public_key.to_vec());
                announces += 1;
            }
            bitchat_core::packet::msg_type::MESSAGE => {
                let key = keys.get(&p.sender_id).expect("message before its sender's announce");
                assert_eq!(sign::verify(&p, key, &mut scratch), Ok(()));
                assert!(core::str::from_utf8(body).is_ok());
                messages += 1;
            }
            t => panic!("unexpected type {t:#x}"),
        }
    }
    assert_eq!((announces, messages, keys.len()), (21, 6, 2));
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
