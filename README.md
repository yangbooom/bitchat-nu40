# bitchat-nu40

A [bitchat](https://github.com/permissionlesstech/bitchat) mesh node on the NUCODE NU40-DK (nRF52840), in Rust with Embassy.

- `bitchat-core/`: the protocol, `no_std` with no allocator, tested on the host with `cargo test`
- `firmware/` (to come): the NU40 node, built on [nu40-embassy](https://github.com/yangbooom/nu40-embassy)

## Status

`bitchat-core` covers what public chat with the iPhone app needs:

| Part | Checked against |
|---|---|
| v1/v2 frame encode/decode, PKCS#7 padding | official `binaryProtocol` and `padding` vectors, truncation/corruption fuzz |
| Announce TLVs, peer ID | official `announcementPacket`, `peerCapabilities`, `peerID` vectors |
| Ed25519 signing preimage, sign, verify | official `wirePayloadInterop` signatures (sent and relayed frames) |
| Fragment reassembly (fixed-size, no allocator) | official `fragmentation` vector, iOS duplicate/mismatch/timeout rules |
| Raw DEFLATE inflate | official deflate interop frames plus a Huffman-coded stream |

The vectors are `docs/wire-format-test-vectors.json` from permissionlesstech/bitchat@384ec56d, copied into
`bitchat-core/tests/vectors/`. The same core has also decoded and verified real frames from the App Store
build. Those captures are not published because they carry a device's long-lived identity.
`tests/vectors/synthetic-rx.log` has the same shape, signed with made-up keys
(`cargo run -p bitchat-core --example synthetic_capture`).

Note: the official vector signatures are randomized (CryptoKit), so tests check that signatures verify rather than compare bytes.

## Plan

1. Show up as a peer in the iPhone bitchat app (BLE peripheral, signed announce)
2. Receive public messages
3. Send public messages
4. Relay
5. Private messages (Noise handshake)

The official iOS app is the reference peer: if it talks to us, the protocol is right.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
The test vectors in `bitchat-core/tests/vectors/wire-format-test-vectors.json` come from bitchat and are public domain (Unlicense).
