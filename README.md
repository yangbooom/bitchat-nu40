# bitchat-nu40

A [bitchat](https://github.com/permissionlesstech/bitchat) mesh node on the NUCODE NU40-DK (nRF52840), in Rust with Embassy.

- `bitchat-core/`: the protocol, `no_std`, tested on the host with `cargo test`
- `firmware/` (to come): the NU40 node, built on [nu40-embassy](../nu40-embassy)

## Plan

1. Show up as a peer in the iPhone bitchat app
2. Receive public messages
3. Send public messages
4. Relay
5. Private messages (Noise handshake)

The official iOS app is the reference peer: if it talks to us, the protocol is right.
