# CS 407 Final Project: Break-then-Fix Messenger

Due Monday, November 30, 2026. Deliverable: a live demo.

## Goal

Two parties, Alice and Bob, chat over raw TCP. A third party, Eve, sits on the
network path between them. At each stage Eve runs a real attack against the
current protocol, we show it succeeding, then we apply a fix from the course and
show the same attack failing.

Eve only ever touches bytes on the wire. She never reads Alice's or Bob's memory,
keys, or files. Every attack in the demo is one a real network adversary could run.
The one deliberate exception is the "record now, steal later" beat, which models
a later endpoint compromise: Eve records traffic off the wire as usual, and only
afterwards is handed a key file stolen from Alice's disk.

## Stack

| Layer | Choice |
|---|---|
| Host | Ubuntu on WSL2 |
| Python | 3.15, managed with `uv`; `uv.lock` committed |
| Networking | stdlib `socket` (raw TCP), `struct` for framing, `threading` |
| Crypto | `cryptography` (AES-CBC, HMAC-SHA256, X25519, HKDF, RSA-PSS) |
| Interception | Linux network namespaces, a bridge, `scapy` for ARP spoofing, `iptables` |
| CLI | stdlib `argparse` |
| Dev tools | `pytest`, `ruff` |

We take the primitives from the library and write the composition ourselves:
the CBC-then-HMAC layering, sequence numbers, the handshake, and what gets signed.
We do not use TLS or any ready-made secure channel, because building that channel
is the project.

## Processes

One codebase, three roles, each its own OS process.

The story: Bob runs a payment service with a published command format, and
Alice sends it payment orders (`pay bob 100 usd`). Bob executes whatever his
channel accepts, so each attack below is measured in money: a tampered order
pays Eve, a replayed one pays twice.

| Role | Does | Listens |
|---|---|---|
| `bob` | Accepts one connection, then chats; his payment service executes every `pay <payee> <amount> <currency>` order he accepts | TCP 9000 |
| `alice` | Connects to Bob's address, then chats | no |
| `eve` | TCP proxy between them, with a mode per attack | TCP 9001 |

Every role takes `--stage N`, so the demo is the same three terminals rerun at
each stage. Eve also takes `--mode`:

- `passive`: forward everything, print what she sees.
- `tamper`: rewrite or replay frames in transit.
- `mitm`: terminate both connections and run her own handshake with each side.

With `--record PATH`, any mode also logs every frame Eve sees, for
`messenger eve-decrypt` to attack later with a stolen key file.

## How Eve gets on the path

Two deployments run the same binaries. Only the plumbing differs.

### Localhost (development, and the fallback for the demo)

All three processes on `127.0.0.1`. Alice is told to connect to Eve's port and
believes it is Bob. This models the *result* of a spoofing attack without
performing one.

### Network namespaces (the real demo)

Three namespaces on one virtual Ethernet segment, each with its own MAC and IP:

```
   [ns alice]        [ns bob]         [ns eve]
   10.0.0.1          10.0.0.2         10.0.0.3
      |                 |                |
     veth              veth             veth
      |                 |                |
      +--------- bridge br0 ------------+      (root namespace, no uplink)
```

Alice connects to Bob's real address, `10.0.0.2:9000`. Eve then:

1. ARP-spoofs both sides, telling Alice that 10.0.0.2 is at Eve's MAC and Bob
   that 10.0.0.1 is at Eve's MAC.
2. Redirects the hijacked TCP flow into her proxy with an `iptables` NAT
   `REDIRECT` rule in her namespace.
3. Recovers the intended destination with `SO_ORIGINAL_DST` and opens her own
   connection to Bob.

Namespaces do not get in the way of ARP spoofing; they are what makes it possible.
On plain localhost there is no ARP at all. The bridge has no physical interface
attached, so nothing here can touch a real network.

Needs `sudo`. A setup script creates the topology and a teardown script removes it.

**Risk:** the WSL2 kernel must provide veth, bridge and netfilter NAT. We check
this with a short smoke test before building on it. If it fails, the demo runs in
localhost mode and nothing about the cryptography changes.

## Stages

| Stage | Protocol | Eve's attack | Outcome | Course material |
|---|---|---|---|---|
| 0 | Plaintext | passive | Reads everything | Motivation |
| 1a | AES-CBC, pre-shared key | passive, then tamper | Cannot read, but flips IV bits to change a message | CPA security says nothing about integrity |
| 1b | Encrypt-then-MAC (HMAC-SHA256) | tamper, then replay and reflect | Tampering rejected; a replayed or reflected frame is accepted | MACs, authenticated encryption |
| 1c | Sequence number and direction byte under the MAC | replay, reflect | Rejected | Secure sessions; limits of the AE definition |
| 1c → 2 | "Record now, steal later" | record 1c traffic, later steal `keys/psk.bin`; then the same against 2 and 3 (stealing `keys/alice.pem` at 3) | At 1c every recorded message decrypts; at 2 and 3 nothing does, since the session keys came from ephemeral X25519 secrets that no file holds | Forward secrecy (KL §13.7); key distribution (KL Ch. 11) |
| 2 | X25519 key exchange, then the 1c channel | passive, then mitm | Passive Eve learns nothing; active Eve reads and rewrites everything | Diffie-Hellman, eavesdropper-only security |
| 3 | DH handshake signed with RSA-PSS, pinned key fingerprints | mitm | Handshake aborts on a bad signature | Signatures, authentic public keys |

Optional if time allows: a padding-oracle attack against stage 1a.

Deliberately excluded: sigma protocols, Fiat-Shamir, Schnorr-family signatures
(so no Ed25519 or ECDSA), and certificates. Public keys are authenticated by
comparing fingerprints out of band.

## Wire format

A frame is a header followed by a payload. The header grows as stages add fields;
that growth is part of what the demo shows. The full per-stage layout lives in
`docs/PROTOCOL.md`.

Stage 0:

```
+----------------+----------------------+
| length (4, BE) | payload (UTF-8 text) |
+----------------+----------------------+
```

`length` is the payload size in bytes as an unsigned 32-bit big-endian integer.

## Design rules

- The secure channel is a layer between the chat loop and the socket. Each stage
  swaps that layer and leaves the chat loop and the framing code alone.
- Eve parses frames with the same framing code as the honest parties. She gets no
  other shared state.
- Hash the DH output into two independent keys (encryption, MAC) before use.
- Each party signs the whole handshake transcript: both DH shares and both
  identities, not just its own share.
- Verify the MAC before decrypting, and compare tags in constant time.

## Repository layout

```
setup                 one-command demo launcher (tmux; ./setup <stage> [beat])
docs/PLAN.md          this file
docs/PROTOCOL.md      wire format per stage
src/finalproject_messenger/   framing, channel layers, alice/bob/eve entry points
scripts/              namespace setup and teardown, ARP spoof, transparent proxy
tests/                framing and channel tests
```

## Schedule

| Day | Target |
|---|---|
| Fri Nov 27 | Plan, repo, stage 0 on localhost, namespace smoke test |
| Sat Nov 28 | Stages 1a to 1c and stage 2 |
| Sun Nov 29 | Stage 3, namespace + ARP-spoof deployment, demo script, rehearsal |
| Mon Nov 30 | Buffer and demo |
