# Wire Protocol

One section per stage. Each stage states the frame layout, what the sender and
receiver do, and what Eve can do to it. The header grows from stage to stage, and
that growth is the story the demo tells.

Background for every choice here is in `docs/TEXTBOOK.md`.

## Conventions

- Transport: one TCP connection. Bob listens, Alice connects.
- All integers are unsigned and big-endian.
- `||` is byte concatenation.
- A **frame** is `length (4 bytes) || body`. `length` is the number of bytes in
  `body`. This outer framing never changes. Only the body changes.
- A receiver rejects any frame with `length` over 65 536 and closes the connection.
- Chat text is UTF-8. Bob reads each message as a possible payment order
  (see Application layer).
- Roles: Alice is the **initiator**, Bob is the **responder**.
- "Reject" means: drop the frame, print the reason locally, send nothing back.
  From stage 1b on, every rejection looks identical on the wire.

### How the body grows

| Stage | Body layout |
|---|---|
| 0 | `text` |
| 1a | `iv(16) ‖ ct` |
| 1b | `iv(16) ‖ ct ‖ tag(32)` |
| 1c | `dir(1) ‖ seq(8) ‖ iv(16) ‖ ct ‖ tag(32)` |
| 2, 3 | `type(1) ‖ ...`, where a data frame is `type ‖ dir ‖ seq ‖ iv ‖ ct ‖ tag` |

### Cryptographic parameters

| Purpose | Choice |
|---|---|
| Encryption | AES-256 in CBC mode, PKCS #7 padding, fresh uniform 16-byte IV per message |
| MAC | HMAC-SHA256, 32-byte tag, compared in constant time |
| Key exchange | X25519, 32-byte shares |
| Key derivation | HKDF-SHA256 |
| Signatures | RSA-PSS, 3072-bit modulus, e = 65537, SHA-256, MGF1-SHA256, 32-byte salt |
| Fingerprint | SHA-256 of the DER-encoded public key (SubjectPublicKeyInfo) |

---

## Application layer: Bob's payment service

Bob runs a payment service, and Alice sends it payment orders. The plaintext of
every message (the `text` that each stage below protects) is one line, and Bob
interprets every message he accepts:

```
pay <payee> <amount> <currency>
```

| Field | Format |
|---|---|
| keyword | the lowercase word `pay` |
| payee | `[a-z]+` |
| amount | a positive decimal integer |
| currency | `[a-z]{3}` |

Fields are separated by single spaces. The demo order is `pay bob 100 usd`.

- A line that parses is **executed**: Bob prints `bob: executing: pay bob 100 usd`
  and then his running ledger, the total paid per payee and currency
  (`bob: ledger: bob 100 usd`).
- A line whose first word is `pay` but which breaks the format (wrong number of
  fields, an amount that is not a positive integer, a bad payee or currency) is
  refused: `bob: rejected malformed command: ...`. Nothing is executed.
- Any other line is chat, and is only shown.

The format is public. By Kerckhoffs' principle Eve knows it, along with the rest
of the protocol; that is how she knows what to aim for (`pay eve 900 usd`) and
which 16 bytes Alice's first block holds. The service trusts the channel
completely: whatever the channel accepts, the service executes. So every attack
on the channel below is an attack on Bob's money, and a replayed order is paid
twice.

---

## Stage 0: plaintext

```
+-----------+----------------+
| length(4) | text (UTF-8)   |
+-----------+----------------+
```

- **Send:** encode the text, prefix the length.
- **Receive:** read 4 bytes, read `length` bytes, decode, display.

**Eve:** reads and rewrites everything. There is nothing to attack.

---

## Stage 1a: encryption only

Alice and Bob share a 32-byte key `k_E`, loaded from a file both were given in
advance. The file (`keys/psk.bin`, made by `messenger keygen psk`) holds 64 bytes,
`k_E || k_M`; stage 1a uses only `k_E`, and stages 1b and 1c use both.

```
+-----------+--------+---------------------+
| length(4) | iv(16) | ct (16 * n, n >= 1) |
+-----------+--------+---------------------+
```

- **Send:** choose `iv` uniformly at random; `ct = AES-CBC-Enc(k_E, iv, pad(text))`.
- **Receive:** `text = unpad(AES-CBC-Dec(k_E, iv, ct))`. Reject a body that is not
  `iv` followed by at least one whole block, bad padding, or invalid UTF-8.

The IV must be fresh and uniform for every message. Reusing the previous
ciphertext block as the next IV (chained CBC) is broken.

**Eve, passive:** sees only `iv` and `ct`. Learns the message length to the
nearest block, and nothing else.

**Eve, tamper (bit-flip):** XORs a chosen `delta` into `iv`. Bob's first plaintext
block comes out as the original XOR `delta`, and nothing tells him. If Eve knows
the first 16 bytes Alice sent, she can turn them into any 16 bytes she likes.

Demo message: Alice sends `pay bob 100 usd`. Eve sets
`delta = "pay bob 100 usd" XOR "pay eve 900 usd"` (padded to 16 bytes with zeros).

---

## Stage 1b: encrypt-then-MAC

Alice and Bob share two independent 32-byte keys, `k_E` and `k_M`.

```
+-----------+--------+-----+---------+
| length(4) | iv(16) | ct  | tag(32) |
+-----------+--------+-----+---------+
```

- **Send:** encrypt as in 1a, then `tag = HMAC(k_M, iv || ct)`.
- **Receive:** recompute the tag over `iv || ct` and compare in constant time.
  If it differs, reject **without decrypting**. Otherwise decrypt as in 1a.

Two details matter:

- The tag covers the IV. A tag over `ct` alone would leave the 1a attack in place.
- The tag is checked before any decryption, so padding errors can never be
  triggered by a frame Eve made.

**Eve, tamper:** any change to `iv`, `ct` or `tag` is rejected.

**Eve, replay:** she records a valid frame and sends it again later. The tag is
still valid, so Bob accepts it and displays the message a second time.

**Eve, reflect:** she sends one of Alice's frames back to Alice. The keys are the
same in both directions, so Alice accepts it as if Bob had said it.

---

## Stage 1c: sequence numbers and direction

Same keys as 1b. Each side keeps two counters, one per direction, both starting
at 0.

```
+-----------+--------+--------+--------+-----+---------+
| length(4) | dir(1) | seq(8) | iv(16) | ct  | tag(32) |
+-----------+--------+--------+--------+-----+---------+
```

- `dir`: `0x00` for initiator to responder, `0x01` for responder to initiator.
- `seq`: the sender's count of frames sent in that direction.
- `tag = HMAC(k_M, dir || seq || iv || ct)`.

- **Send:** build the frame with the current send counter, then increment it.
- **Receive, in this order:**
  1. Verify the tag. Reject on mismatch.
  2. Check `dir` is the incoming direction. Reject otherwise (reflection).
  3. Check `seq` equals the receive counter. Reject otherwise (replay, reordering,
     or a gap left by dropped frames).
  4. Decrypt, display, increment the receive counter.

A rejected frame does not advance the counter, so the session survives a replay.
If Eve drops a frame, every later frame arrives with a `seq` ahead of the counter
and is rejected. Eve can still cut the line, but she cannot do it unnoticed.

**Eve:** tamper, replay, reflect and reorder are all rejected.

**What is still wrong:** the two parties needed a shared secret before they ever
spoke, and that secret sits in a file for as long as it is used. Eve can record
the traffic now and steal `keys/psk.bin` later (a lost laptop, a leaked backup):
the stolen key opens every frame she ever recorded.

---

## Stage 2: Diffie-Hellman key exchange

No pre-shared key. The first two frames are a handshake, and every frame now
starts with a type byte.

| Type | Name |
|---|---|
| `0x01` | HELLO |
| `0x02` | HELLO_REPLY |
| `0x10` | DATA |

### Handshake

```
Alice                                   Bob
  a <- random, A = X25519(a, G)
  ---- HELLO:       0x01 || A(32) ---->
                                        b <- random, B = X25519(b, G)
  <--- HELLO_REPLY: 0x02 || B(32) -----
  Z = X25519(a, B)                      Z = X25519(b, A)
```

Both sides then derive the session keys:

```
okm = HKDF-SHA256(ikm = Z, salt = A || B, info = "cs407-messenger/v2/keys", length = 64)
k_E = okm[0:32]
k_M = okm[32:64]
```

The raw shared value `Z` is never used as a key. If the library reports an
all-zero shared value, abort.

### Data frames

```
+-----------+------------+--------+--------+--------+-----+---------+
| length(4) | type(0x10) | dir(1) | seq(8) | iv(16) | ct  | tag(32) |
+-----------+------------+--------+--------+--------+-----+---------+
```

Exactly the stage 1c channel, with `tag = HMAC(k_M, type || dir || seq || iv || ct)`.
A DATA frame before the handshake completes is a protocol error; close the
connection. So is any frame during the handshake that is not the message
expected next, or not exactly its stated length. After the handshake, a frame
whose type byte is not DATA is rejected like any other bad frame.

**Eve, passive:** sees `A` and `B` and cannot compute `Z`.

**Eve, record now, steal later:** fails. `a` and `b` are ephemeral: each is a
local value of one handshake, dropped when it returns and never written to any
file. Nothing Eve can steal afterwards gives her `Z`, so a recorded session stays
closed (forward secrecy).

**Eve, mitm:** she answers Alice's HELLO with her own share and sends her own
HELLO to Bob. She ends up with one key pair shared with Alice and another shared
with Bob. For each DATA frame she verifies and decrypts with one, reads or edits
the text, then re-encrypts and re-tags with the other. Every check at both ends
passes. The 1c protections do nothing here, because Eve holds valid keys.

---

## Stage 3: authenticated key exchange

Each party has a long-term RSA signing key, generated once before the demo. Each
party is also given the other's **fingerprint** over a channel Eve does not
control (in the demo: read aloud and typed in).

| Type | Name |
|---|---|
| `0x01` | HELLO |
| `0x02` | HELLO_REPLY |
| `0x03` | FINISH |
| `0x10` | DATA |

### Handshake

```
Alice                                               Bob
  ---- HELLO:       0x01 || A(32) || pk_A --------->
  <--- HELLO_REPLY: 0x02 || B(32) || pk_B || sig_B --
  ---- FINISH:      0x03 || sig_A ----------------->
```

A public key travels as `len(2) || DER bytes`. A signature is 384 bytes.

Let `fp_A = SHA-256(pk_A)` and `fp_B = SHA-256(pk_B)`. The signed messages are

```
sig_B = Sign(sk_B, "cs407-messenger/v3/responder" || A || B || fp_A || fp_B)
sig_A = Sign(sk_A, "cs407-messenger/v3/initiator" || A || B || fp_A || fp_B)
```

Each party signs what it saw: both shares and both identities. The two labels
differ so that one party's signature can never be passed off as the other's.

**Alice, on HELLO_REPLY:**
1. Compute `SHA-256(pk_B)` and compare with the pinned fingerprint for Bob. Abort on mismatch.
2. Verify `sig_B` under `pk_B` over the transcript as she saw it. Abort on failure.
3. Send FINISH.

**Bob, on FINISH:**
1. Compute `SHA-256(pk_A)` (from HELLO) and compare with the pinned fingerprint for Alice. Abort on mismatch.
2. Verify `sig_A` under `pk_A`. Abort on failure.

Bob accepts no DATA frame until FINISH has verified. Keys are derived as in
stage 2, with `info = "cs407-messenger/v3/keys"`. Data frames are unchanged.

**Eve, mitm, swapping the shares:** Alice saw Eve's share where Bob signed his
own, so the transcripts differ and `sig_B` does not verify. Eve would need Bob's
signature on a transcript Bob never signed.

**Eve, mitm, swapping the public keys too:** her key's fingerprint does not match
the pinned one. Abort.

**Eve, passive:** forwards everything untouched and learns nothing, as in stage 2.

---

## Eve's recordings (record now, steal later)

Not part of the protocol: the file `messenger eve --record PATH` writes, and
`messenger eve-decrypt --log PATH` reads. JSON lines, UTF-8. The first line names
the stage, then one line per frame body Eve received, in the order she received
it, without the 4-byte length prefix:

```
{"stage": "1c"}
{"dir": "a2b", "body": "00000000000000000075f3..."}
{"dir": "b2a", "body": "0100000000000000003c19..."}
```

`dir` is `a2b` (Alice to Bob) or `b2a` (Bob to Alice); `body` is hex. Recording
only watches: what Eve forwards is decided by her mode alone.

- Stages 1a to 1c: with a stolen `keys/psk.bin`, every recorded frame opens
  (tag checked with `k_M`, then decrypted with `k_E`).
- Stages 2 and 3: nothing opens. The session keys came from ephemeral X25519
  secrets that no file holds; stage 3's RSA keys only sign.

---

## What the final protocol does not hide or prevent

- Message lengths (to the nearest 16 bytes), timing, and who talks to whom.
- Eve dropping frames or cutting the connection. This is detected, not prevented.
- Compromise of an endpoint or of a long-term signing key. A signing key stolen
  later does not open recorded sessions (it never encrypted anything and is not an
  input to `Z`), but it lets the thief impersonate its owner from then on.
- A wrong fingerprint accepted by a careless user. The whole of stage 3 rests on
  that one out-of-band comparison.

## Optional: padding oracle against stage 1a

If built, Bob in stage 1a replies to a frame with bad padding with a
distinguishable error frame. Eve then sends modified ciphertexts and uses the
presence or absence of that error to recover the plaintext byte by byte. Stage 1b
removes the oracle, because a modified frame fails the tag check before padding
is ever examined.
