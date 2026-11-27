# CS 407 break-then-fix messenger

Alice and Bob chat over raw TCP while Eve, a proxy on the path, attacks each
stage of the protocol; each later stage adds a fix from the course. The plan is in
[docs/PLAN.md](docs/PLAN.md), the wire format per stage in
[docs/PROTOCOL.md](docs/PROTOCOL.md), and the theory in
[docs/TEXTBOOK.md](docs/TEXTBOOK.md).

## Setup

```sh
uv sync
uv run pytest -q
```

## Stage 0 (plaintext)

Each command runs in its own terminal. Type a line and press Enter to send it;
Ctrl-D ends your input, and the session ends when the other side hangs up.

### Direct: Alice to Bob

```sh
uv run messenger bob   --stage 0 --listen 127.0.0.1:9000
uv run messenger alice --stage 0 --connect 127.0.0.1:9000
```

### Through Eve, passive

Eve forwards everything and prints each frame. Start Bob, then Eve, then point
Alice at Eve's port:

```sh
uv run messenger bob   --stage 0 --listen 127.0.0.1:9000
uv run messenger eve   --stage 0 --listen 127.0.0.1:9001 --upstream 127.0.0.1:9000 --mode passive
uv run messenger alice --stage 0 --connect 127.0.0.1:9001
```

### Through Eve, tamper

Eve rewrites text in transit. If Alice sends `pay bob 100 usd`, Bob sees
`pay eve 900 usd`:

```sh
uv run messenger bob   --stage 0 --listen 127.0.0.1:9000
uv run messenger eve   --stage 0 --listen 127.0.0.1:9001 --upstream 127.0.0.1:9000 --mode tamper --replace bob eve --replace 100 900
uv run messenger alice --stage 0 --connect 127.0.0.1:9001
```

Eve's output is coloured: red for what she does, dim for what she observes.
Pass `--no-color` or set `NO_COLOR` to turn colour off.

## Stage 1a (AES-CBC, pre-shared key)

Once, before the demo (Alice and Bob both read `keys/psk.bin`; Eve never does):

```sh
uv run messenger keygen psk
```

Beat 1, passive: Eve sees only `iv` and `ct`.

```sh
uv run messenger bob   --stage 1a
uv run messenger eve   --stage 1a --mode passive
uv run messenger alice --stage 1a --connect 127.0.0.1:9001
```

Beat 2, tamper: Eve flips IV bits. Alice types `pay bob 100 usd`; Bob shows
`pay eve 900 usd` with no warning.

```sh
uv run messenger bob   --stage 1a
uv run messenger eve   --stage 1a --mode tamper --known "pay bob 100 usd" --want "pay eve 900 usd"
uv run messenger alice --stage 1a --connect 127.0.0.1:9001
```

## Stage 1b (encrypt-then-MAC)

Same `keys/psk.bin`. Alice types `pay bob 100 usd` in each beat.

Beat 1, tamper is now rejected: Bob prints `rejected a frame from alice: bad tag`.

```sh
uv run messenger bob   --stage 1b
uv run messenger eve   --stage 1b --mode tamper --known "pay bob 100 usd" --want "pay eve 900 usd"
uv run messenger alice --stage 1b --connect 127.0.0.1:9001
```

Beat 2, replay succeeds: Bob shows the message twice.

```sh
uv run messenger bob   --stage 1b
uv run messenger eve   --stage 1b --mode replay
uv run messenger alice --stage 1b --connect 127.0.0.1:9001
```

Beat 3, reflect succeeds: Alice sees `bob> pay bob 100 usd`, her own message.

```sh
uv run messenger bob   --stage 1b
uv run messenger eve   --stage 1b --mode reflect
uv run messenger alice --stage 1b --connect 127.0.0.1:9001
```

## Stage 1c (sequence numbers and direction)

Same `keys/psk.bin`. Alice types `pay bob 100 usd` in each beat.

Beat 1, tamper rejected: Bob prints `rejected a frame from alice: bad tag`.

```sh
uv run messenger bob   --stage 1c
uv run messenger eve   --stage 1c --mode tamper --known "pay bob 100 usd" --want "pay eve 900 usd"
uv run messenger alice --stage 1c --connect 127.0.0.1:9001
```

Beat 2, replay rejected: Bob shows the message once, then
`rejected a frame from alice: unexpected sequence number 0, expected 1`.
Type a second line to show the session survives.

```sh
uv run messenger bob   --stage 1c
uv run messenger eve   --stage 1c --mode replay
uv run messenger alice --stage 1c --connect 127.0.0.1:9001
```

Beat 3, reflect rejected: Alice prints
`rejected a frame from bob: wrong direction 0x00 (a reflected frame)`.

```sh
uv run messenger bob   --stage 1c
uv run messenger eve   --stage 1c --mode reflect
uv run messenger alice --stage 1c --connect 127.0.0.1:9001
```

Beat 4, drop detected: Alice types `one`, `two`, `three`. Eve drops `two`; Bob
shows `one`, then rejects `three` with `unexpected sequence number 2, expected 1`.

```sh
uv run messenger bob   --stage 1c
uv run messenger eve   --stage 1c --mode drop --drop 2
uv run messenger alice --stage 1c --connect 127.0.0.1:9001
```

## Stage 2 (X25519 key exchange)

No key files. Alice types `pay bob 100 usd`, Bob types `hello alice`.

Beat 1, passive: Eve prints both shares (`type[1]=01 share[32]=...`,
`type[1]=02 share[32]=...`) and then only opaque DATA frames.

```sh
uv run messenger bob   --stage 2
uv run messenger eve   --stage 2 --mode passive
uv run messenger alice --stage 2 --connect 127.0.0.1:9001
```

Beat 2, man in the middle: Eve runs one handshake with each side, prints
`READ plaintext 'pay bob 100 usd'`, and Bob shows `pay eve 900 usd` with no
warning on either side.

```sh
uv run messenger bob   --stage 2
uv run messenger eve   --stage 2 --mode mitm --replace bob eve --replace 100 900
uv run messenger alice --stage 2 --connect 127.0.0.1:9001
```

## Stage 3 (signed handshake, pinned fingerprints)

Once, before the demo. Each command prints a fingerprint; read Alice's and Bob's
aloud and type them into the other's command below (spaces are fine inside the
quotes). `uv run messenger fingerprint keys/alice.pem` prints one again.

```sh
uv run messenger keygen identity --name alice
uv run messenger keygen identity --name bob
uv run messenger keygen identity --name eve
```

Below, `FP_ALICE` and `FP_BOB` stand for those fingerprints. Alice types
`pay bob 100 usd`, Bob types `hello alice`.

Beat 1, passive: Eve sees shares, public keys, signatures, then opaque DATA
frames; the chat works.

```sh
uv run messenger bob   --stage 3 --identity keys/bob.pem --peer-fingerprint "FP_ALICE"
uv run messenger eve   --stage 3 --mode passive
uv run messenger alice --stage 3 --identity keys/alice.pem --peer-fingerprint "FP_BOB" --connect 127.0.0.1:9001
```

Beat 2, mitm swapping the shares: Alice prints `handshake failed: bad signature`
and hangs up; Bob prints `handshake failed: connection closed during the
handshake`. No message is shown on either side.

```sh
uv run messenger bob   --stage 3 --identity keys/bob.pem --peer-fingerprint "FP_ALICE"
uv run messenger eve   --stage 3 --mode mitm
uv run messenger alice --stage 3 --identity keys/alice.pem --peer-fingerprint "FP_BOB" --connect 127.0.0.1:9001
```

Beat 3, mitm with Eve's own key: Eve signs everything with `keys/eve.pem`. Both
Alice and Bob print `handshake failed: fingerprint mismatch`.

```sh
uv run messenger bob   --stage 3 --identity keys/bob.pem --peer-fingerprint "FP_ALICE"
uv run messenger eve   --stage 3 --mode mitm --identity keys/eve.pem
uv run messenger alice --stage 3 --identity keys/alice.pem --peer-fingerprint "FP_BOB" --connect 127.0.0.1:9001
```
