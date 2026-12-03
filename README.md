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

## Demo launcher

`./start` opens an interactive demo console in tmux. Run it in your normal
terminal; it asks for your sudo password **once** and then never again:

```sh
./start
```

You get two panes: the CONTROL pane with a `cs407>` prompt (left, 3/4 of the
width) and the LOG pane (right, 1/4). `stage <code>` opens Alice, Eve and Bob
in a row below them (1/3 of the height), starts them in the right order (Bob,
then Eve, then Alice, each once the previous one is listening) and puts the
cursor in Alice's pane, so you can type straight away, e.g. `pay bob 100 usd`.

**Every stage runs over the real path by default** — the same ARP-spoof-and-
intercept attack as the "Real interception" section below, in Linux network
namespaces: Bob listens in namespace `bob` on `10.0.0.2:9000`, Alice dials that
real address from namespace `alice`, and Eve intercepts in namespace `eve` with
`--upstream original`. The network (namespaces, bridge, Eve's iptables rules and
the ARP spoofer) comes up on the **first** stage and then **stays up**: `end`
stops only the three actors, so the next `stage` reuses the live network. `exit`
(or `net down`) tears it down. Append `-local` to any code (e.g. `1c-local`) for
the localhost fallback, which runs the stage on `127.0.0.1` with no namespaces.

```
┌───────────────────────────────────────────────┬──────────────────┐
│ CONTROL — type help                           │ LOG              │
│ cs407> stage 1c                               │ == stage 1c, ... │
│ stage 1c (replay) running — type in ALICE ... │   starting Bob   │
│                                               │   starting Eve   │
│ ON THE WIRE -- stage 1c: ...                  │   starting Alice │
│ | length(4) | dir(1) | seq(8) | iv(16) | ...  │                  │
├─────────────────────┬──────────────────────┬──┴──────────────────┤
│ ALICE               │ EVE — stage 1c, ...  │ BOB                 │
│ pay bob 100 usd     │ [alice -> bob] 73 .. │ alice> pay bob ...  │
└─────────────────────┴──────────────────────┴─────────────────────┘
```

The CONTROL pane shows only the prompt, errors, and for a running stage one
status line plus a diagram of what travels on the wire at that stage (field
names and sizes from `docs/PROTOCOL.md`; the files are `scripts/wire/<stage>.txt`).
Everything the launch and teardown do (namespaces, key generation, the stage-3
fingerprints, the spoofer restoring the ARP caches, ...) goes to the LOG pane.
If a stage fails to start, the prompt shows the error and the LOG pane the
details.

| Command | What it does |
|---|---|
| `stage <code> [beat]` | start a stage; one at a time: if one is running, it says so and does nothing. A real stage brings the network up (or reuses it); a `-local` stage runs on localhost |
| `end` | stop the running stage (the three actors); the stage-0 network, including the spoofer, **stays up** for the next stage |
| `net down` | tear the stage-0 network down (namespaces, iptables rules, spoofer). Only when no stage is running |
| `clear` | clear the CONTROL and LOG panes |
| `view [log\|spoof\|rec]` | switch the LOG pane between the progress log, the live ARP spoofer output and Eve's current recording (no argument: toggle log/spoof; from rec, back to log) |
| `exit` (or `quit`, or Ctrl-D) | `end`, tear the network down, close the console, back to your terminal |
| `help` | list the commands, stages and beats |

The LOG pane has three views:

| View | Shows | Switch to it |
|---|---|---|
| **log** (default) | the progress above | `view log`; `view` from spoof or rec; Ctrl-b `v` from spoof; Ctrl-b `j` from rec |
| **spoof** | the live output of the ARP spoofer from the hidden window, one `eve: told 10.0.0.1 that 10.0.0.2 is at ...` line per poisoning | `view spoof`; `view` or Ctrl-b `v` from log |
| **rec** | Eve's recording from the last stage run with the `record` beat, exactly as on disk: a first line naming the file (`== <repo>/recordings/<stage>.jsonl (stage 1c record, started HH:MM:SS) ==`), then the `{"stage": ...}` header and one `{"dir": ..., "body": "<hex>"}` line per frame as Eve writes it | `view rec`; Ctrl-b `j` from log or spoof |

Its title shows all three names, the active one highlighted (`LOG spoof rec` /
`log SPOOF rec` / `log spoof REC`). `view` with no argument still toggles log
and spoof (and goes from rec to log); Ctrl-b `v` does the same from any pane, and
Ctrl-b `j` toggles rec and log. Before the first stage (or after `net down`) the
spoof view says that no ARP spoofer is running, and fills in once the network
comes up. Until a stage with the `record` beat has started in this console, the
rec view says `no recording active (run a stage with the 'record' beat, e.g.
stage 1c record)`; once one has, it follows that file (`recordings/1c.jsonl`
for both `stage 1c record` and `stage 1c-local record`) and keeps showing it
after `end`, until the next `record` stage switches it to that stage's file.
Long hex lines wrap in the narrow pane. `clear` clears whichever view is shown
and keeps it. (Clicking the LOG title does not toggle it: tmux reports no mouse
event for the top title line.)

Every stage needs an explicit `end` before the next `stage`, also one that
failed to start: `stage` never tears a running stage down for you. `end` leaves
the network up; use `net down` (no stage running) or `exit` to take it down.

To get back to the control pane: click it, or press Ctrl-b then ↑. Ctrl-C at
the prompt only clears the line. Bob and Eve serve one session each then exit,
so every beat is `end` and a fresh `stage`. A pane whose process has exited keeps its
output and shows `[exited, status N]`. The first beat listed is the default (so
`stage 1c` runs the replay beat):

| Stage | What it adds | Beats |
|---|---|---|
| `0` | plaintext | `tamper`, `passive` |
| `1a` | AES-CBC, pre-shared key | `tamper`, `passive`, `record` |
| `1b` | encrypt-then-MAC | `replay`, `tamper`, `reflect`, `passive`, `record` |
| `1c` | sequence numbers + direction | `replay`, `tamper`, `reflect`, `drop`, `passive`, `record` |
| `2` | X25519 key exchange | `mitm`, `passive`, `record` |
| `3` | signed handshake, pinned fingerprints | `mitm`, `mitm-own-key`, `passive`, `record` |

Each code also has a `-local` form (`0-local`, `1a-local`, … `3-local`) with the
same beats, running the stage on `127.0.0.1` instead of over the namespaces; its
EVE pane title reads `(local)` rather than `(real)`, and it shows the same wire
diagram as its base stage. A `-local` stage needs no network and runs whether or
not the network is up.

Examples: `stage 0`, `stage 1c drop`, `stage 3 mitm-own-key`, `stage 2-local`.

A real stage is the attack of the "Real interception" section below: Alice dials
Bob's real address `10.0.0.2:9000` and Eve hijacks it with ARP spoofing; the
spoofer runs in a hidden tmux window. The network comes up on the first stage
and stays up: on a later stage the console reports `network already up; reusing
it` and re-checks that Alice's cache still points `10.0.0.2` at Eve, restarting
the spoofer if it died. `end` stops only Alice/Bob/Eve and leaves the network
(and spoofer) running; `exit` and `net down` stop the spoofer first (it re-ARPs,
so both caches heal), then remove Eve's iptables rules, the namespaces and the
bridge. `stage 3` prints both fingerprints in the LOG pane. Missing key material
(`keys/psk.bin` for 1a–1c, `keys/{alice,bob,eve}.pem` for stage 3) is generated
automatically, as you.

Why sudo once: stage 0 needs root, and Ubuntu caches sudo per terminal, so a
tmux pane could not reuse your terminal's sudo. `./start` therefore runs the
tmux server itself as root (its own socket, `cs407`): every pane is root and
never prompts, while Alice, Bob, Eve and keygen still run as you. On WSL2 run
`sudo apt install tmux iptables` once. If anything gets stuck, run `./start`
again: it cleans up whatever a previous run (or `./setup 0`) left behind. With
the mouse on, hold Shift while dragging to select text in Windows Terminal.

### Fallback: `./setup` (non-interactive)

`./setup` starts one beat per command, in a tmux session `cs407` (Eve across the
top, Bob bottom-left, Alice bottom-right), and tears the previous one down first.
It takes the same stage codes and beats:

```sh
sudo -v                  # cache sudo credentials (only needed for stage 0)
./setup <stage> [beat]   # start a demo
./setup down             # tear everything down
./setup --help
```

`./setup 0` runs its tmux server under sudo on a separate socket (`cs407-root`)
for the same reason as `./start`. `./setup down` removes everything the launcher
and the namespace scripts create (both tmux sessions, the namespaces, the bridge
and Eve's iptables rules) and is safe to run when nothing is up. Neither
launcher touches your real ARP or iptables state.

## Bob's payment service

Bob runs a payment service. Alice sends it orders in a published format,

```
pay <payee> <amount> <currency>      e.g.  pay bob 100 usd
```

(lowercase `pay`, payee `[a-z]+`, a positive whole amount, a three-letter
lowercase currency, single spaces; see "Application layer" in
[docs/PROTOCOL.md](docs/PROTOCOL.md)). Every message Bob accepts is shown as
before, and if it is an order his service executes it and prints the running
total per payee:

```
alice> pay bob 100 usd
bob: executing: pay bob 100 usd
bob: ledger: bob 100 usd
```

Any other line is plain chat. A `pay` line that breaks the format prints
`bob: rejected malformed command: ...` and executes nothing. The format is
public (Kerckhoffs' principle), so Eve knows exactly what to aim for.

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
`alice> pay eve 900 usd` and his service pays Eve:
`bob: executing: pay eve 900 usd`, `bob: ledger: eve 900 usd`.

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
`pay eve 900 usd` with no warning and executes it:
`bob: executing: pay eve 900 usd`, `bob: ledger: eve 900 usd`.

```sh
uv run messenger bob   --stage 1a
uv run messenger eve   --stage 1a --mode tamper --known "pay bob 100 usd" --want "pay eve 900 usd"
uv run messenger alice --stage 1a --connect 127.0.0.1:9001
```

## Stage 1b (encrypt-then-MAC)

Same `keys/psk.bin`. Alice types `pay bob 100 usd` in each beat.

Beat 1, tamper is now rejected: Bob prints `rejected a frame from alice: bad tag`
and executes nothing.

```sh
uv run messenger bob   --stage 1b
uv run messenger eve   --stage 1b --mode tamper --known "pay bob 100 usd" --want "pay eve 900 usd"
uv run messenger alice --stage 1b --connect 127.0.0.1:9001
```

Beat 2, replay succeeds: Bob shows the message twice and pays twice. His
ledger goes from `bob: ledger: bob 100 usd` to `bob: ledger: bob 200 usd`.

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

Beat 2, replay rejected: Bob shows the message once and executes it once
(`bob: ledger: bob 100 usd`), then prints
`rejected a frame from alice: unexpected sequence number 0, expected 1`; the
ledger stays at `bob 100 usd`. Type a second line to show the session survives.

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

Beat 5, record now, steal later. Eve records the session; it all looks opaque.
Alice types `pay bob 100 usd`, Bob types `hello alice`. Eve prints
`recording every frame to recordings/1c.jsonl` (`--record` works with any mode
and only watches: it never changes what is forwarded).

```sh
uv run messenger bob   --stage 1c
uv run messenger eve   --stage 1c --mode passive --record recordings/1c.jsonl
uv run messenger alice --stage 1c --connect 127.0.0.1:9001
```

Later Eve steals Alice's laptop (or a backup) and with it `keys/psk.bin`. One
command opens every recorded frame: `[alice -> bob] EVE DECRYPTED seq 0:
'pay bob 100 usd'`, `[bob -> alice] EVE DECRYPTED seq 0: 'hello alice'`, then
`decrypted 2 of 2 recorded frames with the stolen key`. The same key would open
every session ever run with it.

```sh
uv run messenger eve-decrypt --log recordings/1c.jsonl --psk keys/psk.bin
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
warning on either side, and executes it (`bob: ledger: eve 900 usd`).

```sh
uv run messenger bob   --stage 2
uv run messenger eve   --stage 2 --mode mitm --replace bob eve --replace 100 900
uv run messenger alice --stage 2 --connect 127.0.0.1:9001
```

Beat 3, record now, steal later, fails. Record a session as in stage 1c beat 5:

```sh
uv run messenger bob   --stage 2
uv run messenger eve   --stage 2 --mode passive --record recordings/2.jsonl
uv run messenger alice --stage 2 --connect 127.0.0.1:9001
```

Then try the stolen laptop again. Eve prints the two shares she recorded, then
`recorded 2 encrypted DATA frames; no stored key opens them`: the session keys
came from `Z = X25519(a, B)`, and the ephemeral secrets `a` and `b` were dropped
when the handshake ended and never written to any file. `keys/psk.bin` plays no
part in stage 2. Exit status 1.

```sh
uv run messenger eve-decrypt --log recordings/2.jsonl --psk keys/psk.bin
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

Beat 4, record now, steal later, fails even with Alice's long-term key. Record a
session:

```sh
uv run messenger bob   --stage 3 --identity keys/bob.pem --peer-fingerprint "FP_ALICE"
uv run messenger eve   --stage 3 --mode passive --record recordings/3.jsonl
uv run messenger alice --stage 3 --identity keys/alice.pem --peer-fingerprint "FP_BOB" --connect 127.0.0.1:9001
```

Now Eve steals `keys/alice.pem`, the only secret on Alice's disk. Eve recognises
it as `alice's key, as recorded in the handshake`, and explains why it does not
help: it is an RSA-PSS signing key that only signed the transcript, encrypted
nothing and is not an input to `Z`. It would let Eve impersonate Alice in a
future handshake, but it does not read this past one. Exit status 1.

```sh
uv run messenger eve-decrypt --log recordings/3.jsonl --identity keys/alice.pem
```

## Real interception (network namespaces)

The sections above put Alice on Eve's port by hand. This one is the real attack:
Alice dials Bob's real address `10.0.0.2:9000`, and Eve hijacks the flow by ARP
spoofing. Everything happens inside Linux network namespaces on a bridge with no
uplink, so nothing touches a real network.

Needs `sudo`. On WSL2, install iptables first and load the NAT modules (both are
harmless if already present):

```sh
sudo apt install iptables
sudo modprobe iptable_nat nf_nat
```

Run `uv sync` once so `.venv/bin/messenger` exists. Each step below is its own
terminal unless noted; the root helper scripts can share one.

**1 — Build the topology** (root). Three namespaces on a bridge, fixed MACs,
forwarding on in Eve. Prints every cache:

```sh
sudo bash scripts/netns_up.sh
```

**2 — Alice's ARP cache before the attack.** `10.0.0.2` is at Bob's real MAC
`02:00:00:00:00:02`:

```sh
sudo ip netns exec alice ip neigh show 10.0.0.2
```

**3 — Bob listens** on his real address (runs as you, not root):

```sh
sudo scripts/in_ns.sh bob .venv/bin/messenger bob --stage 0 --listen 0.0.0.0:9000
```

**4 — Eve's transparent proxy.** `--upstream original` makes Eve read the
hijacked connection's original destination (`SO_ORIGINAL_DST`) and dial it
herself; `tamper` rewrites `bob`→`eve` and `100`→`900`:

```sh
sudo scripts/in_ns.sh eve .venv/bin/messenger eve --stage 0 \
    --listen 0.0.0.0:9001 --upstream original \
    --mode tamper --replace bob eve --replace 100 900
```

**5 — Turn interception on** (root). REDIRECTs TCP :9000 into Eve's proxy on
:9001, and SNATs her onward connection so Bob sees it as coming from Alice:

```sh
sudo bash scripts/eve_intercept.sh on
```

**6 — Start the ARP spoofer** (root; needs `CAP_NET_RAW`). It tells Alice that
`10.0.0.2` is at Eve's MAC and Bob that `10.0.0.1` is at Eve's MAC, once a
second:

```sh
sudo ROOT=1 scripts/in_ns.sh eve .venv/bin/messenger spoof \
    --iface eth0 --target 10.0.0.1 --target 10.0.0.2
```

**7 — Alice's poisoned cache.** `10.0.0.2` now points at Eve's MAC
`02:00:00:00:00:03`:

```sh
sudo ip netns exec alice ip neigh show 10.0.0.2
```

**8 — Alice chats with "Bob".** She connects to Bob's real address, unaware Eve
is in the middle. Type `pay bob 100 usd`:

```sh
sudo scripts/in_ns.sh alice .venv/bin/messenger alice --stage 0 --connect 10.0.0.2:9000
```

Bob's terminal shows `connection from 10.0.0.1` (the SNAT), `alice> pay eve
900 usd` (the tamper) and `bob: executing: pay eve 900 usd`. Eve's terminal shows `intercepted alice's connection to
10.0.0.2:9000`.

**9 — Tear down.** Ctrl-C the spoofer first: it re-ARPs both sides, so the
caches heal (check with step 2's command). Then:

```sh
sudo bash scripts/eve_intercept.sh off
sudo bash scripts/netns_down.sh
```

Before building on this, confirm the kernel supports it with
`sudo bash scripts/netns_smoke.sh`.
