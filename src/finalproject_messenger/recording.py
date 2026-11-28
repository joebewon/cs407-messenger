"""Record now, steal later.

Eve records every frame she sees (``messenger eve --record PATH``). Later she
steals a key file from Alice's laptop and tries to decrypt the recording
(``messenger eve-decrypt``):

- Stages 1a to 1c: every message was protected by keys/psk.bin, a key that
  lives in a file for as long as it is in use. Stealing the file opens every
  recorded frame, past and future.
- Stages 2 and 3: every session key came from Z = X25519(a, B) = X25519(b, A),
  where a and b are ephemeral secrets made for one handshake and dropped when
  it ends. No file holds them, so there is nothing to steal that opens the
  recording. Stage 3's long-term RSA key only signs. This is forward secrecy.

The decrypting side uses only the public parsers and the stolen key file.
"""

import json
import threading
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from finalproject_messenger.attacks import PARSERS, describe, show_text
from finalproject_messenger.channel import (
    STAGES,
    EncryptOnlyChannel,
    Reject,
    parse_1a,
    parse_1b,
    parse_1c,
)
from finalproject_messenger.crypto import (
    Keys,
    fingerprint,
    format_fingerprint,
    mac_ok,
    public_der,
)
from finalproject_messenger.eve import LABELS, Console, Direction, FrameHandler
from finalproject_messenger.handshake import DATA, HELLO, HELLO_REPLY, HandshakeError

Frames = list[tuple[Direction, bytes]]

# ---------------------------------------------------------------- recording


class Recorder:
    """Wrap an attack: log every frame Eve receives, then hand it on unchanged.

    The log is JSON lines: first ``{"stage": ...}``, then one
    ``{"dir": "a2b", "body": "<hex>"}`` per frame. Recording is passive: what
    gets forwarded is exactly what the wrapped attack returns.
    """

    def __init__(self, attack: FrameHandler, path: Path, stage: str) -> None:
        self.attack = attack
        self.path = path
        self.lock = threading.Lock()  # both pump threads write to the same file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"stage": stage}) + "\n", encoding="utf-8")

    def on_frame(self, direction: Direction, body: bytes) -> Frames:
        record = json.dumps({"dir": direction, "body": body.hex()})
        with self.lock, self.path.open("a", encoding="utf-8") as log:
            log.write(record + "\n")
        return self.attack.on_frame(direction, body)


def read_log(path: Path) -> tuple[str, Frames]:
    """Return the stage and the frames of a recording; ValueError if malformed."""
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    if not records or not isinstance(records[0], dict):
        raise ValueError(f"{path} does not start with a stage header")
    stage = records[0].get("stage")
    if stage not in STAGES:
        raise ValueError(f"{path} does not start with a stage header")
    frames: Frames = []
    for number, record in enumerate(records[1:], start=2):
        ok = isinstance(record, dict) and record.get("dir") in LABELS
        if not ok or not isinstance(record.get("body"), str):
            raise ValueError(f"{path}, line {number}: not a recorded frame")
        frames.append((record["dir"], bytes.fromhex(record["body"])))
    return stage, frames


# ---------------------------------------------------------------- stealing


def open_with_stolen_key(
    stage: str, keys: Keys, body: bytes
) -> tuple[int | None, bytes]:
    """Parse a 1a/1b/1c body, check its tag with k_M, decrypt with k_E.

    Returns the sequence number (None before 1c) and the plaintext; raises
    Reject if the frame does not open with these keys.
    """
    seq = None
    if stage == "1a":
        iv, ct = parse_1a(body)
    elif stage == "1b":
        iv, ct, tag = parse_1b(body)
        if not mac_ok(keys.mac, iv + ct, tag):
            raise Reject("bad tag: not the key these frames were made with")
    else:
        frame = parse_1c(body)
        iv, ct = frame.iv, frame.ct
        if not mac_ok(keys.mac, frame.dir + frame.seq + iv + ct, frame.tag):
            raise Reject("bad tag: not the key these frames were made with")
        seq = int.from_bytes(frame.seq, "big")
    return seq, EncryptOnlyChannel(keys).decrypt(iv, ct)


def read_plaintext(frames: Frames, console: Console) -> int:
    """Stage 0: nothing to steal, the recording is the plaintext."""
    for direction, body in frames:
        console.act(direction, f"READ {show_text(body)}")
    console.info("stage 0 was never encrypted: the recording is the plaintext")
    return 0


def decrypt_with_psk(stage: str, frames: Frames, keys: Keys, console: Console) -> int:
    """Stages 1a to 1c: open every recorded frame with the stolen pre-shared key."""
    opened = 0
    for direction, body in frames:
        try:
            seq, plaintext = open_with_stolen_key(stage, keys, body)
        except Reject as reject:
            console.act(direction, f"could not open a frame: {reject.reason}")
            continue
        where = "" if seq is None else f" seq {seq}"
        console.act(direction, f"DECRYPTED{where}: {show_text(plaintext)}")
        opened += 1
    console.info(
        f"decrypted {opened} of {len(frames)} recorded frames with the stolen key"
    )
    return 0 if opened == len(frames) else 1


def explain_no_stored_key(
    stage: str,
    frames: Frames,
    psk: Keys | None,
    identity: RSAPrivateKey | None,
    console: Console,
) -> int:
    """Stages 2 and 3: show what was recorded and why no stolen file opens it."""
    data = 0
    keys_seen: dict[bytes, str] = {}  # fingerprint -> whose public key it was
    for direction, body in frames:
        if body[:1] == DATA:
            data += 1
            continue
        console.saw(direction, len(body), describe(stage, body))
        if stage == "3" and body[:1] in (HELLO, HELLO_REPLY):
            try:
                pk = PARSERS["3"](body).pk
            except Reject, HandshakeError:
                continue
            keys_seen[fingerprint(pk)] = "alice" if body[:1] == HELLO else "bob"
    console.info(
        f"recorded {data} encrypted DATA frame{'' if data == 1 else 's'}; no stored key opens {'it' if data == 1 else 'them'}:"
    )
    console.info("  each is sealed with k_E || k_M = HKDF(Z, salt = A || B),")
    console.info("  where Z = X25519(a, B) = X25519(b, A).")
    console.info("  A and B are the shares above, public; Z needs a or b as well.")
    console.info("  a and b were ephemeral: made fresh for this one handshake, held")
    console.info("  only in Alice's and Bob's memory, dropped when it ended, and")
    console.info("  never written to any file. There is no file to steal.")
    if psk is not None:
        console.info(
            f"--psk: stage {stage} uses no pre-shared key; the file is useless"
        )
    if identity is not None and stage == "2":
        console.info("--identity: stage 2 has no long-term keys at all")
    if identity is not None and stage == "3":
        fp = fingerprint(public_der(identity))
        owner = keys_seen.get(fp)
        whose = (
            f"{owner}'s key, as recorded in the handshake"
            if owner
            else "no key in this recording"
        )
        console.info(f"--identity: loaded {format_fingerprint(fp)[:19]}.. ({whose})")
        console.info("  it is an RSA-PSS signing key: in the handshake it only signed")
        console.info("  the transcript. It encrypted nothing and is not an input to Z,")
        console.info("  so it yields no session key. It would let Eve impersonate its")
        console.info("  owner in a future handshake, not read this past one.")
    return 1


def steal(
    stage: str,
    frames: Frames,
    console: Console,
    psk: Keys | None = None,
    identity: RSAPrivateKey | None = None,
) -> int:
    """Try to read a recording with whatever Eve stole. Returns an exit status."""
    if stage == "0":
        return read_plaintext(frames, console)
    if stage in ("2", "3"):
        return explain_no_stored_key(stage, frames, psk, identity, console)
    if psk is None:
        raise ValueError(
            f"stage {stage} frames are encrypted under the pre-shared key; "
            "pass --psk with a stolen copy of keys/psk.bin"
        )
    return decrypt_with_psk(stage, frames, psk, console)
