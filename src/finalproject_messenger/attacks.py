"""Eve's attacks: one class per thing she does to the traffic.

An attack sees every frame the proxy reads and returns the frames to send on,
each with its direction. Attacks use only the public protocol code; they never
see Alice's or Bob's keys.
"""

import threading
from abc import ABC, abstractmethod
from typing import NamedTuple

from finalproject_messenger.channel import (
    DHChannel,
    Reject,
    parse_1a,
    parse_1b,
    parse_1c,
    parse_data,
)
from finalproject_messenger.crypto import BLOCK_SIZE, Keys, dh_keypair
from finalproject_messenger.eve import Console, Direction, other
from finalproject_messenger.handshake import (
    DATA,
    HELLO,
    HELLO_REPLY,
    KEYS_INFO_V2,
    HandshakeError,
    parse_hello,
    session_keys,
)

MODES = ("passive", "tamper", "replay", "reflect", "drop", "mitm")
FRAME_ATTACKS = ("passive", "tamper", "replay", "reflect", "drop")  # stages 1a-1c
AVAILABLE = {
    "0": ("passive", "tamper"),
    "1a": FRAME_ATTACKS,
    "1b": FRAME_ATTACKS,
    "1c": FRAME_ATTACKS,
    "2": ("passive", "mitm"),
}
WAIT = 30.0  # seconds Eve waits for her handshake with Bob before giving up


def parse_stage2(body: bytes) -> NamedTuple:
    """Split any stage 2 frame by its type byte."""
    if body[:1] == DATA:
        return parse_data(body)
    return parse_hello(body, body[:1] if body[:1] == HELLO_REPLY else HELLO)


PARSERS = {"1a": parse_1a, "1b": parse_1b, "1c": parse_1c, "2": parse_stage2}
IV_OFFSET = {"1a": 0, "1b": 0, "1c": 1 + 8}  # where the IV starts: after dir, seq

Out = list[tuple[Direction, bytes]]  # frames to send on, with their directions


def short_hex(value: bytes, limit: int = 8) -> str:
    """The first ``limit`` bytes of ``value`` in hex, marked if cut short."""
    return value[:limit].hex() + (".." if len(value) > limit else "")


def show_fields(fields: dict[str, bytes]) -> str:
    """Show parsed fields as ``name[length]=hex``."""
    return "  ".join(f"{name}[{len(v)}]={short_hex(v)}" for name, v in fields.items())


def show_text(body: bytes) -> str:
    """Show a body as quoted text, or as hex if it is not UTF-8."""
    try:
        return repr(body.decode("utf-8"))  # repr keeps control bytes harmless
    except UnicodeDecodeError:
        return f"<not UTF-8> {short_hex(body, 32)}"


def describe(stage: str, body: bytes) -> str:
    """What Eve can read in a frame body, given the public format of ``stage``."""
    try:
        if stage == "0":
            return show_text(body)
        return show_fields(PARSERS[stage](body)._asdict())
    except Reject, HandshakeError:
        return f"<malformed> {short_hex(body, 32)}"


class Attack(ABC):
    """Base class: knows the stage, so it can print frames field by field."""

    def __init__(self, console: Console, stage: str) -> None:
        self.console = console
        self.stage = stage

    def observe(self, direction: Direction, body: bytes) -> None:
        self.console.saw(direction, len(body), describe(self.stage, body))

    @abstractmethod
    def on_frame(self, direction: Direction, body: bytes) -> Out:
        """Handle one intercepted frame body travelling in ``direction``.

        Returns the frames to send on, each with the direction to send it in.
        ``[(direction, body)]`` forwards unchanged, ``[]`` drops the frame, and
        longer lists replay or inject. Using the other direction reflects a
        frame back to its sender.
        """


class Passive(Attack):
    """Forward everything unchanged and print what goes past."""

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        return [(direction, body)]


def substitute(text: bytes, replacements: list[tuple[bytes, bytes]]) -> bytes:
    """Apply each (old, new) replacement to ``text``, in the order given."""
    for old, new in replacements:
        text = text.replace(old, new)
    return text


class ReplaceText(Attack):
    """Stage 0 tamper: substitute text in every frame, in both directions.

    Replacements are applied in the order given.
    """

    def __init__(self, console: Console, replacements: list[tuple[str, str]]) -> None:
        super().__init__(console, "0")
        self.replacements = [(old.encode(), new.encode()) for old, new in replacements]

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        rewritten = substitute(body, self.replacements)
        if rewritten != body:
            self.console.act(
                direction, f"REWROTE {show_text(body)} -> {show_text(rewritten)}"
            )
        return [(direction, rewritten)]


def block(text: str) -> bytes:
    """``text`` as UTF-8, zero-padded or truncated to one AES block."""
    return text.encode()[:BLOCK_SIZE].ljust(BLOCK_SIZE, b"\0")


def iv_delta(known: str, want: str) -> bytes:
    """delta = known XOR want, each taken as one 16-byte block."""
    return bytes(k ^ w for k, w in zip(block(known), block(want)))


def flip_iv(body: bytes, offset: int, delta: bytes) -> bytes:
    """XOR ``delta`` into the 16-byte IV that starts at ``offset`` in ``body``."""
    iv = body[offset : offset + BLOCK_SIZE]
    flipped = bytes(i ^ d for i, d in zip(iv, delta))
    return body[:offset] + flipped + body[offset + BLOCK_SIZE :]


class FlipIV(Attack):
    """Stage 1a+ tamper: CBC malleability.

    The first plaintext block is Dec(k, c_1) XOR iv. XORing delta into the IV
    therefore XORs delta into the first block Bob decrypts, without the key.
    Applied to every alice -> bob frame.
    """

    def __init__(self, console: Console, stage: str, known: str, want: str) -> None:
        super().__init__(console, stage)
        self.delta = iv_delta(known, want)
        self.known, self.want = known, want

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        if direction != "a2b":
            return [(direction, body)]
        self.console.act(
            direction,
            f"XORed delta={self.delta.hex()} into the IV "
            f"({self.known!r} -> {self.want!r})",
        )
        return [(direction, flip_iv(body, IV_OFFSET[self.stage], self.delta))]


class Replay(Attack):
    """Forward each alice -> bob frame, then send a recorded copy of it again."""

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        if direction != "a2b":
            return [(direction, body)]
        self.console.act(direction, "REPLAYED that frame: sent it to bob twice")
        return [(direction, body), (direction, body)]


class Reflect(Attack):
    """Send a copy of each alice -> bob frame back to Alice, then forward it.

    The copy goes first: once Bob has the frame he may finish and hang up, and
    then the line to Alice could be closed before the copy is sent.
    """

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        if direction != "a2b":
            return [(direction, body)]
        self.console.act(direction, "REFLECTED that frame back to alice as well")
        return [(other(direction), body), (direction, body)]


class Drop(Attack):
    """Silently drop the ``n``-th alice -> bob frame (counting from 1)."""

    def __init__(self, console: Console, stage: str, n: int) -> None:
        super().__init__(console, stage)
        self.n = n
        self.seen = 0

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        if direction != "a2b":
            return [(direction, body)]
        self.seen += 1
        if self.seen != self.n:
            return [(direction, body)]
        self.console.act(direction, f"DROPPED alice's frame number {self.n}")
        return []


def show_keys(keys: Keys) -> str:
    return f"k_E={short_hex(keys.enc)} k_M={short_hex(keys.mac)}"


class ManInTheMiddle(Attack):
    """Stage 2: a separate handshake with each side, then re-encrypt everything.

    To Alice, Eve plays Bob (a responder channel); to Bob, she plays Alice (an
    initiator channel). Each DATA frame is opened with one channel, which runs
    every 1c check, and sealed again with the other, which supplies the right
    dir and seq. Both ends therefore accept everything.
    """

    def __init__(self, console: Console, replace: list[tuple[str, str]]) -> None:
        super().__init__(console, "2")
        self.replacements = [(old.encode(), new.encode()) for old, new in replace]
        self.alice = DHChannel("responder")  # Eve <-> Alice
        self.bob = DHChannel("initiator")  # Eve <-> Bob
        self.bob_ready = threading.Event()  # set once the keys with Bob exist

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        try:
            if body[:1] == HELLO and direction == "a2b":
                return self.on_hello(body)
            if body[:1] == HELLO_REPLY and direction == "b2a":
                return self.on_hello_reply(body)
            if body[:1] == DATA:
                return self.relay(direction, body)
        except (Reject, HandshakeError) as error:
            self.console.act(direction, f"could not handle that frame ({error})")
            return []
        return [(direction, body)]

    def on_hello(self, body: bytes) -> Out:
        """Alice's HELLO: answer it with Eve's share, and greet Bob with another."""
        a = parse_hello(body).share
        to_alice_secret, e1 = dh_keypair()
        self.alice.keys = session_keys(to_alice_secret, a, a, e1, KEYS_INFO_V2)
        self.to_bob_secret, self.e2 = dh_keypair()
        self.console.act(
            "b2a", f"ANSWERED alice's HELLO with my share E1={short_hex(e1)}"
        )
        self.console.act("a2b", f"SENT bob my own HELLO with E2={short_hex(self.e2)}")
        self.console.act("b2a", f"keys shared with alice: {show_keys(self.alice.keys)}")
        return [("b2a", HELLO_REPLY + e1), ("a2b", HELLO + self.e2)]

    def on_hello_reply(self, body: bytes) -> Out:
        """Bob's HELLO_REPLY: finish the handshake with Bob; Alice never sees it."""
        b = parse_hello(body, HELLO_REPLY).share
        self.bob.keys = session_keys(self.to_bob_secret, b, self.e2, b, KEYS_INFO_V2)
        self.bob_ready.set()
        self.console.act("a2b", f"keys shared with bob:   {show_keys(self.bob.keys)}")
        return []

    def relay(self, direction: Direction, body: bytes) -> Out:
        """Verify and decrypt with one side's keys, rewrite, re-encrypt for the other."""
        if not self.bob_ready.wait(WAIT):
            raise HandshakeError("no handshake with bob")
        sides = {"a2b": (self.alice, self.bob), "b2a": (self.bob, self.alice)}
        source, target = sides[direction]
        plaintext = source.open(body)
        self.console.act(direction, f"READ plaintext {show_text(plaintext)}")
        rewritten = substitute(plaintext, self.replacements)
        if rewritten != plaintext:
            self.console.act(
                direction,
                f"REWROTE {show_text(plaintext)} -> {show_text(rewritten)}",
            )
        return [(direction, target.seal(rewritten))]


def make_attack(
    stage: str,
    mode: str,
    console: Console,
    *,
    replace: list[tuple[str, str]] | None = None,
    known: str | None = None,
    want: str | None = None,
    drop: int | None = None,
) -> Attack:
    """Return Eve's attack for ``stage`` and ``mode``, or raise ValueError."""
    if mode not in AVAILABLE.get(stage, ()):
        available = ", ".join(AVAILABLE.get(stage, ())) or "none yet"
        raise ValueError(
            f"--mode {mode} is not available at stage {stage} (available: {available})"
        )
    if mode == "passive":
        return Passive(console, stage)
    if mode == "mitm":
        return ManInTheMiddle(console, replace or [])
    if mode == "replay":
        return Replay(console, stage)
    if mode == "reflect":
        return Reflect(console, stage)
    if mode == "drop":
        if drop is None or drop < 1:
            raise ValueError("--mode drop needs --drop N, with N >= 1")
        return Drop(console, stage, drop)
    if stage == "0":
        if not replace:
            raise ValueError("--mode tamper at stage 0 needs at least one --replace")
        return ReplaceText(console, replace)
    if known is None or want is None:
        raise ValueError(f"--mode tamper at stage {stage} needs --known and --want")
    return FlipIV(console, stage, known, want)
