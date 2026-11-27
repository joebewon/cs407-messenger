"""Eve's attacks: one class per thing she does to the traffic.

An attack sees every frame the proxy reads and returns the frames to send on,
each with its direction. Attacks use only the public protocol code; they never
see Alice's or Bob's keys.
"""

from abc import ABC, abstractmethod

from finalproject_messenger.channel import Reject, parse_1a, parse_1b, parse_1c
from finalproject_messenger.crypto import BLOCK_SIZE
from finalproject_messenger.eve import Console, Direction, other

MODES = ("passive", "tamper", "replay", "reflect", "drop")
FRAME_ATTACKS = ("passive", "tamper", "replay", "reflect", "drop")  # stages 1a-1c
AVAILABLE = {
    "0": ("passive", "tamper"),
    "1a": FRAME_ATTACKS,
    "1b": FRAME_ATTACKS,
    "1c": FRAME_ATTACKS,
}
PARSERS = {"1a": parse_1a, "1b": parse_1b, "1c": parse_1c}  # data frame layouts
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
    except Reject:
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


class ReplaceText(Attack):
    """Stage 0 tamper: substitute text in every frame, in both directions.

    Replacements are applied in the order given.
    """

    def __init__(self, console: Console, replacements: list[tuple[str, str]]) -> None:
        super().__init__(console, "0")
        self.replacements = [(old.encode(), new.encode()) for old, new in replacements]

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        rewritten = body
        for old, new in self.replacements:
            rewritten = rewritten.replace(old, new)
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
    """Forward each alice -> bob frame, and also send a copy back to Alice."""

    def on_frame(self, direction: Direction, body: bytes) -> Out:
        self.observe(direction, body)
        if direction != "a2b":
            return [(direction, body)]
        self.console.act(direction, "REFLECTED that frame back to alice as well")
        return [(direction, body), (other(direction), body)]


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
