"""Eve: a TCP proxy on the path between Alice and Bob.

Eve only ever sees bytes on the wire. She shares the framing code with the
honest parties and nothing else: no keys, no channel objects, no memory.

Each frame she reads goes through an Attack, which decides what to send on.
A stage's attack on the protocol is one Attack subclass; the proxy is reused.
"""

import socket
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Literal

from finalproject_messenger.framing import FramingError, recv_frame, send_frame

Direction = Literal["a2b", "b2a"]  # a2b: Alice (client) to Bob (upstream)

LABELS: dict[Direction, str] = {"a2b": "alice -> bob", "b2a": "bob -> alice"}
SENDERS: dict[Direction, str] = {"a2b": "alice", "b2a": "bob"}
MODES = ("passive", "tamper", "mitm")


def describe(body: bytes) -> str:
    """Show a frame body as quoted text, or as hex if it is not UTF-8."""
    try:
        return repr(body.decode("utf-8"))  # repr keeps control bytes harmless
    except UnicodeDecodeError:
        preview = body[:32].hex(" ")
        return f"<not UTF-8> {preview}{' ...' if len(body) > 32 else ''}"


class Console:
    """Eve's terminal. Observations are dim, Eve's own actions are red."""

    _DIM = "\033[2m"
    _BOLD = "\033[1m"
    _RED = "\033[1;31m"
    _RESET = "\033[0m"

    def __init__(self, write: Callable[[str], None], color: bool) -> None:
        self.color = color
        self.write = write

    def _paint(self, style: str, text: str) -> str:
        return f"{style}{text}{self._RESET}" if self.color else text

    def info(self, text: str) -> None:
        """A status line: connections opening and closing."""
        self.write(f"eve: {text}")

    def saw(self, direction: Direction, body: bytes) -> None:
        """A frame Eve observed on the wire."""
        prefix = self._paint(self._DIM, f"[{LABELS[direction]}] {len(body)} bytes: ")
        self.write(prefix + self._paint(self._BOLD, describe(body)))

    def act(self, direction: Direction, text: str) -> None:
        """Something Eve did to the traffic."""
        self.write(self._paint(self._RED, f"[{LABELS[direction]}] EVE {text}"))


class Attack(ABC):
    """What Eve does with each frame she intercepts."""

    def __init__(self, console: Console) -> None:
        self.console = console

    @abstractmethod
    def on_frame(
        self, direction: Direction, body: bytes
    ) -> list[tuple[Direction, bytes]]:
        """Handle one intercepted frame body travelling in ``direction``.

        Returns the frames to send on, each with the direction to send it in.
        ``[(direction, body)]`` forwards unchanged, ``[]`` drops the frame, and
        longer lists replay or inject. Using the other direction reflects a
        frame back to its sender.
        """


class PassiveAttack(Attack):
    """Forward everything unchanged and print what goes past."""

    def on_frame(
        self, direction: Direction, body: bytes
    ) -> list[tuple[Direction, bytes]]:
        self.console.saw(direction, body)
        return [(direction, body)]


class ReplaceAttack(Attack):
    """Stage 0 tamper: substitute text in every frame, in both directions.

    Replacements are applied in the order given.
    """

    def __init__(self, console: Console, replacements: list[tuple[str, str]]) -> None:
        super().__init__(console)
        self.replacements = [(old.encode(), new.encode()) for old, new in replacements]

    def on_frame(
        self, direction: Direction, body: bytes
    ) -> list[tuple[Direction, bytes]]:
        self.console.saw(direction, body)
        rewritten = body
        for old, new in self.replacements:
            rewritten = rewritten.replace(old, new)
        if rewritten != body:
            self.console.act(
                direction, f"REWROTE {describe(body)} -> {describe(rewritten)}"
            )
        return [(direction, rewritten)]


def make_attack(
    stage: str, mode: str, replacements: list[tuple[str, str]], console: Console
) -> Attack:
    """Return Eve's attack for ``stage`` and ``mode``, or raise ValueError."""
    if stage != "0":
        raise NotImplementedError(f"Eve has no attacks for stage {stage} yet")
    if replacements and mode != "tamper":
        raise ValueError("--replace only applies to --mode tamper")
    if mode == "passive":
        return PassiveAttack(console)
    if mode == "tamper":
        if not replacements:
            raise ValueError("--mode tamper at stage 0 needs at least one --replace")
        return ReplaceAttack(console, replacements)
    if mode == "mitm":
        raise ValueError(
            "--mode mitm is not available at stage 0: there is no handshake to "
            "intercept, and tamper already rewrites everything"
        )
    raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")


def listen(address: tuple[str, int]) -> socket.socket:
    """Return a TCP socket listening on ``address`` for one connection."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(address)
    listener.listen(1)
    return listener


def run_proxy(
    listener: socket.socket,
    upstream: tuple[str, int],
    attack: Attack,
    console: Console,
) -> None:
    """Accept one client, connect to ``upstream`` and relay through ``attack``.

    Returns once both directions have closed.
    """
    client, client_address = listener.accept()
    with client:
        console.info(f"alice connected from {client_address[0]}:{client_address[1]}")
        try:
            server = socket.create_connection(upstream)
        except OSError as error:
            console.info(f"cannot reach bob at {upstream[0]}:{upstream[1]}: {error}")
            return
        with server:
            console.info(f"connected to bob at {upstream[0]}:{upstream[1]}")
            _Relay(client, server, attack, console).run()
    console.info("both sides closed; done")


class _Relay:
    """Two pump threads, one per direction, moving whole frames."""

    def __init__(
        self,
        client: socket.socket,
        server: socket.socket,
        attack: Attack,
        console: Console,
    ) -> None:
        self.attack = attack
        self.console = console
        self.sources: dict[Direction, socket.socket] = {"a2b": client, "b2a": server}
        self.targets: dict[Direction, socket.socket] = {"a2b": server, "b2a": client}
        # Both pumps may write to the same socket (a reflected frame), so each
        # socket gets a lock to keep frames from interleaving.
        self.send_locks = {direction: threading.Lock() for direction in self.targets}

    def run(self) -> None:
        pumps = [
            threading.Thread(target=self._pump, args=(direction,))
            for direction in self.sources
        ]
        for pump in pumps:
            pump.start()
        for pump in pumps:
            pump.join()

    def _pump(self, direction: Direction) -> None:
        """Relay frames in one direction until its sender closes."""
        try:
            while (body := recv_frame(self.sources[direction])) is not None:
                for out_direction, out_body in self.attack.on_frame(direction, body):
                    with self.send_locks[out_direction]:
                        send_frame(self.targets[out_direction], out_body)
        except (FramingError, OSError) as error:
            self.console.info(
                f"[{LABELS[direction]}] {error}; closing both connections"
            )
            for sock in self.targets.values():
                _shutdown(sock, socket.SHUT_RDWR)
            return
        # Pass the half-close on, so the other side still gets trailing frames.
        self.console.info(f"{SENDERS[direction]} closed its side; passing it on")
        _shutdown(self.targets[direction], socket.SHUT_WR)


def _shutdown(sock: socket.socket, how: int) -> None:
    """Shut down ``sock``, ignoring a socket that is already disconnected."""
    try:
        sock.shutdown(how)
    except OSError:
        pass
