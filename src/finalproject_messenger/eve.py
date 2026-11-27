"""Eve: a TCP proxy on the path between Alice and Bob.

Eve only ever sees bytes on the wire. She shares the public protocol code with
the honest parties (framing, frame parsing, the handshake messages), but none of
their keys or memory.

Each frame she reads goes through an attack (see attacks.py), which decides
what to send on and where. The proxy itself is the same at every stage.
"""

import socket
import threading
from collections.abc import Callable
from typing import Literal, Protocol

from finalproject_messenger.framing import FramingError, recv_frame, send_frame

Direction = Literal["a2b", "b2a"]  # a2b: Alice (client) to Bob (upstream)

LABELS: dict[Direction, str] = {"a2b": "alice -> bob", "b2a": "bob -> alice"}
SENDERS: dict[Direction, str] = {"a2b": "alice", "b2a": "bob"}


def other(direction: Direction) -> Direction:
    """The opposite direction: where a reflected frame goes."""
    return "b2a" if direction == "a2b" else "a2b"


class FrameHandler(Protocol):
    """What the proxy needs from an attack."""

    def on_frame(
        self, direction: Direction, body: bytes
    ) -> list[tuple[Direction, bytes]]:
        """Return the frames to send on, each with the direction to send it in."""
        ...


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

    def saw(self, direction: Direction, size: int, description: str) -> None:
        """A frame Eve observed on the wire, already broken into its fields."""
        prefix = self._paint(self._DIM, f"[{LABELS[direction]}] {size} bytes: ")
        self.write(prefix + self._paint(self._BOLD, description))

    def act(self, direction: Direction, text: str) -> None:
        """Something Eve did to the traffic."""
        self.write(self._paint(self._RED, f"[{LABELS[direction]}] EVE {text}"))


def listen(address: tuple[str, int]) -> socket.socket:
    """Return a TCP socket listening on ``address`` for one connection."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(address)
    listener.listen(1)
    return listener


def run_proxy(
    listener: socket.socket,
    upstream: tuple[str, int] | None,
    attack: FrameHandler,
    console: Console,
    resolve_upstream: Callable[[socket.socket], tuple[str, int]] | None = None,
) -> None:
    """Accept one client, connect to ``upstream`` and relay through ``attack``.

    If ``resolve_upstream`` is given, the upstream address is read from the
    accepted client socket instead (the transparent-proxy case: Alice's
    connection was REDIRECTed here and her intended destination is recovered
    with ``SO_ORIGINAL_DST``). Returns once both directions have closed.
    """
    client, client_address = listener.accept()
    with client:
        console.info(f"alice connected from {client_address[0]}:{client_address[1]}")
        if resolve_upstream is not None:
            try:
                upstream = resolve_upstream(client)
            except OSError as error:
                console.info(f"cannot read alice's original destination: {error}")
                return
            console.info(
                f"intercepted alice's connection to {upstream[0]}:{upstream[1]}"
            )
        if upstream is None:
            console.info("no upstream to connect to")
            return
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
        attack: FrameHandler,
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
