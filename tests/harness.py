"""Run Alice, Bob and (optionally) Eve in threads on ephemeral localhost ports."""

import socket
import threading
from collections.abc import Callable, Iterator

from finalproject_messenger import eve
from finalproject_messenger.channel import Channel
from finalproject_messenger.peer import listen, run_session
from finalproject_messenger.service import PaymentService

TIMEOUT = 5.0
ANY_PORT = ("127.0.0.1", 0)


class Party:
    """A chat participant that sends ``lines`` and then waits for ``expect`` events.

    An event is a message shown from the peer or a rejected frame. Waiting
    before half-closing keeps the test independent of which side finishes first.
    With ``service=True`` the party runs Bob's payment service on what it accepts.
    """

    def __init__(
        self,
        peer_name: str,
        channel: Channel,
        lines: list[str],
        expect: int = 1,
        service: bool = False,
    ) -> None:
        self.peer_name = peer_name
        self.channel = channel
        self._lines = lines
        self.expect = expect
        self.output: list[str] = []
        self.events = 0
        self.done = threading.Event()
        self.service = PaymentService(self.write) if service else None
        if expect == 0:
            self.done.set()

    def write(self, text: str) -> None:
        self.output.append(text)
        if text.startswith(f"{self.peer_name}> ") or "rejected a frame" in text:
            self.events += 1
            if self.events >= self.expect:
                self.done.set()

    def lines(self) -> Iterator[str]:
        yield from self._lines
        self.done.wait(TIMEOUT)

    def chat(self, sock: socket.socket) -> None:
        with sock:
            sock.settimeout(TIMEOUT)
            on_message = self.service.handle if self.service else None
            run_session(
                sock, self.channel, self.lines(), self.write, self.peer_name, on_message
            )

    @property
    def messages(self) -> list[str]:
        """The texts shown as coming from the peer."""
        prefix = f"{self.peer_name}> "
        return [line[len(prefix) :] for line in self.output if line.startswith(prefix)]

    @property
    def executed(self) -> list[str]:
        """The payment orders the service executed, in order."""
        prefix = "bob: executing: "
        return [line[len(prefix) :] for line in self.output if line.startswith(prefix)]

    @property
    def ledger(self) -> str | None:
        """The ledger as last printed, e.g. ``bob 100 usd``."""
        prefix = "bob: ledger: "
        lines = [line[len(prefix) :] for line in self.output if line.startswith(prefix)]
        return lines[-1] if lines else None

    @property
    def rejections(self) -> list[str]:
        return [line for line in self.output if "rejected a frame" in line]

    @property
    def handshake_failure(self) -> str | None:
        return next((line for line in self.output if "handshake failed" in line), None)


def start(target: Callable, *args: object) -> threading.Thread:
    thread = threading.Thread(target=target, args=args, daemon=True)
    thread.start()
    return thread


def run_chat(
    alice: Party,
    bob: Party,
    attack: Callable[[eve.Console], eve.FrameHandler] | None = None,
) -> list[str]:
    """Run one conversation, through Eve if ``attack`` is given; return Eve's log."""
    eve_log: list[str] = []
    threads = []
    with listen(ANY_PORT) as bob_listener:
        bob_listener.settimeout(TIMEOUT)

        def bob_main() -> None:
            conn, _ = bob_listener.accept()
            bob.chat(conn)

        threads.append(start(bob_main))
        target = bob_listener.getsockname()

        eve_listener = None
        if attack is not None:
            eve_listener = listen(ANY_PORT)
            eve_listener.settimeout(TIMEOUT)
            console = eve.Console(eve_log.append, color=False)
            threads.append(
                start(eve.run_proxy, eve_listener, target, attack(console), console)
            )
            target = eve_listener.getsockname()

        alice.chat(socket.create_connection(target, timeout=TIMEOUT))
        for thread in threads:
            thread.join(TIMEOUT)
            assert not thread.is_alive(), "a party did not finish"
        if eve_listener is not None:
            eve_listener.close()
    return eve_log
