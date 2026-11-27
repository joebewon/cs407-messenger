"""Alice, Eve and Bob in threads on ephemeral localhost ports."""

import socket
import threading

import pytest

from finalproject_messenger import eve
from finalproject_messenger.channel import PlaintextChannel
from finalproject_messenger.framing import recv_frame, send_frame
from finalproject_messenger.peer import listen, run_session

TIMEOUT = 5.0
ANY_PORT = ("127.0.0.1", 0)


class Party:
    """One chat participant that sends a single line.

    It only stops sending (half-closes) after hearing from its peer, so the
    test does not depend on which side finishes first.
    """

    def __init__(self, peer_name: str, line: str) -> None:
        self.peer_name = peer_name
        self.line = line
        self.output: list[str] = []
        self.heard_peer = threading.Event()

    def write(self, text: str) -> None:
        self.output.append(text)
        if text.startswith(f"{self.peer_name}> "):
            self.heard_peer.set()

    def lines(self):
        yield self.line
        self.heard_peer.wait(TIMEOUT)

    def chat(self, sock: socket.socket) -> None:
        with sock:
            sock.settimeout(TIMEOUT)
            run_session(
                sock, PlaintextChannel(), self.lines(), self.write, self.peer_name
            )


def start(target, *args) -> threading.Thread:
    thread = threading.Thread(target=target, args=args, daemon=True)
    thread.start()
    return thread


def run_chat(attack_class=None, **attack_args):
    """Run one conversation, through Eve if an attack is given."""
    alice = Party("bob", "pay bob 100 usd")
    bob = Party("alice", "hello alice")
    eve_log: list[str] = []
    threads = []

    with listen(ANY_PORT) as bob_listener:
        bob_listener.settimeout(TIMEOUT)

        def bob_main():
            conn, _ = bob_listener.accept()
            bob.chat(conn)

        threads.append(start(bob_main))
        target = bob_listener.getsockname()

        eve_listener = None
        if attack_class is not None:
            eve_listener = listen(ANY_PORT)
            eve_listener.settimeout(TIMEOUT)
            console = eve.Console(eve_log.append, color=False)
            attack = attack_class(console, **attack_args)
            threads.append(start(eve.run_proxy, eve_listener, target, attack, console))
            target = eve_listener.getsockname()

        alice.chat(socket.create_connection(target, timeout=TIMEOUT))
        for thread in threads:
            thread.join(TIMEOUT)
            assert not thread.is_alive()
        if eve_listener is not None:
            eve_listener.close()

    return alice.output, bob.output, eve_log


def test_direct():
    alice_out, bob_out, _ = run_chat()
    assert "alice> pay bob 100 usd" in bob_out
    assert "bob> hello alice" in alice_out


def test_through_passive_eve():
    alice_out, bob_out, eve_log = run_chat(eve.PassiveAttack)
    assert "alice> pay bob 100 usd" in bob_out
    assert "bob> hello alice" in alice_out
    assert "[alice -> bob] 15 bytes: 'pay bob 100 usd'" in eve_log
    assert "[bob -> alice] 11 bytes: 'hello alice'" in eve_log


def test_through_tampering_eve():
    alice_out, bob_out, eve_log = run_chat(
        eve.ReplaceAttack, replacements=[("bob", "eve"), ("100", "900")]
    )
    assert "alice> pay eve 900 usd" in bob_out
    assert "bob> hello alice" in alice_out
    assert any(
        "REWROTE 'pay bob 100 usd' -> 'pay eve 900 usd'" in line for line in eve_log
    )


def test_rejected_frame_is_reported_and_not_answered():
    ours, theirs = socket.socketpair()
    ours.settimeout(TIMEOUT)
    theirs.settimeout(TIMEOUT)
    with ours, theirs:
        send_frame(theirs, b"\xff not utf-8")
        send_frame(theirs, b"still here")
        theirs.shutdown(socket.SHUT_WR)
        output: list[str] = []
        run_session(ours, PlaintextChannel(), [], output.append, "bob")
        assert any("rejected" in line and "UTF-8" in line for line in output)
        assert "bob> still here" in output
        assert recv_frame(theirs) is None  # nothing was sent back


def test_make_attack():
    console = eve.Console(lambda text: None, color=False)
    assert isinstance(eve.make_attack("0", "passive", [], console), eve.PassiveAttack)
    with pytest.raises(ValueError, match="not available at stage 0"):
        eve.make_attack("0", "mitm", [], console)
    with pytest.raises(ValueError, match="--replace"):
        eve.make_attack("0", "tamper", [], console)
