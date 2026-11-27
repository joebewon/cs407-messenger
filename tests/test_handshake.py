"""Handshake tests for stages 2 and 3, over a socketpair."""

import socket
import threading

import pytest

from finalproject_messenger.channel import Reject, make_channel, parse_data
from finalproject_messenger.framing import recv_frame, send_frame
from finalproject_messenger.handshake import HELLO, HELLO_REPLY, HandshakeError

TIMEOUT = 5.0


def run_handshakes(alice, bob):
    """Run both handshakes over a socketpair; return (alice_error, bob_error)."""
    a_sock, b_sock = socket.socketpair()
    errors = {}

    def run(name, channel, sock):
        with sock:
            sock.settimeout(TIMEOUT)
            try:
                channel.handshake(sock)
            except HandshakeError as error:
                errors[name] = error

    thread = threading.Thread(target=run, args=("bob", bob, b_sock))
    thread.start()
    run("alice", alice, a_sock)
    thread.join(TIMEOUT)
    assert not thread.is_alive()
    return errors.get("alice"), errors.get("bob")


def against(channel, script):
    """Run ``channel``'s handshake against a scripted peer: ``script(sock)``."""
    ours, theirs = socket.socketpair()
    ours.settimeout(TIMEOUT)
    theirs.settimeout(TIMEOUT)
    thread = threading.Thread(target=script, args=(theirs,))
    thread.start()
    with ours, theirs:
        try:
            channel.handshake(ours)
        except HandshakeError as error:
            return error
        finally:
            theirs.shutdown(socket.SHUT_RDWR)
            thread.join(TIMEOUT)
    return None


def assert_every_flip_rejected(receiver, body):
    for i in range(len(body)):
        tampered = body[:i] + bytes([body[i] ^ 0x01]) + body[i + 1 :]
        with pytest.raises(Reject):
            receiver.open(tampered)
            pytest.fail(f"flip at byte {i} was accepted")


# ---------------------------------------------------------------- stage 2


def stage2_pair():
    alice, bob = make_channel("2", "initiator"), make_channel("2", "responder")
    assert run_handshakes(alice, bob) == (None, None)
    return alice, bob


def test_stage2_both_sides_derive_equal_keys():
    alice, bob = stage2_pair()
    assert alice.keys == bob.keys
    assert alice.keys.enc != alice.keys.mac
    other_alice, _ = stage2_pair()
    assert other_alice.keys != alice.keys  # fresh shares, fresh keys


def test_stage2_round_trip_both_directions():
    alice, bob = stage2_pair()
    for message in [b"", b"hi", "pay bob 100 usd ✓".encode()]:
        assert bob.open(alice.seal(message)) == message
        assert alice.open(bob.seal(message)) == message


def test_stage2_data_frame_layout():
    alice, _ = stage2_pair()
    frame = parse_data(alice.seal(b"x"))
    assert frame.type == b"\x10" and frame.dir == b"\x00"
    assert frame.seq == bytes(8)


def test_stage2_any_flipped_byte_is_rejected_and_counter_unchanged():
    """Covers type, dir, seq, iv, ct and tag."""
    alice, bob = stage2_pair()
    body = alice.seal(b"pay bob 100 usd")
    assert_every_flip_rejected(bob, body)
    assert bob.recv_seq == 0
    assert bob.open(body) == b"pay bob 100 usd"


def test_stage2_replay_reflection_reordering_and_gaps_are_rejected():
    alice, bob = stage2_pair()
    one, two, three = (alice.seal(m) for m in (b"one", b"two", b"three"))
    with pytest.raises(Reject, match="wrong direction"):
        alice.open(one)
    with pytest.raises(Reject, match="unexpected sequence number 1, expected 0"):
        bob.open(two)
    assert bob.open(one) == b"one"
    with pytest.raises(Reject, match="unexpected sequence number 0, expected 1"):
        bob.open(one)
    with pytest.raises(Reject, match="unexpected sequence number 2, expected 1"):
        bob.open(three)
    assert bob.recv_seq == 1


def test_stage2_data_before_handshake_is_a_protocol_error():
    def early_data(sock):
        recv_frame(sock)
        send_frame(sock, b"\x10" + bytes(80))

    error = against(make_channel("2", "initiator"), early_data)
    assert "expected HELLO_REPLY, got DATA" in str(error)

    def data_first(sock):
        send_frame(sock, b"\x10" + bytes(80))

    error = against(make_channel("2", "responder"), data_first)
    assert "expected HELLO, got DATA" in str(error)


def test_stage2_all_zero_share_aborts():
    def zero_share(sock):
        recv_frame(sock)
        send_frame(sock, HELLO_REPLY + bytes(32))

    error = against(make_channel("2", "initiator"), zero_share)
    assert "bad key share" in str(error)


def test_stage2_malformed_hello_and_hang_up_abort():
    error = against(make_channel("2", "responder"), lambda s: send_frame(s, HELLO))
    assert "HELLO must be 33 bytes" in str(error)
    hang_up = lambda s: s.shutdown(socket.SHUT_WR)
    error = against(make_channel("2", "responder"), hang_up)
    assert "closed during the handshake" in str(error)
