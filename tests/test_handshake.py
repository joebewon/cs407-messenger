"""Handshake tests for stages 2 and 3, over a socketpair."""

import socket
import threading

import pytest

from finalproject_messenger.channel import Reject, make_channel, parse_data
from finalproject_messenger.crypto import fingerprint, public_der, sign
from finalproject_messenger.framing import recv_frame, send_frame
from finalproject_messenger.handshake import (
    FINISH,
    HELLO,
    HELLO_REPLY,
    RESPONDER_LABEL,
    HandshakeError,
    parse_auth_hello,
    parse_auth_reply,
    transcript,
)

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


# ---------------------------------------------------------------- stage 3


def stage3(role, key, pinned):
    return make_channel("3", role, identity=key, peer_fingerprint=pinned)


def honest3(identities, fingerprints):
    alice = stage3("initiator", identities["alice"], fingerprints["bob"])
    bob = stage3("responder", identities["bob"], fingerprints["alice"])
    return alice, bob


def relayed(alice, bob, edit):
    """Run both handshakes through a relay that may rewrite each frame.

    ``edit(direction, body)`` returns the body to pass on. Returns the errors.
    """
    a_sock, a_relay = socket.socketpair()
    b_relay, b_sock = socket.socketpair()
    for s in (a_sock, a_relay, b_relay, b_sock):
        s.settimeout(TIMEOUT)

    def pump(direction, source, target):
        try:
            while (body := recv_frame(source)) is not None:
                send_frame(target, edit(direction, body))
        except OSError:
            pass
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    pumps = [
        threading.Thread(target=pump, args=("a2b", a_relay, b_relay)),
        threading.Thread(target=pump, args=("b2a", b_relay, a_relay)),
    ]
    for p in pumps:
        p.start()
    errors = {}

    def run(name, channel, sock):
        try:
            channel.handshake(sock)
        except HandshakeError as error:
            errors[name] = str(error)
        finally:
            sock.close()

    bob_thread = threading.Thread(target=run, args=("bob", bob, b_sock))
    bob_thread.start()
    run("alice", alice, a_sock)
    for thread in [bob_thread, *pumps]:
        thread.join(TIMEOUT)
        assert not thread.is_alive()
    a_relay.close()
    b_relay.close()
    return errors.get("alice"), errors.get("bob")


def unchanged(direction, body):
    return body


def test_stage3_honest_handshake_and_data(identities, fingerprints):
    alice, bob = honest3(identities, fingerprints)
    assert relayed(alice, bob, unchanged) == (None, None)
    assert alice.keys == bob.keys
    assert bob.open(alice.seal(b"hi bob")) == b"hi bob"
    assert alice.open(bob.seal(b"hi alice")) == b"hi alice"


def test_stage3_any_flipped_data_byte_is_rejected(identities, fingerprints):
    alice, bob = honest3(identities, fingerprints)
    assert relayed(alice, bob, unchanged) == (None, None)
    body = alice.seal(b"pay bob 100 usd")
    assert_every_flip_rejected(bob, body)
    assert bob.recv_seq == 0
    assert bob.open(body) == b"pay bob 100 usd"
    with pytest.raises(Reject, match="unexpected sequence number"):
        bob.open(body)
    with pytest.raises(Reject, match="wrong direction"):
        alice.open(body)


def test_stage3_wrong_pinned_fingerprint_aborts(identities, fingerprints):
    alice = stage3("initiator", identities["alice"], fingerprints["eve"])
    bob = stage3("responder", identities["bob"], fingerprints["alice"])
    alice_error, bob_error = relayed(alice, bob, unchanged)
    assert "fingerprint mismatch" in alice_error
    assert "closed during the handshake" in bob_error

    alice = stage3("initiator", identities["alice"], fingerprints["bob"])
    bob = stage3("responder", identities["bob"], fingerprints["eve"])
    alice_error, bob_error = relayed(alice, bob, unchanged)
    assert alice_error is None  # Alice cannot tell; Bob refuses all her data
    assert "fingerprint mismatch" in bob_error
    assert bob.keys is None


def flip_share(kind):
    def edit(direction, body):
        if body[:1] == kind:
            return body[:1] + bytes([body[1] ^ 0x01]) + body[2:]
        return body

    return edit


def test_stage3_tampered_share_aborts(identities, fingerprints):
    alice, bob = honest3(identities, fingerprints)
    alice_error, bob_error = relayed(alice, bob, flip_share(HELLO))
    assert "bad signature" in alice_error  # Bob signed the share he got
    assert bob_error is not None and bob.keys is None

    alice, bob = honest3(identities, fingerprints)
    alice_error, bob_error = relayed(alice, bob, flip_share(HELLO_REPLY))
    assert "bad signature" in alice_error
    assert bob.keys is None


def test_stage3_signature_from_the_wrong_key_aborts(identities, fingerprints):
    """Bob's real key, but a signature by Eve's key over the right transcript."""
    seen = {}

    def resign(direction, body):
        if body[:1] == HELLO:
            seen["hello"] = parse_auth_hello(body)
        if body[:1] == HELLO_REPLY:
            reply = parse_auth_reply(body)
            hello = seen["hello"]
            signed = transcript(
                RESPONDER_LABEL,
                hello.share,
                reply.share,
                fingerprint(hello.pk),
                fingerprint(reply.pk),
            )
            return body[: -len(reply.sig)] + sign(identities["eve"], signed)
        return body

    alice, bob = honest3(identities, fingerprints)
    alice_error, _ = relayed(alice, bob, resign)
    assert "bad signature" in alice_error
    assert bob.keys is None


def test_stage3_responder_signature_offered_as_initiator_signature(identities):
    """Both parties share one key, so only the label tells sig_A from sig_B.

    The relay replaces FINISH's sig_A with Bob's sig_B from HELLO_REPLY. Every
    other byte of the two signed messages is identical.
    """
    key = identities["alice"]
    same = fingerprint(public_der(key))
    seen = {}

    def reflect_sig(direction, body):
        if body[:1] == HELLO_REPLY:
            seen["sig_b"] = parse_auth_reply(body).sig
        if body[:1] == FINISH:
            return FINISH + seen["sig_b"]
        return body

    alice, bob = stage3("initiator", key, same), stage3("responder", key, same)
    alice_error, bob_error = relayed(alice, bob, reflect_sig)
    assert alice_error is None
    assert "bad signature" in bob_error
    assert bob.keys is None


def test_stage3_malformed_messages_abort(identities, fingerprints):
    bob = stage3("responder", identities["bob"], fingerprints["alice"])
    error = against(bob, lambda s: send_frame(s, HELLO + bytes(32) + b"\x01\x00"))
    assert "too short for its public key" in str(error)

    alice = stage3("initiator", identities["alice"], fingerprints["bob"])

    def short_reply(sock):
        recv_frame(sock)
        send_frame(sock, HELLO_REPLY + bytes(32) + b"\x00\x00" + bytes(10))

    error = against(alice, short_reply)
    assert "signature must be 384 bytes" in str(error)
