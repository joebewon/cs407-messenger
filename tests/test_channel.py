"""Tests for the channel classes, one stage at a time."""

import secrets

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from finalproject_messenger.attacks import flip_iv, iv_delta
from finalproject_messenger.channel import (
    EncryptOnlyChannel,
    EncryptThenMacChannel,
    PlaintextChannel,
    Reject,
    make_channel,
    parse_1c,
)


def flips(body: bytes):
    """Every copy of ``body`` with one bit flipped in one byte, position by position."""
    for i in range(len(body)):
        yield i, body[:i] + bytes([body[i] ^ 0x01]) + body[i + 1 :]


def assert_every_flip_rejected(receiver, body: bytes) -> None:
    for i, tampered in flips(body):
        with pytest.raises(Reject):
            receiver.open(tampered)
            pytest.fail(f"flip at byte {i} was accepted")


MESSAGES = [b"", b"hi", b"exactly 16 bytes", "pay bob 100 usd ✓".encode()]


def test_plaintext_round_trip():
    channel = PlaintextChannel()
    for message in MESSAGES:
        assert channel.open(channel.seal(message)) == message


def test_plaintext_rejects_invalid_utf8():
    with pytest.raises(Reject, match="UTF-8"):
        PlaintextChannel().open(b"\xff\xfe")


def test_make_channel(psk):
    assert isinstance(make_channel("0", "initiator"), PlaintextChannel)
    assert isinstance(make_channel("1a", "initiator", psk=psk), EncryptOnlyChannel)
    with pytest.raises(ValueError, match="pre-shared key"):
        make_channel("1a", "initiator")
    with pytest.raises(ValueError):
        make_channel("9", "initiator")
    with pytest.raises(ValueError):
        make_channel("0", "eve")


# ---------------------------------------------------------------- stage 1a


def test_1a_round_trip_both_directions(psk):
    alice = make_channel("1a", "initiator", psk=psk)
    bob = make_channel("1a", "responder", psk=psk)
    for message in MESSAGES:
        assert bob.open(alice.seal(message)) == message
        assert alice.open(bob.seal(message)) == message


def test_1a_fresh_iv_every_message(psk):
    channel = EncryptOnlyChannel(psk)
    assert channel.seal(b"same") != channel.seal(b"same")


def test_1a_rejects_malformed_bodies(psk):
    channel = EncryptOnlyChannel(psk)
    body = channel.seal(b"hello")
    for bad in [b"", body[:16], body[:-1], body + b"x"]:
        with pytest.raises(Reject):
            channel.open(bad)


def test_1a_rejects_bad_padding(psk):
    iv = secrets.token_bytes(16)
    encryptor = Cipher(algorithms.AES(psk.enc), modes.CBC(iv)).encryptor()
    ct = encryptor.update(b"last byte is 0:\x00") + encryptor.finalize()
    with pytest.raises(Reject, match="padding"):
        EncryptOnlyChannel(psk).open(iv + ct)


def test_1a_iv_flip_gives_exactly_the_wanted_first_block(psk):
    """Known answer: Dec(c_1) XOR (iv XOR delta) = m_1 XOR delta = want."""
    channel = EncryptOnlyChannel(psk)
    known, want = "pay bob 100 usd", "pay eve 900 usd"
    body = channel.seal(known.encode())
    tampered = flip_iv(body, 0, iv_delta(known, want))
    assert tampered[16:] == body[16:]  # the ciphertext is untouched
    assert channel.open(tampered) == want.encode()


# ---------------------------------------------------------------- stage 1b


def test_1b_round_trip_both_directions(psk):
    alice = make_channel("1b", "initiator", psk=psk)
    bob = make_channel("1b", "responder", psk=psk)
    for message in MESSAGES:
        assert bob.open(alice.seal(message)) == message
        assert alice.open(bob.seal(message)) == message


def test_1b_any_flipped_byte_is_rejected(psk):
    """Covers iv, ct and tag: the tag is over iv || ct."""
    channel = EncryptThenMacChannel(psk)
    body = channel.seal(b"pay bob 100 usd")
    assert_every_flip_rejected(channel, body)
    assert channel.open(body) == b"pay bob 100 usd"


def test_1b_tag_failure_is_reported_as_bad_tag(psk):
    channel = EncryptThenMacChannel(psk)
    body = channel.seal(b"pay bob 100 usd")
    tampered = flip_iv(body, 0, iv_delta("pay bob 100 usd", "pay eve 900 usd"))
    with pytest.raises(Reject, match="bad tag"):
        channel.open(tampered)


def test_1b_accepts_replay_and_reflection(psk):
    """The weakness stage 1c fixes: 1b keeps no state and one key serves both ways."""
    alice = make_channel("1b", "initiator", psk=psk)
    bob = make_channel("1b", "responder", psk=psk)
    body = alice.seal(b"hi")
    assert bob.open(body) == bob.open(body) == b"hi"
    assert alice.open(body) == b"hi"


# ---------------------------------------------------------------- stage 1c


def session_pair(psk):
    return make_channel("1c", "initiator", psk=psk), make_channel(
        "1c", "responder", psk=psk
    )


def test_1c_round_trip_both_directions(psk):
    alice, bob = session_pair(psk)
    for message in MESSAGES:
        assert bob.open(alice.seal(message)) == message
        assert alice.open(bob.seal(message)) == message
    assert alice.send_seq == alice.recv_seq == len(MESSAGES)


def test_1c_header_layout(psk):
    alice, bob = session_pair(psk)
    alice.seal(b"first")
    frame = parse_1c(alice.seal(b"second"))
    assert frame.dir == b"\x00" and frame.seq == (1).to_bytes(8, "big")
    assert parse_1c(bob.seal(b"x")).dir == b"\x01"


def test_1c_any_flipped_byte_is_rejected_and_counter_unchanged(psk):
    """Covers dir, seq, iv, ct and tag."""
    alice, bob = session_pair(psk)
    body = alice.seal(b"pay bob 100 usd")
    assert_every_flip_rejected(bob, body)
    assert bob.recv_seq == 0
    assert bob.open(body) == b"pay bob 100 usd"


def test_1c_replay_is_rejected_and_session_survives(psk):
    alice, bob = session_pair(psk)
    first = alice.seal(b"one")
    assert bob.open(first) == b"one"
    with pytest.raises(Reject, match="unexpected sequence number 0, expected 1"):
        bob.open(first)
    assert bob.recv_seq == 1
    assert bob.open(alice.seal(b"two")) == b"two"


def test_1c_reflection_is_rejected(psk):
    alice, _ = session_pair(psk)
    with pytest.raises(Reject, match="wrong direction"):
        alice.open(alice.seal(b"mine"))
    assert alice.recv_seq == 0


def test_1c_reordering_is_rejected(psk):
    alice, bob = session_pair(psk)
    first, second = alice.seal(b"one"), alice.seal(b"two")
    with pytest.raises(Reject, match="unexpected sequence number 1, expected 0"):
        bob.open(second)
    assert bob.open(first) == b"one"
    assert bob.open(second) == b"two"


def test_1c_frames_after_a_gap_are_rejected(psk):
    alice, bob = session_pair(psk)
    bodies = [alice.seal(m) for m in (b"one", b"two", b"three", b"four")]
    assert bob.open(bodies[0]) == b"one"
    for later in bodies[2:]:  # bodies[1] was dropped
        with pytest.raises(Reject, match="expected 1"):
            bob.open(later)
    assert bob.recv_seq == 1


def test_1c_rejects_malformed_bodies(psk):
    alice, bob = session_pair(psk)
    body = alice.seal(b"hello")
    for bad in [b"", body[:9], body[:-1], body[:-33], body + b"x"]:
        with pytest.raises(Reject):
            bob.open(bad)
