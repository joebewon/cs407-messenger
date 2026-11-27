"""Tests for the channel layer."""

import pytest

from finalproject_messenger.channel import PlaintextChannel, Reject, make_channel


def test_plaintext_round_trip():
    channel = PlaintextChannel()
    message = "pay bob 100 usd ✓".encode()
    assert channel.open(channel.seal(message)) == message


def test_plaintext_rejects_invalid_utf8():
    with pytest.raises(Reject) as info:
        PlaintextChannel().open(b"\xff\xfe")
    assert "UTF-8" in info.value.reason


def test_make_channel():
    assert isinstance(make_channel("0", "initiator"), PlaintextChannel)
    with pytest.raises(NotImplementedError, match="stage 1a"):
        make_channel("1a", "initiator")
    with pytest.raises(ValueError):
        make_channel("9", "initiator")
    with pytest.raises(ValueError):
        make_channel("0", "eve")
