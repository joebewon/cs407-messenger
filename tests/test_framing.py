"""Tests for the length-prefixed framing."""

import socket
import struct
import threading

import pytest

from finalproject_messenger.framing import (
    MAX_BODY,
    FramingError,
    recv_frame,
    send_frame,
)


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    yield a, b
    a.close()
    b.close()


def test_round_trip(pair):
    a, b = pair
    for body in [b"hello", b"", "café".encode(), bytes(MAX_BODY)]:
        sender = threading.Thread(target=send_frame, args=(a, body))
        sender.start()
        assert recv_frame(b) == body
        sender.join(5)


def test_partial_reads(pair):
    a, b = pair
    wire = struct.pack(">I", 5) + b"hello" + struct.pack(">I", 2) + b"hi"

    def trickle():
        for byte in wire:
            a.sendall(bytes([byte]))

    sender = threading.Thread(target=trickle)
    sender.start()
    assert recv_frame(b) == b"hello"
    assert recv_frame(b) == b"hi"
    sender.join(5)


def test_oversize_length_rejected(pair):
    a, b = pair
    a.sendall(struct.pack(">I", MAX_BODY + 1))
    with pytest.raises(FramingError, match="exceeds"):
        recv_frame(b)


def test_send_refuses_oversize_body(pair):
    a, _ = pair
    with pytest.raises(ValueError):
        send_frame(a, bytes(MAX_BODY + 1))


def test_clean_eof_returns_none(pair):
    a, b = pair
    send_frame(a, b"last")
    a.shutdown(socket.SHUT_WR)
    assert recv_frame(b) == b"last"
    assert recv_frame(b) is None


def test_eof_inside_header_raises(pair):
    a, b = pair
    a.sendall(b"\x00\x00")
    a.shutdown(socket.SHUT_WR)
    with pytest.raises(FramingError, match="header"):
        recv_frame(b)


def test_eof_inside_body_raises(pair):
    a, b = pair
    a.sendall(struct.pack(">I", 10) + b"short")
    a.shutdown(socket.SHUT_WR)
    with pytest.raises(FramingError, match="5 of 10"):
        recv_frame(b)
