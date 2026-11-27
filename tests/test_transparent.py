"""Unit tests for SO_ORIGINAL_DST sockaddr_in parsing (no root needed)."""

import socket
import struct

import pytest

from finalproject_messenger import transparent


def make_sockaddr_in(ip: str, port: int) -> bytes:
    """A 16-byte struct sockaddr_in as the kernel returns it."""
    return (
        struct.pack("H", socket.AF_INET)  # family, host byte order
        + struct.pack("!H", port)  # port, network byte order
        + socket.inet_aton(ip)  # address, network byte order
        + b"\x00" * 8  # sin_zero padding
    )


def test_parse_sockaddr_in_known_value():
    data = make_sockaddr_in("10.0.0.2", 9000)
    assert transparent.parse_sockaddr_in(data) == ("10.0.0.2", 9000)


def test_parse_sockaddr_in_high_port():
    data = make_sockaddr_in("192.168.1.250", 65535)
    assert transparent.parse_sockaddr_in(data) == ("192.168.1.250", 65535)


def test_parse_sockaddr_in_ignores_trailing_padding():
    data = make_sockaddr_in("1.2.3.4", 80)[:8]  # only family+port+addr, no padding
    assert transparent.parse_sockaddr_in(data) == ("1.2.3.4", 80)


def test_parse_sockaddr_in_rejects_short():
    with pytest.raises(ValueError, match="too short"):
        transparent.parse_sockaddr_in(b"\x00\x00\x12")
