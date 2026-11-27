"""Handshake messages for stages 2 and 3: type bytes, layouts, parsing.

This is public protocol code. Alice and Bob use it inside their channels, and
Eve uses it to read the handshake and to run her own with each side.
"""

import socket
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from finalproject_messenger.crypto import SHARE_SIZE, Keys, derive_keys, dh_shared
from finalproject_messenger.framing import FramingError, recv_frame

# Type bytes: the first byte of every frame body from stage 2 on.
HELLO = b"\x01"
HELLO_REPLY = b"\x02"
FINISH = b"\x03"
DATA = b"\x10"
NAMES = {HELLO: "HELLO", HELLO_REPLY: "HELLO_REPLY", FINISH: "FINISH", DATA: "DATA"}

KEYS_INFO_V2 = b"cs407-messenger/v2/keys"


class HandshakeError(Exception):
    """The handshake failed. Abort: report locally and close the connection."""


class Hello(NamedTuple):
    """Stage 2 HELLO or HELLO_REPLY: ``type || share(32)``."""

    type: bytes
    share: bytes


def name(kind: bytes) -> str:
    return NAMES.get(kind, f"unknown type 0x{kind.hex()}")


def check_type(body: bytes, kind: bytes) -> None:
    """Raise HandshakeError unless ``body`` starts with the type byte ``kind``."""
    if body[:1] != kind:
        raise HandshakeError(f"expected {name(kind)}, got {name(body[:1])}")


def parse_hello(body: bytes, kind: bytes = HELLO) -> Hello:
    """Split a stage 2 HELLO (or, with ``kind=HELLO_REPLY``, a HELLO_REPLY)."""
    check_type(body, kind)
    if len(body) != 1 + SHARE_SIZE:
        raise HandshakeError(f"{name(kind)} must be {1 + SHARE_SIZE} bytes")
    return Hello(body[:1], body[1:])


def recv_handshake(sock: socket.socket) -> bytes:
    """Receive one handshake frame body; HandshakeError if the line breaks."""
    try:
        body = recv_frame(sock)
    except (FramingError, OSError) as error:
        raise HandshakeError(f"connection broke during the handshake: {error}")
    if body is None:
        raise HandshakeError("connection closed during the handshake")
    return body


def session_keys(
    secret: X25519PrivateKey, peer_share: bytes, a: bytes, b: bytes, info: bytes
) -> Keys:
    """Z = X25519(secret, peer_share), then k_E || k_M = HKDF(Z, salt=A || B, info)."""
    try:
        z = dh_shared(secret, peer_share)
    except ValueError as error:
        raise HandshakeError(f"bad key share: {error}") from None
    return derive_keys(z, salt=a + b, info=info)
