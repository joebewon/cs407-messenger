"""Handshake messages for stages 2 and 3: type bytes, layouts, parsing.

This is public protocol code. Alice and Bob use it inside their channels, and
Eve uses it to read the handshake and to run her own with each side.
"""

import socket
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from finalproject_messenger.crypto import (
    SHARE_SIZE,
    SIG_SIZE,
    Keys,
    derive_keys,
    dh_shared,
    verify,
)
from finalproject_messenger.framing import FramingError, recv_frame

# Type bytes: the first byte of every frame body from stage 2 on.
HELLO = b"\x01"
HELLO_REPLY = b"\x02"
FINISH = b"\x03"
DATA = b"\x10"
NAMES = {HELLO: "HELLO", HELLO_REPLY: "HELLO_REPLY", FINISH: "FINISH", DATA: "DATA"}

KEYS_INFO_V2 = b"cs407-messenger/v2/keys"
KEYS_INFO_V3 = b"cs407-messenger/v3/keys"
RESPONDER_LABEL = b"cs407-messenger/v3/responder"  # what sig_B is over
INITIATOR_LABEL = b"cs407-messenger/v3/initiator"  # what sig_A is over
KEY_LENGTH_SIZE = 2  # a public key travels as len(2) || DER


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


# ---------------------------------------------------------------- stage 3


class AuthHello(NamedTuple):
    """Stage 3 HELLO: ``0x01 || A(32) || len(2) || pk_A``."""

    type: bytes
    share: bytes
    pk: bytes


class AuthReply(NamedTuple):
    """Stage 3 HELLO_REPLY: ``0x02 || B(32) || len(2) || pk_B || sig_B(384)``."""

    type: bytes
    share: bytes
    pk: bytes
    sig: bytes


class Finish(NamedTuple):
    """Stage 3 FINISH: ``0x03 || sig_A(384)``."""

    type: bytes
    sig: bytes


def encode_key(der: bytes) -> bytes:
    """A public key on the wire: ``len(2) || DER``."""
    return len(der).to_bytes(KEY_LENGTH_SIZE, "big") + der


def split_share_and_key(body: bytes, kind: bytes) -> tuple[bytes, bytes, bytes]:
    """Split ``type || share(32) || len(2) || DER || rest``; return share, DER, rest."""
    check_type(body, kind)
    start = 1 + SHARE_SIZE + KEY_LENGTH_SIZE
    if len(body) < start:
        raise HandshakeError(f"{name(kind)} is too short")
    length = int.from_bytes(body[1 + SHARE_SIZE : start], "big")
    if len(body) < start + length:
        raise HandshakeError(f"{name(kind)} is too short for its public key")
    return (
        body[1 : 1 + SHARE_SIZE],
        body[start : start + length],
        body[start + length :],
    )


def parse_auth_hello(body: bytes) -> AuthHello:
    share, pk, rest = split_share_and_key(body, HELLO)
    if rest:
        raise HandshakeError("HELLO has trailing bytes")
    return AuthHello(HELLO, share, pk)


def parse_auth_reply(body: bytes) -> AuthReply:
    share, pk, sig = split_share_and_key(body, HELLO_REPLY)
    if len(sig) != SIG_SIZE:
        raise HandshakeError(f"HELLO_REPLY signature must be {SIG_SIZE} bytes")
    return AuthReply(HELLO_REPLY, share, pk, sig)


def parse_finish(body: bytes) -> Finish:
    check_type(body, FINISH)
    if len(body) != 1 + SIG_SIZE:
        raise HandshakeError(f"FINISH must be {1 + SIG_SIZE} bytes")
    return Finish(FINISH, body[1:])


def transcript(label: bytes, a: bytes, b: bytes, fp_a: bytes, fp_b: bytes) -> bytes:
    """The signed message: ``label || A || B || fp_A || fp_B``."""
    return label + a + b + fp_a + fp_b


def check_signature(pk: bytes, sig: bytes, message: bytes) -> None:
    """Abort unless ``sig`` is a valid signature on ``message`` under ``pk``."""
    try:
        valid = verify(pk, sig, message)
    except ValueError as error:
        raise HandshakeError(f"bad public key from the peer: {error}") from None
    if not valid:
        raise HandshakeError(
            "bad signature: the peer's signature does not match the handshake "
            "as we saw it"
        )
