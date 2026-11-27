"""Length-prefixed framing, shared by Alice, Bob and Eve.

A frame is ``length || body``, where ``length`` is the size of ``body`` in bytes
as a 4-byte unsigned big-endian integer. This outer layer is the same at every
stage; only the body changes (see docs/PROTOCOL.md).
"""

import socket
import struct

MAX_BODY = 65536
"""Largest body a receiver accepts. A longer frame means: close the connection."""

_HEADER = struct.Struct(">I")  # 4-byte unsigned big-endian length


class FramingError(Exception):
    """The byte stream is not a valid sequence of frames. Close the connection."""


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly ``n`` bytes from ``sock``, looping over partial reads.

    TCP is a byte stream, so one ``recv`` may return any prefix of what was
    sent. Returns fewer than ``n`` bytes only if the peer closed first.
    """
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:  # peer closed its side
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, body: bytes) -> None:
    """Send ``body`` as one frame. Raises ValueError if it is over MAX_BODY."""
    if len(body) > MAX_BODY:
        raise ValueError(f"frame body of {len(body)} bytes exceeds {MAX_BODY}")
    sock.sendall(_HEADER.pack(len(body)) + body)


def recv_frame(sock: socket.socket) -> bytes | None:
    """Receive one frame and return its body.

    Returns None if the peer closed the connection cleanly between frames.
    Raises FramingError if the connection closed in the middle of a frame or
    the announced length is over MAX_BODY.
    """
    header = recv_exact(sock, _HEADER.size)
    if not header:
        return None
    if len(header) < _HEADER.size:
        raise FramingError("connection closed in the middle of a frame header")

    (length,) = _HEADER.unpack(header)
    if length > MAX_BODY:
        raise FramingError(f"frame length {length} exceeds the maximum {MAX_BODY}")

    body = recv_exact(sock, length)
    if len(body) < length:
        raise FramingError(
            f"connection closed after {len(body)} of {length} body bytes"
        )
    return body
