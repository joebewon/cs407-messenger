"""Recover the address a transparently-redirected client meant to reach.

When Eve's namespace REDIRECTs Alice's hijacked TCP connection to Eve's proxy
(an ``iptables`` nat rule), the accepted socket's local address is Eve's, not
Bob's. The kernel still remembers the original destination and hands it back
through the ``SO_ORIGINAL_DST`` socket option: a ``struct sockaddr_in``. Reading
it is how Eve learns she should open her own connection to ``10.0.0.2:9000``.

Pure stdlib: ``getsockopt`` plus ``struct``. See ``scripts/eve_intercept.sh``
for the REDIRECT rule that makes this value meaningful.
"""

import socket
import struct

SO_ORIGINAL_DST = 80
"""The netfilter socket option (SOL_IP) that returns the pre-REDIRECT address."""

SOCKADDR_IN_SIZE = 16
"""Bytes of a ``struct sockaddr_in``; the rest after the address is padding."""


def parse_sockaddr_in(data: bytes) -> tuple[str, int]:
    """Parse ``(ip, port)`` out of a packed ``struct sockaddr_in``.

    Layout (16 bytes): family (2, host order), port (2, network order),
    IPv4 address (4, network order), then 8 bytes of padding. Only the port
    and address are read; both are big-endian on the wire.
    """
    if len(data) < 8:
        raise ValueError(f"sockaddr_in too short: {len(data)} bytes")
    (port,) = struct.unpack_from("!H", data, 2)  # network-order port
    ip = socket.inet_ntoa(data[4:8])  # network-order IPv4 address
    return ip, port


def original_dst(sock: socket.socket) -> tuple[str, int]:
    """Return the address ``sock``'s peer meant to reach before the REDIRECT.

    Raises ``OSError`` if the socket carries no original-destination record
    (for example, the connection was not redirected by netfilter).
    """
    raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, SOCKADDR_IN_SIZE)
    return parse_sockaddr_in(raw)
