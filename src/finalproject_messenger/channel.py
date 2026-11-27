"""The channel layer: everything between the chat loop and the framing code.

The chat loop hands a channel plaintext and gets back a frame body, and the
other way round. Each stage of the project is one Channel subclass; the chat
loop and the framing never change.
"""

import socket
from abc import ABC, abstractmethod

STAGES = ("0", "1a", "1b", "1c", "2", "3")
ROLES = ("initiator", "responder")  # Alice is the initiator, Bob the responder


class Reject(Exception):
    """An incoming frame failed a check.

    The receiver drops the frame, prints ``reason`` locally and sends nothing back.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Channel(ABC):
    """One end of a (possibly secure) channel over a connected socket."""

    def handshake(self, sock: socket.socket) -> None:
        """Run once before any chat traffic, e.g. a key exchange.

        The default does nothing: stages without a handshake need no override.
        """

    @abstractmethod
    def seal(self, plaintext: bytes) -> bytes:
        """Turn one outgoing message into a frame body."""

    @abstractmethod
    def open(self, body: bytes) -> bytes:
        """Turn one incoming frame body into the message.

        Returns valid UTF-8 text as bytes, or raises Reject.
        """


class PlaintextChannel(Channel):
    """Stage 0: the body is the UTF-8 text itself. No handshake, no protection."""

    def seal(self, plaintext: bytes) -> bytes:
        return plaintext

    def open(self, body: bytes) -> bytes:
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            raise Reject("body is not valid UTF-8") from None
        return body


def make_channel(stage: str, role: str) -> Channel:
    """Return the channel for ``stage`` ("0", "1a", ...) and ``role``."""
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage!r}; expected one of {STAGES}")
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}; expected one of {ROLES}")
    if stage == "0":
        return PlaintextChannel()
    raise NotImplementedError(f"stage {stage} is not implemented yet")
