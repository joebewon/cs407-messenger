"""The channel layer: everything between the chat loop and the framing code.

The chat loop hands a channel plaintext and gets back a frame body, and the
other way round. Each stage of the project is one Channel subclass; the chat
loop and the framing never change. The ``parse_*`` functions split a body into
its fields. The format is public, so Eve uses them too.
"""

import socket
from abc import ABC, abstractmethod
from typing import NamedTuple

from finalproject_messenger.crypto import (
    BLOCK_SIZE,
    TAG_SIZE,
    Keys,
    cbc_decrypt,
    cbc_encrypt,
    mac,
    mac_ok,
)

STAGES = ("0", "1a", "1b", "1c", "2", "3")
ROLES = ("initiator", "responder")  # Alice is the initiator, Bob the responder
PSK_STAGES = ("1a", "1b")  # stages that run on a pre-shared key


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


def check_text(plaintext: bytes) -> bytes:
    """Return ``plaintext`` if it is valid UTF-8, else raise Reject."""
    try:
        plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise Reject("not valid UTF-8 text") from None
    return plaintext


class PlaintextChannel(Channel):
    """Stage 0: the body is the UTF-8 text itself. No handshake, no protection."""

    def seal(self, plaintext: bytes) -> bytes:
        return plaintext

    def open(self, body: bytes) -> bytes:
        return check_text(body)


# ---------------------------------------------------------------- stage 1a


class Frame1a(NamedTuple):
    iv: bytes
    ct: bytes


def parse_1a(body: bytes) -> Frame1a:
    """Split ``iv(16) || ct``, where ct is at least one whole block."""
    iv, ct = body[:BLOCK_SIZE], body[BLOCK_SIZE:]
    if not ct or len(ct) % BLOCK_SIZE:
        raise Reject("body is not an IV followed by whole ciphertext blocks")
    return Frame1a(iv, ct)


class EncryptOnlyChannel(Channel):
    """Stage 1a: body = iv || AES-CBC(k_E, iv, pad(text)).

    Hides the text from a passive Eve. Protects nothing against an active one.
    """

    def __init__(self, keys: Keys) -> None:
        self.keys = keys

    def seal(self, plaintext: bytes) -> bytes:
        iv, ct = cbc_encrypt(self.keys.enc, plaintext)
        return iv + ct

    def open(self, body: bytes) -> bytes:
        iv, ct = parse_1a(body)
        return self.decrypt(iv, ct)

    def decrypt(self, iv: bytes, ct: bytes) -> bytes:
        """Decrypt and check the text; Reject on bad padding or bad UTF-8."""
        try:
            plaintext = cbc_decrypt(self.keys.enc, iv, ct)
        except ValueError:
            raise Reject("bad padding") from None
        return check_text(plaintext)


# ---------------------------------------------------------------- stage 1b


class Frame1b(NamedTuple):
    iv: bytes
    ct: bytes
    tag: bytes


def parse_1b(body: bytes) -> Frame1b:
    """Split ``iv(16) || ct || tag(32)``."""
    iv, ct = parse_1a(body[:-TAG_SIZE])
    return Frame1b(iv, ct, body[-TAG_SIZE:])


class EncryptThenMacChannel(EncryptOnlyChannel):
    """Stage 1b: body = iv || ct || tag, with tag = HMAC(k_M, iv || ct).

    The tag covers the IV too, and is checked before anything is decrypted.
    """

    def seal(self, plaintext: bytes) -> bytes:
        iv_ct = super().seal(plaintext)
        return iv_ct + mac(self.keys.mac, iv_ct)

    def open(self, body: bytes) -> bytes:
        iv, ct, tag = parse_1b(body)
        if not mac_ok(self.keys.mac, iv + ct, tag):
            raise Reject("bad tag")
        return self.decrypt(iv, ct)


def make_channel(stage: str, role: str, *, psk: Keys | None = None) -> Channel:
    """Return the channel for ``stage`` ("0", "1a", ...) and ``role``.

    ``psk`` is the pre-shared key, needed at stages 1a to 1c.
    """
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage!r}; expected one of {STAGES}")
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}; expected one of {ROLES}")
    if stage == "0":
        return PlaintextChannel()
    if stage in PSK_STAGES and psk is None:
        raise ValueError(f"stage {stage} needs a pre-shared key")
    if stage == "1a":
        return EncryptOnlyChannel(psk)
    if stage == "1b":
        return EncryptThenMacChannel(psk)
    raise NotImplementedError(f"stage {stage} is not implemented yet")
