"""The channel layer: everything between the chat loop and the framing code.

The chat loop hands a channel plaintext and gets back a frame body, and the
other way round. Each stage of the project is one Channel subclass; the chat
loop and the framing never change. The ``parse_*`` functions split a body into
its fields. The format is public, so Eve uses them too.
"""

import socket
from abc import ABC, abstractmethod
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from finalproject_messenger.crypto import (
    BLOCK_SIZE,
    TAG_SIZE,
    Keys,
    cbc_decrypt,
    cbc_encrypt,
    dh_keypair,
    fingerprint,
    format_fingerprint,
    mac,
    mac_ok,
    public_der,
    sign,
)
from finalproject_messenger.framing import send_frame
from finalproject_messenger.handshake import (
    DATA,
    FINISH,
    HELLO,
    HELLO_REPLY,
    INITIATOR_LABEL,
    KEYS_INFO_V2,
    KEYS_INFO_V3,
    RESPONDER_LABEL,
    HandshakeError,
    check_signature,
    encode_key,
    parse_auth_hello,
    parse_auth_reply,
    parse_finish,
    parse_hello,
    recv_handshake,
    session_keys,
    transcript,
)

STAGES = ("0", "1a", "1b", "1c", "2", "3")
ROLES = ("initiator", "responder")  # Alice is the initiator, Bob the responder
PSK_STAGES = ("1a", "1b", "1c")  # stages that run on a pre-shared key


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

        Raises HandshakeError if it fails. The default does nothing: stages
        without a handshake need no override.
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


# ---------------------------------------------------------------- stage 1c

INITIATOR_TO_RESPONDER = b"\x00"
RESPONDER_TO_INITIATOR = b"\x01"
SEQ_SIZE = 8


class Frame1c(NamedTuple):
    dir: bytes
    seq: bytes
    iv: bytes
    ct: bytes
    tag: bytes


def parse_1c(body: bytes) -> Frame1c:
    """Split ``dir(1) || seq(8) || iv(16) || ct || tag(32)``."""
    if len(body) < 1 + SEQ_SIZE + BLOCK_SIZE + BLOCK_SIZE + TAG_SIZE:
        raise Reject("body too short for dir, seq, iv, one block and a tag")
    iv, ct, tag = parse_1b(body[1 + SEQ_SIZE :])
    return Frame1c(body[:1], body[1 : 1 + SEQ_SIZE], iv, ct, tag)


class SessionChannel(EncryptThenMacChannel):
    """Stage 1c: body = dir || seq || iv || ct || tag.

    tag = HMAC(k_M, dir || seq || iv || ct). Each side counts the frames it has
    sent and received; a frame is accepted only from the other direction and
    only with the next sequence number. A rejected frame changes no counter.
    """

    TYPE = b""  # stage 2 puts the DATA type byte in front of every data frame

    def __init__(self, keys: Keys | None, role: str) -> None:
        super().__init__(keys)
        initiator = role == "initiator"
        self.send_dir = INITIATOR_TO_RESPONDER if initiator else RESPONDER_TO_INITIATOR
        self.recv_dir = RESPONDER_TO_INITIATOR if initiator else INITIATOR_TO_RESPONDER
        self.send_seq = 0  # frames we have sent
        self.recv_seq = 0  # frames we have accepted

    def parse(self, body: bytes) -> Frame1c:
        return parse_1c(body)

    def seal(self, plaintext: bytes) -> bytes:
        iv, ct = cbc_encrypt(self.keys.enc, plaintext)
        header = self.TYPE + self.send_dir + self.send_seq.to_bytes(SEQ_SIZE, "big")
        self.send_seq += 1
        authenticated = header + iv + ct
        return authenticated + mac(self.keys.mac, authenticated)

    def open(self, body: bytes) -> bytes:
        frame = self.parse(body)
        header = self.TYPE + frame.dir + frame.seq
        # 1. The tag, over everything but itself.
        if not mac_ok(self.keys.mac, header + frame.iv + frame.ct, frame.tag):
            raise Reject("bad tag")
        # 2. The direction: one of our own frames sent back to us fails here.
        if frame.dir != self.recv_dir:
            raise Reject(f"wrong direction 0x{frame.dir.hex()} (a reflected frame)")
        # 3. The sequence number: replays, reordering and gaps fail here.
        seq = int.from_bytes(frame.seq, "big")
        if seq != self.recv_seq:
            raise Reject(f"unexpected sequence number {seq}, expected {self.recv_seq}")
        # 4. Only now decrypt, and only an accepted frame moves the counter.
        plaintext = self.decrypt(frame.iv, frame.ct)
        self.recv_seq += 1
        return plaintext


# ---------------------------------------------------------------- stage 2


class Frame2(NamedTuple):
    type: bytes
    dir: bytes
    seq: bytes
    iv: bytes
    ct: bytes
    tag: bytes


def parse_data(body: bytes) -> Frame2:
    """Split ``type(0x10) || dir(1) || seq(8) || iv(16) || ct || tag(32)``."""
    if body[:1] != DATA:
        raise Reject(f"not a DATA frame (type 0x{body[:1].hex()})")
    return Frame2(body[:1], *parse_1c(body[1:]))


class DHChannel(SessionChannel):
    """Stage 2: an X25519 handshake, then the 1c channel with a DATA type byte.

    Keys: Z = X25519(own secret, peer share); k_E || k_M = HKDF(Z, A || B, INFO).
    The tag is over type || dir || seq || iv || ct.
    """

    TYPE = DATA
    INFO = KEYS_INFO_V2

    def __init__(self, role: str) -> None:
        super().__init__(None, role)  # no keys until the handshake
        self.role = role

    def parse(self, body: bytes) -> Frame2:
        return parse_data(body)

    def handshake(self, sock: socket.socket) -> None:
        secret, share = dh_keypair()
        if self.role == "initiator":
            send_frame(sock, HELLO + share)
            peer = parse_hello(recv_handshake(sock), HELLO_REPLY).share
            a, b = share, peer
        else:
            peer = parse_hello(recv_handshake(sock), HELLO).share
            send_frame(sock, HELLO_REPLY + share)
            a, b = peer, share
        self.keys = session_keys(secret, peer, a, b, self.INFO)


# ---------------------------------------------------------------- stage 3


class AuthChannel(DHChannel):
    """Stage 3: the stage 2 handshake, signed with RSA-PSS, keys pinned.

    HELLO = A || pk_A, HELLO_REPLY = B || pk_B || sig_B, FINISH = sig_A, where
    each sig is over label || A || B || fp_A || fp_B, and fp = SHA-256(pk).
    Data frames are exactly as in stage 2.
    """

    INFO = KEYS_INFO_V3

    def __init__(
        self, role: str, identity: RSAPrivateKey, peer_fingerprint: bytes
    ) -> None:
        super().__init__(role)
        self.identity = identity  # our long-term signing key
        self.pk = public_der(identity)  # our public key, as sent
        self.peer_fingerprint = peer_fingerprint  # pinned, given out of band

    def check_peer(self, pk: bytes) -> bytes:
        """Return SHA-256(pk) if it is the pinned fingerprint, else abort."""
        fp = fingerprint(pk)
        if fp != self.peer_fingerprint:
            raise HandshakeError(
                f"fingerprint mismatch: the peer's key is {format_fingerprint(fp)}"
                f", but the pinned one is {format_fingerprint(self.peer_fingerprint)}"
            )
        return fp

    def handshake(self, sock: socket.socket) -> None:
        secret, share = dh_keypair()
        if self.role == "initiator":
            send_frame(sock, HELLO + share + encode_key(self.pk))
            reply = parse_auth_reply(recv_handshake(sock))
            a, b, peer = share, reply.share, reply.share
            fp_a = fingerprint(self.pk)
            fp_b = self.check_peer(reply.pk)  # 1. Bob's key is the pinned one
            signed = transcript(RESPONDER_LABEL, a, b, fp_a, fp_b)
            check_signature(reply.pk, reply.sig, signed)  # 2. Bob saw what we saw
            signed = transcript(INITIATOR_LABEL, a, b, fp_a, fp_b)
            send_frame(sock, FINISH + sign(self.identity, signed))  # 3. FINISH
        else:
            hello = parse_auth_hello(recv_handshake(sock))
            a, b, peer = hello.share, share, hello.share
            fp_a, fp_b = fingerprint(hello.pk), fingerprint(self.pk)
            signed = transcript(RESPONDER_LABEL, a, b, fp_a, fp_b)
            reply = HELLO_REPLY + share + encode_key(self.pk)
            send_frame(sock, reply + sign(self.identity, signed))
            finish = parse_finish(recv_handshake(sock))
            self.check_peer(hello.pk)  # 1. Alice's key is the pinned one
            signed = transcript(INITIATOR_LABEL, a, b, fp_a, fp_b)
            check_signature(hello.pk, finish.sig, signed)  # 2. Alice saw it too
        self.keys = session_keys(secret, peer, a, b, self.INFO)


def make_channel(
    stage: str,
    role: str,
    *,
    psk: Keys | None = None,
    identity: RSAPrivateKey | None = None,
    peer_fingerprint: bytes | None = None,
) -> Channel:
    """Return the channel for ``stage`` ("0", "1a", ...) and ``role``.

    ``psk`` is the pre-shared key, needed at stages 1a to 1c. Stage 3 needs our
    own ``identity`` key and the pinned ``peer_fingerprint``.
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
    if stage == "1c":
        return SessionChannel(psk, role)
    if stage == "2":
        return DHChannel(role)
    if identity is None or peer_fingerprint is None:
        raise ValueError("stage 3 needs an identity key and the peer's fingerprint")
    return AuthChannel(role, identity, peer_fingerprint)
