"""The primitives the stages compose, all taken from the `cryptography` package.

Nothing here is a home-made primitive. These are thin wrappers that fix the
parameters of docs/PROTOCOL.md in one place, so the channel classes read as the
composition they are.
"""

import hmac
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32  # AES-256 key; HMAC-SHA256 key
BLOCK_SIZE = 16  # AES block size, and so the IV size
PSK_SIZE = 2 * KEY_SIZE  # pre-shared key file: k_E || k_M
TAG_SIZE = 32  # HMAC-SHA256 output
SHARE_SIZE = 32  # X25519 public value


@dataclass(frozen=True)
class Keys:
    """Symmetric keys: ``enc`` is k_E (AES-CBC), ``mac`` is k_M (HMAC)."""

    enc: bytes
    mac: bytes


def generate_psk() -> bytes:
    """Return the contents of a fresh pre-shared key file: k_E || k_M."""
    return secrets.token_bytes(PSK_SIZE)


def load_psk(path: Path) -> Keys:
    """Read a pre-shared key file written by ``messenger keygen psk``."""
    data = path.read_bytes()
    if len(data) != PSK_SIZE:
        raise ValueError(f"{path} holds {len(data)} bytes, expected {PSK_SIZE}")
    return Keys(enc=data[:KEY_SIZE], mac=data[KEY_SIZE:])


def cbc_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Return ``(iv, ct)`` with a fresh uniform IV and ct = AES-CBC(key, iv, pad(m))."""
    iv = secrets.token_bytes(BLOCK_SIZE)
    padder = padding.PKCS7(BLOCK_SIZE * 8).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv, encryptor.update(padded) + encryptor.finalize()


def cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    """Return unpad(AES-CBC-Dec(key, iv, ct)). Raises ValueError on bad padding."""
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def mac(key: bytes, data: bytes) -> bytes:
    """Return HMAC-SHA256(key, data)."""
    h = HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def mac_ok(key: bytes, data: bytes, tag: bytes) -> bool:
    """Check ``tag`` against HMAC-SHA256(key, data), in constant time."""
    return hmac.compare_digest(mac(key, data), tag)


def dh_keypair() -> tuple[X25519PrivateKey, bytes]:
    """Return a fresh X25519 secret and its 32-byte public share."""
    secret = X25519PrivateKey.generate()
    return secret, secret.public_key().public_bytes_raw()


def dh_shared(secret: X25519PrivateKey, peer_share: bytes) -> bytes:
    """Return Z = X25519(secret, peer_share).

    Raises ValueError for a share of the wrong size or an all-zero Z (a
    low-order share). Z is never used as a key directly; see derive_keys.
    """
    if len(peer_share) != SHARE_SIZE:
        raise ValueError(f"a share is {SHARE_SIZE} bytes, got {len(peer_share)}")
    z = secret.exchange(X25519PublicKey.from_public_bytes(peer_share))
    if z == bytes(len(z)):  # the library already refuses this; be explicit
        raise ValueError("all-zero shared value")
    return z


def derive_keys(z: bytes, salt: bytes, info: bytes) -> Keys:
    """okm = HKDF-SHA256(ikm=z, salt, info, 64 bytes); k_E = okm[:32], k_M = okm[32:]."""
    okm = HKDF(hashes.SHA256(), 2 * KEY_SIZE, salt=salt, info=info).derive(z)
    return Keys(enc=okm[:KEY_SIZE], mac=okm[KEY_SIZE:])
