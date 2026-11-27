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
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hmac import HMAC

KEY_SIZE = 32  # AES-256 key; HMAC-SHA256 key
BLOCK_SIZE = 16  # AES block size, and so the IV size
PSK_SIZE = 2 * KEY_SIZE  # pre-shared key file: k_E || k_M
TAG_SIZE = 32  # HMAC-SHA256 output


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
