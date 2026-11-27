"""The primitives the stages compose, all taken from the `cryptography` package.

Nothing here is a home-made primitive. These are thin wrappers that fix the
parameters of docs/PROTOCOL.md in one place, so the channel classes read as the
composition they are.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS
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
RSA_BITS = 3072  # identity keys, with e = 65537
SIG_SIZE = RSA_BITS // 8  # an RSA-PSS signature: 384 bytes
FINGERPRINT_SIZE = 32  # SHA-256
_PSS = PSS(mgf=MGF1(hashes.SHA256()), salt_length=32)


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


def generate_identity() -> rsa.RSAPrivateKey:
    """Return a fresh RSA-3072 signing key with e = 65537."""
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)


def identity_pem(key: rsa.RSAPrivateKey) -> bytes:
    """The private key as unencrypted PKCS #8 PEM."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def load_identity(path: Path) -> rsa.RSAPrivateKey:
    """Read an identity key written by ``messenger keygen identity``."""
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise ValueError(f"{path} is not an unencrypted PEM private key: {error}")
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != RSA_BITS:
        raise ValueError(f"{path} is not an RSA-{RSA_BITS} key")
    return key


def public_der(key: rsa.RSAPrivateKey) -> bytes:
    """The public key as DER SubjectPublicKeyInfo: what goes on the wire."""
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def fingerprint(der: bytes) -> bytes:
    """SHA-256 of a DER-encoded public key."""
    return hashlib.sha256(der).digest()


def format_fingerprint(fp: bytes) -> str:
    """Hex in groups of four, for reading aloud: ``3f2a 9c01 ...``."""
    text = fp.hex()
    return " ".join(text[i : i + 4] for i in range(0, len(text), 4))


def parse_fingerprint(text: str) -> bytes:
    """Read a fingerprint typed in hex, ignoring spaces and colons."""
    digits = "".join(text.replace(":", " ").split()).lower()
    try:
        fp = bytes.fromhex(digits)
    except ValueError:
        fp = b""
    if len(fp) != FINGERPRINT_SIZE:
        raise ValueError(f"a fingerprint is {2 * FINGERPRINT_SIZE} hex digits")
    return fp


def sign(key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """RSA-PSS signature (SHA-256, MGF1-SHA256, 32-byte salt) on ``message``."""
    return key.sign(message, _PSS, hashes.SHA256())


def verify(der: bytes, signature: bytes, message: bytes) -> bool:
    """Check an RSA-PSS signature under the DER public key ``der``.

    Raises ValueError if ``der`` is not an RSA-3072 public key.
    """
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm) as error:
        raise ValueError(f"not a valid public key: {error}") from None
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_BITS:
        raise ValueError(f"not an RSA-{RSA_BITS} public key")
    try:
        key.verify(signature, message, _PSS, hashes.SHA256())
    except InvalidSignature:
        return False
    return True
