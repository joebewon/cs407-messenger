"""Shared fixtures: key material is generated once per test session."""

import pytest

from finalproject_messenger.crypto import (
    Keys,
    fingerprint,
    generate_identity,
    generate_psk,
    public_der,
)


@pytest.fixture(scope="session")
def psk() -> Keys:
    data = generate_psk()
    return Keys(enc=data[:32], mac=data[32:])


@pytest.fixture(scope="session")
def identities():
    """RSA-3072 keys for alice, bob and eve, generated once: they are slow."""
    return {name: generate_identity() for name in ("alice", "bob", "eve")}


@pytest.fixture(scope="session")
def fingerprints(identities):
    return {name: fingerprint(public_der(key)) for name, key in identities.items()}
