"""Shared fixtures: key material is generated once per test session."""

import pytest

from finalproject_messenger.crypto import Keys, generate_psk


@pytest.fixture(scope="session")
def psk() -> Keys:
    data = generate_psk()
    return Keys(enc=data[:32], mac=data[32:])
