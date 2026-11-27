"""Command-line key handling and error messages."""

import pytest

from finalproject_messenger.cli import main
from finalproject_messenger.crypto import (
    fingerprint,
    format_fingerprint,
    load_identity,
    parse_fingerprint,
    public_der,
)


def test_keygen_identity_and_fingerprint(tmp_path, capsys):
    main(["keygen", "identity", "--name", "alice", "--dir", str(tmp_path)])
    path = tmp_path / "alice.pem"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    printed = capsys.readouterr().out
    expected = format_fingerprint(fingerprint(public_der(load_identity(path))))
    assert f"fingerprint: {expected}" in printed

    main(["fingerprint", str(path)])
    assert capsys.readouterr().out.strip() == expected
    assert parse_fingerprint(expected) == parse_fingerprint(expected.replace(" ", ""))

    with pytest.raises(SystemExit, match="already exists"):
        main(["keygen", "identity", "--name", "alice", "--dir", str(tmp_path)])


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["alice", "--stage", "3"], "needs --identity PATH"),
        (["bob", "--stage", "1c", "--psk", "/nonexistent"], "pre-shared key file"),
        (["eve", "--stage", "1c", "--mode", "mitm"], "not available at stage 1c"),
        (["eve", "--stage", "2", "--mode", "replay"], "not available at stage 2"),
        (["eve", "--stage", "1c", "--mode", "drop"], "needs --drop N"),
        (["keygen", "identity", "--name", "../x"], "plain name"),
    ],
)
def test_clear_errors(argv, message):
    with pytest.raises(SystemExit, match=message):
        main(argv)


def test_bad_fingerprint_is_refused(tmp_path):
    main(["keygen", "identity", "--name", "bob", "--dir", str(tmp_path)])
    argv = ["bob", "--stage", "3", "--identity", str(tmp_path / "bob.pem")]
    with pytest.raises(SystemExit, match="needs --peer-fingerprint"):
        main(argv)
    with pytest.raises(SystemExit, match="64 hex digits"):
        main([*argv, "--peer-fingerprint", "abcd"])
