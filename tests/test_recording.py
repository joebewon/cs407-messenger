"""Record now, steal later: a stolen PSK opens stage 1c, nothing opens 2 or 3."""

import json

import pytest
from harness import Party, run_chat

from finalproject_messenger.attacks import make_attack
from finalproject_messenger.channel import make_channel
from finalproject_messenger.cli import main
from finalproject_messenger.crypto import identity_pem
from finalproject_messenger.recording import Recorder, read_log

PAY = "pay bob 100 usd"


def recorded(stage, mode, path):
    """An Eve that runs ``mode`` and records everything to ``path``."""

    def attack(console):
        return Recorder(make_attack(stage, mode, console), path, stage)

    return attack


def chat(alice_channel, bob_channel, attack, lines=(PAY, "pay bob 5 usd")):
    alice = Party("bob", alice_channel, list(lines))
    bob = Party("alice", bob_channel, ["hello alice"], len(lines), service=True)
    run_chat(alice, bob, attack)
    return alice, bob


def pair(stage, psk=None):
    """Alice's and Bob's channels for ``stage``."""
    return make_channel(stage, "initiator", psk=psk), make_channel(
        stage, "responder", psk=psk
    )


def write_psk(path, psk):
    path.write_bytes(psk.enc + psk.mac)
    return path


class Fixed:
    """A stand-in attack that drops every frame and injects a fixed one."""

    def __init__(self):
        self.seen = []

    def on_frame(self, direction, body):
        self.seen.append((direction, body))
        return [("b2a", b"injected")]


def test_recording_is_passive_and_logs_every_frame(tmp_path):
    inner = Fixed()
    recorder = Recorder(inner, tmp_path / "sub" / "log.jsonl", "1c")
    assert recorder.on_frame("a2b", b"\x00\x01") == [("b2a", b"injected")]
    assert recorder.on_frame("b2a", b"\xff") == [("b2a", b"injected")]
    assert inner.seen == [("a2b", b"\x00\x01"), ("b2a", b"\xff")]
    lines = (tmp_path / "sub" / "log.jsonl").read_text().splitlines()
    assert [json.loads(line) for line in lines] == [
        {"stage": "1c"},
        {"dir": "a2b", "body": "0001"},
        {"dir": "b2a", "body": "ff"},
    ]


def test_recording_an_active_attack_changes_nothing_it_forwards(tmp_path):
    log = tmp_path / "0.jsonl"
    tamper = [("bob", "eve"), ("100", "900")]

    def attack(console):
        return Recorder(make_attack("0", "tamper", console, replace=tamper), log, "0")

    _, bob = chat(*pair("0"), attack, lines=(PAY,))
    # Exactly what tamper alone does: Bob pays Eve.
    assert bob.messages == ["pay eve 900 usd"]
    assert bob.ledger == "eve 900 usd"
    # The log holds what Eve received, before her rewrite (in either order).
    stage, frames = read_log(log)
    assert stage == "0"
    assert sorted(frames) == [("a2b", PAY.encode()), ("b2a", b"hello alice")]


def test_stage1c_recording_then_stolen_psk_decrypts_everything(psk, tmp_path, capsys):
    log = tmp_path / "1c.jsonl"
    alice, bob = chat(*pair("1c", psk), recorded("1c", "passive", log))
    # Recording changed nothing: the session ran exactly as without Eve.
    assert bob.messages == [PAY, "pay bob 5 usd"]
    assert bob.ledger == "bob 105 usd"
    assert alice.messages == ["hello alice"]
    stage, frames = read_log(log)
    assert stage == "1c" and len(frames) == 3

    capsys.readouterr()
    stolen = write_psk(tmp_path / "stolen-psk.bin", psk)  # Alice's laptop, later
    main(["eve-decrypt", "--log", str(log), "--psk", str(stolen)])
    out = capsys.readouterr().out
    assert f"[alice -> bob] EVE DECRYPTED seq 0: {PAY!r}" in out
    assert "[alice -> bob] EVE DECRYPTED seq 1: 'pay bob 5 usd'" in out
    assert "[bob -> alice] EVE DECRYPTED seq 0: 'hello alice'" in out
    assert "decrypted 3 of 3 recorded frames with the stolen key" in out


def test_stage1c_wrong_key_opens_nothing(psk, tmp_path, capsys):
    log = tmp_path / "1c.jsonl"
    chat(*pair("1c", psk), recorded("1c", "passive", log))
    other = tmp_path / "other.bin"
    main(["keygen", "psk", "--out", str(other)])
    with pytest.raises(SystemExit) as exit_info:
        main(["eve-decrypt", "--log", str(log), "--psk", str(other)])
    assert exit_info.value.code == 1
    out = capsys.readouterr().out
    assert "bad tag" in out and "decrypted 0 of 3" in out


def test_stage1c_without_a_stolen_key_says_what_is_needed(psk, tmp_path):
    log = tmp_path / "1c.jsonl"
    Recorder(Fixed(), log, "1c")
    with pytest.raises(SystemExit, match="pass --psk"):
        main(["eve-decrypt", "--log", str(log)])


def assert_nothing_to_steal(log, argv, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["eve-decrypt", "--log", str(log), *argv])
    assert exit_info.value.code == 1
    out = capsys.readouterr().out
    assert "no stored key opens them" in out
    assert "ephemeral" in out and "never written to any file" in out
    assert PAY not in out and "hello alice" not in out
    return out


def test_stage2_recording_cannot_be_decrypted(psk, tmp_path, capsys):
    log = tmp_path / "2.jsonl"
    _, bob = chat(*pair("2"), recorded("2", "passive", log))
    assert bob.ledger == "bob 105 usd"
    psk_file = write_psk(tmp_path / "k", psk)
    out = assert_nothing_to_steal(log, ["--psk", str(psk_file)], capsys)
    assert "type[1]=01  share[32]=" in out and "type[1]=02  share[32]=" in out
    assert "recorded 3 encrypted DATA frames" in out
    assert "uses no pre-shared key" in out


def test_stage3_stolen_identity_key_does_not_help(
    identities, fingerprints, tmp_path, capsys
):
    def channel(role, me, peer):
        return make_channel(
            "3", role, identity=identities[me], peer_fingerprint=fingerprints[peer]
        )

    log = tmp_path / "3.jsonl"
    channels = (
        channel("initiator", "alice", "bob"),
        channel("responder", "bob", "alice"),
    )
    _, bob = chat(*channels, recorded("3", "passive", log))
    assert bob.ledger == "bob 105 usd"
    assert_nothing_to_steal(log, [], capsys)

    stolen = tmp_path / "alice.pem"
    stolen.write_bytes(identity_pem(identities["alice"]))
    out = assert_nothing_to_steal(log, ["--identity", str(stolen)], capsys)
    assert "alice's key, as recorded in the handshake" in out
    assert "signing key" in out and "yields no session key" in out


def test_stage0_recording_is_just_the_plaintext(tmp_path, capsys):
    log = tmp_path / "0.jsonl"
    chat(*pair("0"), recorded("0", "passive", log))
    main(["eve-decrypt", "--log", str(log)])
    out = capsys.readouterr().out
    assert f"[alice -> bob] EVE READ {PAY!r}" in out


def test_malformed_log_is_refused(tmp_path):
    log = tmp_path / "bad.jsonl"
    log.write_text('{"stage": "9"}\n')
    with pytest.raises(SystemExit, match="stage header"):
        main(["eve-decrypt", "--log", str(log)])
    log.write_text('{"stage": "1c"}\n{"dir": "up", "body": "00"}\n')
    with pytest.raises(SystemExit, match="not a recorded frame"):
        main(["eve-decrypt", "--log", str(log), "--psk", "/nonexistent"])
