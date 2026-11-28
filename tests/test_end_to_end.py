"""End to end through the real proxy: each attack succeeds, then fails one stage later."""

import socket

from harness import TIMEOUT, Party, run_chat

from finalproject_messenger.attacks import make_attack
from finalproject_messenger.channel import PlaintextChannel, make_channel
from finalproject_messenger.framing import recv_frame, send_frame
from finalproject_messenger.peer import run_session

PAY = "pay bob 100 usd"
WANT = "pay eve 900 usd"


def parties(stage, psk=None, alice_lines=(PAY,), bob_lines=("hello alice",), **expect):
    """Alice and Bob with real channels for ``stage``."""
    alice = Party(
        "bob",
        make_channel(stage, "initiator", psk=psk),
        list(alice_lines),
        expect.get("alice", 1),
    )
    bob = Party(
        "alice",
        make_channel(stage, "responder", psk=psk),
        list(bob_lines),
        expect.get("bob", 1),
        service=True,  # Bob runs the payment service
    )
    return alice, bob


def eve(stage, mode, **options):
    return lambda console: make_attack(stage, mode, console, **options)


# ---------------------------------------------------------------- stage 0


def test_stage0_direct():
    alice, bob = parties("0")
    run_chat(alice, bob)
    assert bob.messages == [PAY]
    assert alice.messages == ["hello alice"]
    assert bob.executed == [PAY]
    assert bob.ledger == "bob 100 usd"
    assert alice.executed == []  # Alice runs no service


def test_chat_lines_are_not_executed_and_bad_orders_are_refused():
    lines = ("hello bob", "pay bob 1oo usd", "pay bob 5 usd")
    alice, bob = parties("0", alice_lines=lines, bob=3)
    run_chat(alice, bob)
    assert bob.messages == list(lines)  # every line is still shown as chat
    assert bob.executed == ["pay bob 5 usd"]
    assert bob.ledger == "bob 5 usd"
    assert any("rejected malformed command" in line for line in bob.output)


def test_stage0_passive_eve_reads_everything():
    alice, bob = parties("0")
    log = run_chat(alice, bob, eve("0", "passive"))
    assert bob.messages == [PAY]
    assert alice.messages == ["hello alice"]
    assert "[alice -> bob] 15 bytes: 'pay bob 100 usd'" in log
    assert "[bob -> alice] 11 bytes: 'hello alice'" in log


def test_stage0_tamper_rewrites_text():
    alice, bob = parties("0")
    log = run_chat(
        alice, bob, eve("0", "tamper", replace=[("bob", "eve"), ("100", "900")])
    )
    assert bob.messages == [WANT]
    assert bob.executed == [WANT]  # Bob's service pays Eve
    assert bob.ledger == "eve 900 usd"
    assert alice.messages == ["hello alice"]
    assert any(f"REWROTE {PAY!r} -> {WANT!r}" in line for line in log)


def test_rejected_frame_is_reported_and_not_answered():
    ours, theirs = socket.socketpair()
    ours.settimeout(TIMEOUT)
    theirs.settimeout(TIMEOUT)
    with ours, theirs:
        send_frame(theirs, b"\xff not utf-8")
        send_frame(theirs, b"still here")
        theirs.shutdown(socket.SHUT_WR)
        output: list[str] = []
        run_session(ours, PlaintextChannel(), [], output.append, "bob")
        assert any("rejected" in line and "UTF-8" in line for line in output)
        assert "bob> still here" in output
        assert recv_frame(theirs) is None  # nothing was sent back


# ---------------------------------------------------------------- stage 1a


def test_stage1a_passive_eve_sees_only_iv_and_ct(psk):
    alice, bob = parties("1a", psk)
    log = run_chat(alice, bob, eve("1a", "passive"))
    assert bob.messages == [PAY]
    assert not any(PAY in line for line in log)
    assert any("iv[16]=" in line and "ct[16]=" in line for line in log)


def test_stage1a_iv_flip_succeeds(psk):
    alice, bob = parties("1a", psk)
    run_chat(alice, bob, eve("1a", "tamper", known=PAY, want=WANT))
    assert bob.messages == [WANT]
    assert bob.executed == [WANT]  # no key, yet Eve chose the payee and amount
    assert bob.ledger == "eve 900 usd"
    assert bob.rejections == []
    assert alice.messages == ["hello alice"]


# ---------------------------------------------------------------- stage 1b


def test_stage1b_iv_flip_is_rejected(psk):
    alice, bob = parties("1b", psk)
    run_chat(alice, bob, eve("1b", "tamper", known=PAY, want=WANT))
    assert bob.messages == []
    assert bob.executed == []
    assert len(bob.rejections) == 1 and "bad tag" in bob.rejections[0]
    assert alice.messages == ["hello alice"]


def test_stage1b_replay_succeeds(psk):
    alice, bob = parties("1b", psk, bob=2)
    run_chat(alice, bob, eve("1b", "replay"))
    assert bob.messages == [PAY, PAY]
    assert bob.executed == [PAY, PAY]  # one order, paid twice
    assert bob.ledger == "bob 200 usd"
    assert bob.rejections == []


def test_stage1b_reflect_succeeds(psk):
    alice, bob = parties("1b", psk, alice=2)
    run_chat(alice, bob, eve("1b", "reflect"))
    assert sorted(alice.messages) == sorted([PAY, "hello alice"])  # her own words
    assert alice.rejections == []
    assert bob.messages == [PAY]


# ---------------------------------------------------------------- stage 1c


def test_stage1c_iv_flip_is_rejected(psk):
    alice, bob = parties("1c", psk)
    run_chat(alice, bob, eve("1c", "tamper", known=PAY, want=WANT))
    assert bob.messages == []
    assert len(bob.rejections) == 1 and "bad tag" in bob.rejections[0]
    assert alice.messages == ["hello alice"]


def test_stage1c_replay_is_rejected(psk):
    alice, bob = parties("1c", psk, alice_lines=(PAY, "second"), bob=4)
    log = run_chat(alice, bob, eve("1c", "replay"))
    assert bob.messages == [PAY, "second"]
    assert bob.executed == [PAY]  # the replayed copy is never executed
    assert bob.ledger == "bob 100 usd"
    assert len(bob.rejections) == 2
    assert all("unexpected sequence number" in r for r in bob.rejections)
    assert any("REPLAYED" in line for line in log)


def test_stage1c_reflect_is_rejected(psk):
    alice, bob = parties("1c", psk, alice=2)
    run_chat(alice, bob, eve("1c", "reflect"))
    assert alice.messages == ["hello alice"]
    assert len(alice.rejections) == 1 and "wrong direction" in alice.rejections[0]
    assert bob.messages == [PAY]


def test_stage1c_drop_leaves_a_detected_gap(psk):
    lines = ("one", "two", "three", "four")
    alice, bob = parties("1c", psk, alice_lines=lines, bob=3)
    log = run_chat(alice, bob, eve("1c", "drop", drop=2))
    assert bob.messages == ["one"]
    assert len(bob.rejections) == 2
    assert all("unexpected sequence number" in r for r in bob.rejections)
    assert any("DROPPED" in line for line in log)


def test_stage1c_passive_eve_sees_dir_and_seq(psk):
    alice, bob = parties("1c", psk)
    log = run_chat(alice, bob, eve("1c", "passive"))
    assert bob.messages == [PAY]
    assert any("dir[1]=00" in line and "seq[8]=" in line for line in log)
    assert not any(PAY in line for line in log)


# ---------------------------------------------------------------- stage 2


def test_stage2_direct():
    alice, bob = parties("2")
    run_chat(alice, bob)
    assert bob.messages == [PAY]
    assert alice.messages == ["hello alice"]


def test_stage2_passive_eve_sees_shares_but_not_text():
    alice, bob = parties("2")
    log = run_chat(alice, bob, eve("2", "passive"))
    assert bob.messages == [PAY]
    assert any("type[1]=01  share[32]=" in line for line in log)
    assert any("type[1]=02  share[32]=" in line for line in log)
    assert any("type[1]=10  dir[1]=00" in line for line in log)
    assert not any(PAY in line for line in log)


def test_stage2_mitm_reads_and_rewrites_everything():
    alice, bob = parties("2")
    log = run_chat(alice, bob, eve("2", "mitm", replace=[("bob", "eve")]))
    assert bob.messages == ["pay eve 100 usd"]  # the substitution arrived
    assert bob.executed == ["pay eve 100 usd"]
    assert alice.messages == ["hello alice"]
    assert bob.rejections == alice.rejections == []
    assert any(f"READ plaintext {PAY!r}" in line for line in log)
    assert any("READ plaintext 'hello alice'" in line for line in log)
    assert any("REWROTE" in line for line in log)


# ---------------------------------------------------------------- stage 3


def parties3(identities, fingerprints):
    def channel(role, me, peer):
        return make_channel(
            "3", role, identity=identities[me], peer_fingerprint=fingerprints[peer]
        )

    alice = Party("bob", channel("initiator", "alice", "bob"), [PAY])
    bob = Party(
        "alice", channel("responder", "bob", "alice"), ["hello alice"], service=True
    )
    return alice, bob


def test_stage3_direct(identities, fingerprints):
    alice, bob = parties3(identities, fingerprints)
    run_chat(alice, bob)
    assert bob.messages == [PAY]
    assert bob.executed == [PAY]
    assert alice.messages == ["hello alice"]


def test_stage3_passive_eve_learns_nothing(identities, fingerprints):
    alice, bob = parties3(identities, fingerprints)
    log = run_chat(alice, bob, eve("3", "passive"))
    assert bob.messages == [PAY]
    assert alice.messages == ["hello alice"]
    assert any("type[1]=02  share[32]=" in line and "sig[384]=" in line for line in log)
    assert any("type[1]=03  sig[384]=" in line for line in log)
    assert not any(PAY in line or "hello alice" in line for line in log)


def assert_nothing_accepted(alice, bob):
    assert alice.messages == bob.messages == []
    assert bob.executed == []
    assert alice.rejections == bob.rejections == []
    assert not any("no more messages" in line for line in alice.output + bob.output)


def test_stage3_mitm_swapping_shares_aborts_on_bad_signature(identities, fingerprints):
    alice, bob = parties3(identities, fingerprints)
    log = run_chat(alice, bob, eve("3", "mitm"))
    assert "bad signature" in alice.handshake_failure
    assert bob.handshake_failure is not None
    assert_nothing_accepted(alice, bob)
    assert any("SWAPPED bob's share" in line for line in log)


def test_stage3_mitm_with_eves_own_key_aborts_on_fingerprint(identities, fingerprints):
    alice, bob = parties3(identities, fingerprints)
    log = run_chat(alice, bob, eve("3", "mitm", identity=identities["eve"]))
    assert "fingerprint mismatch" in alice.handshake_failure
    assert "fingerprint mismatch" in bob.handshake_failure
    assert_nothing_accepted(alice, bob)
    assert any("signed with MY key" in line for line in log)
