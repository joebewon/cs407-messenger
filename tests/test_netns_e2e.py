"""End-to-end test of the real interception path. Runs only as root with `ip`.

Brings up the namespace topology, enables Eve's REDIRECT/SNAT, starts the ARP
spoofer, and has Alice dial Bob's *real* address. Asserts that Eve's transparent
proxy tampered the message, that Bob saw the connection as coming from Alice,
and that Alice's ARP cache was poisoned during the attack and healed after.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
MESSENGER = str(REPO / ".venv" / "bin" / "messenger")
SCRIPTS = REPO / "scripts"

EVE_MAC = "02:00:00:00:00:03"
BOB_MAC = "02:00:00:00:00:02"

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or shutil.which("ip") is None,
    reason="needs root and the `ip` command",
)


def in_ns(ns: str, *args: str, **kwargs: object) -> subprocess.Popen:
    return subprocess.Popen(["ip", "netns", "exec", ns, *args], **kwargs)


def neigh(ns: str, ip: str) -> str:
    out = subprocess.run(
        ["ip", "netns", "exec", ns, "ip", "neigh", "show", ip],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return out.stdout


def wait_for(predicate, timeout: float, step: float = 0.2) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return False


def read(path: Path) -> str:
    return path.read_text() if path.exists() else ""


def test_real_interception(tmp_path):
    bob_log = tmp_path / "bob.out"
    eve_log = tmp_path / "eve.out"
    spoof_log = tmp_path / "spoof.out"
    procs: list[subprocess.Popen] = []
    try:
        subprocess.run(["bash", str(SCRIPTS / "netns_up.sh")], check=True, timeout=60)
        subprocess.run(
            ["bash", str(SCRIPTS / "eve_intercept.sh"), "on"], check=True, timeout=30
        )

        bob_fh = bob_log.open("w")
        procs.append(
            in_ns(
                "bob",
                MESSENGER,
                "bob",
                "--stage",
                "0",
                "--listen",
                "0.0.0.0:9000",
                stdout=bob_fh,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        )
        eve_fh = eve_log.open("w")
        procs.append(
            in_ns(
                "eve",
                MESSENGER,
                "eve",
                "--stage",
                "0",
                "--listen",
                "0.0.0.0:9001",
                "--upstream",
                "original",
                "--mode",
                "tamper",
                "--replace",
                "bob",
                "eve",
                "--replace",
                "100",
                "900",
                "--no-color",
                stdout=eve_fh,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        )
        spoof_fh = spoof_log.open("w")
        spoofer = in_ns(
            "eve",
            MESSENGER,
            "spoof",
            "--iface",
            "eth0",
            "--target",
            "10.0.0.1",
            "--target",
            "10.0.0.2",
            "--interval",
            "0.5",
            "--no-color",
            stdout=spoof_fh,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        procs.append(spoofer)

        poisoned = wait_for(lambda: EVE_MAC in neigh("alice", "10.0.0.2"), timeout=15)
        during = neigh("alice", "10.0.0.2")
        assert poisoned, f"alice's cache was not poisoned: {during!r}"

        alice = in_ns(
            "alice",
            MESSENGER,
            "alice",
            "--stage",
            "0",
            "--connect",
            "10.0.0.2:9000",
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        alice.communicate(input="pay bob 100 usd\n", timeout=20)

        assert wait_for(lambda: "pay eve 900 usd" in read(bob_log), timeout=10), (
            f"bob never saw the tampered message:\n{read(bob_log)}"
        )
        bob_text = read(bob_log)
        assert "pay eve 900 usd" in bob_text
        assert "connection from 10.0.0.1" in bob_text, bob_text
        assert "intercepted alice's connection to 10.0.0.2:9000" in read(eve_log)

        # Stop the spoofer; it should re-ARP and heal Alice's cache.
        spoofer.send_signal(signal.SIGINT)
        spoofer.wait(timeout=10)
        assert spoofer.returncode == 0, read(spoof_log)
        healed = wait_for(lambda: BOB_MAC in neigh("alice", "10.0.0.2"), timeout=10)
        assert healed, f"alice's cache did not heal: {neigh('alice', '10.0.0.2')!r}"
    finally:
        for proc in procs:
            proc.send_signal(signal.SIGINT)
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        subprocess.run(
            ["bash", str(SCRIPTS / "netns_down.sh")], check=False, timeout=30
        )
