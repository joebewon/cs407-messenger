"""Command line: ``messenger bob|alice|eve|keygen``."""

import argparse
import os
import socket
import sys
from pathlib import Path

from finalproject_messenger import arp, attacks, eve, transparent
from finalproject_messenger.channel import PSK_STAGES, STAGES, Channel, make_channel
from finalproject_messenger.crypto import Keys, generate_psk, load_psk
from finalproject_messenger.peer import listen, run_session

DEFAULT_BOB = ("127.0.0.1", 9000)
DEFAULT_EVE = ("127.0.0.1", 9001)
DEFAULT_PSK = Path("keys/psk.bin")


def say(text: str) -> None:
    """Print one line immediately, even when stdout is a pipe."""
    print(text, flush=True)


def parse_address(text: str) -> tuple[str, int]:
    """Parse ``HOST:PORT``."""
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {text!r}")
    return host, int(port)


def parse_upstream(text: str) -> tuple[str, int] | str:
    """``--upstream``: either ``original`` (read SO_ORIGINAL_DST) or ``HOST:PORT``."""
    if text == "original":
        return "original"
    return parse_address(text)


def show(address: tuple[str, int]) -> str:
    return f"{address[0]}:{address[1]}"


def write_new_file(path: Path, data: bytes, force: bool) -> None:
    """Write a secret file readable only by its owner; refuse to overwrite."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise ValueError(f"{path} already exists; pass --force to replace it") from None
    with os.fdopen(fd, "wb") as file:
        file.write(data)


def read_psk(path: Path, stage: str) -> Keys:
    if not path.exists():
        raise ValueError(
            f"stage {stage} needs the pre-shared key file {path}; create it with "
            f"`messenger keygen psk --out {path}` and give Alice and Bob a copy"
        )
    return load_psk(path)


def channel_for(args: argparse.Namespace, role: str) -> Channel:
    """Load the key material the stage needs and build the channel."""
    psk = read_psk(args.psk, args.stage) if args.stage in PSK_STAGES else None
    return make_channel(args.stage, role, psk=psk)


def run_bob(args: argparse.Namespace) -> None:
    channel = channel_for(args, "responder")
    with listen(args.listen) as listener:
        say(f"bob: stage {args.stage}, listening on {show(args.listen)}")
        conn, address = listener.accept()
    with conn:
        say(f"bob: connection from {show(address)}")
        run_session(conn, channel, sys.stdin, say, peer_name="alice")


def run_alice(args: argparse.Namespace) -> None:
    channel = channel_for(args, "initiator")
    with socket.create_connection(args.connect) as conn:
        say(f"alice: stage {args.stage}, connected to {show(args.connect)}")
        run_session(conn, channel, sys.stdin, say, peer_name="bob")


def run_eve(args: argparse.Namespace) -> None:
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    console = eve.Console(say, color)
    attack = attacks.make_attack(
        args.stage,
        args.mode,
        console,
        replace=args.replace,
        known=args.known,
        want=args.want,
    )
    transparent_mode = args.upstream == "original"
    resolve_upstream = transparent.original_dst if transparent_mode else None
    upstream = None if transparent_mode else args.upstream
    upstream_label = "original-dst" if transparent_mode else show(args.upstream)
    with eve.listen(args.listen) as listener:
        console.info(
            f"stage {args.stage}, mode {args.mode}, listening on "
            f"{show(args.listen)}, upstream {upstream_label}"
        )
        eve.run_proxy(listener, upstream, attack, console, resolve_upstream)


def run_spoof(args: argparse.Namespace) -> None:
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    code = arp.main(args.iface, args.target, args.interval, color)
    if code != 0:
        sys.exit(code)


def run_keygen_psk(args: argparse.Namespace) -> None:
    write_new_file(args.out, generate_psk(), args.force)
    say(f"wrote a fresh pre-shared key (k_E || k_M, 64 bytes) to {args.out}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="messenger", description="Break-then-fix messenger (CS 407)."
    )
    roles = parser.add_subparsers(dest="role", required=True)

    def add_role(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = roles.add_parser(name, help=help_text)
        sub.add_argument("--stage", choices=STAGES, default="0")
        return sub

    def add_address(
        sub: argparse.ArgumentParser, flag: str, default: tuple[str, int]
    ) -> None:
        sub.add_argument(flag, type=parse_address, metavar="HOST:PORT", default=default)

    def add_keys(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--psk",
            type=Path,
            default=DEFAULT_PSK,
            help=f"pre-shared key file (stages {', '.join(PSK_STAGES)})",
        )

    bob = add_role("bob", "listen for Alice and chat")
    add_address(bob, "--listen", DEFAULT_BOB)
    add_keys(bob)
    bob.set_defaults(run=run_bob)

    alice = add_role("alice", "connect to Bob (or to Eve) and chat")
    add_address(alice, "--connect", DEFAULT_BOB)
    add_keys(alice)
    alice.set_defaults(run=run_alice)

    eve_parser = add_role("eve", "sit between Alice and Bob")
    add_address(eve_parser, "--listen", DEFAULT_EVE)
    eve_parser.add_argument(
        "--upstream",
        type=parse_upstream,
        metavar="HOST:PORT|original",
        default=DEFAULT_BOB,
        help="where to forward; 'original' reads SO_ORIGINAL_DST from the REDIRECT",
    )
    eve_parser.add_argument("--mode", choices=attacks.MODES, default="passive")
    eve_parser.add_argument(
        "--replace",
        nargs=2,
        action="append",
        metavar=("OLD", "NEW"),
        help="replace OLD with NEW in the text (repeatable)",
    )
    eve_parser.add_argument(
        "--known", help="IV flip: the first 16 bytes Eve believes Alice sends"
    )
    eve_parser.add_argument("--want", help="IV flip: what Eve wants Bob to see")
    eve_parser.add_argument("--no-color", action="store_true")
    eve_parser.set_defaults(run=run_eve)

    spoof = roles.add_parser(
        "spoof", help="ARP-spoof two targets so Eve is on the path"
    )
    spoof.add_argument(
        "--iface", required=True, help="interface to spoof on, e.g. eth0"
    )
    spoof.add_argument(
        "--target",
        action="append",
        required=True,
        metavar="IP",
        help="a target IP to poison; give exactly two (repeat the flag)",
    )
    spoof.add_argument(
        "--interval", type=float, default=1.0, help="seconds between rounds"
    )
    spoof.add_argument("--no-color", action="store_true")
    spoof.set_defaults(run=run_spoof)

    keygen = roles.add_parser("keygen", help="generate key material")
    kinds = keygen.add_subparsers(dest="kind", required=True)
    psk = kinds.add_parser("psk", help="pre-shared key for stages 1a to 1c")
    psk.add_argument("--out", type=Path, default=DEFAULT_PSK)
    psk.add_argument("--force", action="store_true", help="replace an existing file")
    psk.set_defaults(run=run_keygen_psk)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (ValueError, NotImplementedError, OSError) as error:
        sys.exit(f"{args.role}: error: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
