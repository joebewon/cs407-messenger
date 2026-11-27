"""Command line: ``messenger bob``, ``messenger alice`` and ``messenger eve``."""

import argparse
import os
import socket
import sys

from finalproject_messenger import eve
from finalproject_messenger.channel import STAGES, make_channel
from finalproject_messenger.peer import listen, run_session

DEFAULT_BOB = ("127.0.0.1", 9000)
DEFAULT_EVE = ("127.0.0.1", 9001)


def say(text: str) -> None:
    """Print one line immediately, even when stdout is a pipe."""
    print(text, flush=True)


def parse_address(text: str) -> tuple[str, int]:
    """Parse ``HOST:PORT``."""
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {text!r}")
    return host, int(port)


def show(address: tuple[str, int]) -> str:
    return f"{address[0]}:{address[1]}"


def run_bob(args: argparse.Namespace) -> None:
    channel = make_channel(args.stage, "responder")
    with listen(args.listen) as listener:
        say(f"bob: stage {args.stage}, listening on {show(args.listen)}")
        conn, address = listener.accept()
    with conn:
        say(f"bob: connection from {show(address)}")
        run_session(conn, channel, sys.stdin, say, peer_name="alice")


def run_alice(args: argparse.Namespace) -> None:
    channel = make_channel(args.stage, "initiator")
    with socket.create_connection(args.connect) as conn:
        say(f"alice: stage {args.stage}, connected to {show(args.connect)}")
        run_session(conn, channel, sys.stdin, say, peer_name="bob")


def run_eve(args: argparse.Namespace) -> None:
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    console = eve.Console(say, color)
    attack = eve.make_attack(args.stage, args.mode, args.replace or [], console)
    with eve.listen(args.listen) as listener:
        console.info(
            f"stage {args.stage}, mode {args.mode}, listening on "
            f"{show(args.listen)}, upstream {show(args.upstream)}"
        )
        eve.run_proxy(listener, args.upstream, attack, console)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="messenger", description="Break-then-fix messenger (CS 407)."
    )
    roles = parser.add_subparsers(dest="role", required=True)

    def add_role(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = roles.add_parser(name, help=help_text)
        sub.add_argument("--stage", choices=STAGES, default="0")
        return sub

    bob = add_role("bob", "listen for Alice and chat")
    bob.add_argument(
        "--listen", type=parse_address, metavar="HOST:PORT", default=DEFAULT_BOB
    )
    bob.set_defaults(run=run_bob)

    alice = add_role("alice", "connect to Bob (or to Eve) and chat")
    alice.add_argument(
        "--connect", type=parse_address, metavar="HOST:PORT", default=DEFAULT_BOB
    )
    alice.set_defaults(run=run_alice)

    eve_parser = add_role("eve", "sit between Alice and Bob")
    eve_parser.add_argument(
        "--listen", type=parse_address, metavar="HOST:PORT", default=DEFAULT_EVE
    )
    eve_parser.add_argument(
        "--upstream", type=parse_address, metavar="HOST:PORT", default=DEFAULT_BOB
    )
    eve_parser.add_argument("--mode", choices=eve.MODES, default="passive")
    eve_parser.add_argument(
        "--replace",
        nargs=2,
        action="append",
        metavar=("OLD", "NEW"),
        help="tamper mode: replace OLD with NEW in every frame (repeatable)",
    )
    eve_parser.add_argument("--no-color", action="store_true")
    eve_parser.set_defaults(run=run_eve)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (ValueError, NotImplementedError, OSError) as error:
        sys.exit(f"{args.role}: error: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
