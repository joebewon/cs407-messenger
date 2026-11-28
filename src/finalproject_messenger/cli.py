"""Command line: ``messenger bob|alice|eve|eve-decrypt|spoof|keygen|fingerprint``."""

import argparse
import os
import socket
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from finalproject_messenger import arp, attacks, eve, recording, transparent
from finalproject_messenger.channel import PSK_STAGES, STAGES, Channel, make_channel
from finalproject_messenger.crypto import (
    Keys,
    fingerprint,
    format_fingerprint,
    generate_identity,
    generate_psk,
    identity_pem,
    load_identity,
    load_psk,
    parse_fingerprint,
    public_der,
)
from finalproject_messenger.peer import listen, run_session
from finalproject_messenger.service import PaymentService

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


def read_identity(path: Path | None, flag: str, example: str) -> RSAPrivateKey:
    if path is None:
        raise ValueError(
            f"stage 3 needs {flag} PATH, your own signing key; create it with "
            f"`messenger keygen identity --name {example}`"
        )
    if not path.exists():
        raise ValueError(f"no identity key at {path}; create it with keygen identity")
    return load_identity(path)


def channel_for(args: argparse.Namespace, role: str, name: str) -> Channel:
    """Load the key material the stage needs and build the channel."""
    if args.stage in PSK_STAGES:
        return make_channel(args.stage, role, psk=read_psk(args.psk, args.stage))
    if args.stage != "3":
        return make_channel(args.stage, role)
    identity = read_identity(args.identity, "--identity", name)
    if args.peer_fingerprint is None:
        raise ValueError(
            "stage 3 needs --peer-fingerprint HEX, the other party's fingerprint "
            "as they read it out to you"
        )
    pinned = parse_fingerprint(args.peer_fingerprint)
    return make_channel("3", role, identity=identity, peer_fingerprint=pinned)


def run_bob(args: argparse.Namespace) -> None:
    channel = channel_for(args, "responder", "bob")
    with listen(args.listen) as listener:
        say(f"bob: stage {args.stage}, listening on {show(args.listen)}")
        conn, address = listener.accept()
    with conn:
        say(f"bob: connection from {show(address)}")
        service = PaymentService(say)  # every accepted message is a possible order
        run_session(conn, channel, sys.stdin, say, "alice", service.handle)


def run_alice(args: argparse.Namespace) -> None:
    channel = channel_for(args, "initiator", "alice")
    with socket.create_connection(args.connect) as conn:
        say(f"alice: stage {args.stage}, connected to {show(args.connect)}")
        run_session(conn, channel, sys.stdin, say, peer_name="bob")


def eve_console(args: argparse.Namespace) -> eve.Console:
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    return eve.Console(say, color)


def run_eve(args: argparse.Namespace) -> None:
    console = eve_console(args)
    identity = None
    if args.identity is not None:  # Eve's own key: never Alice's or Bob's
        identity = read_identity(args.identity, "--identity", "eve")
        console.info(f"my own fingerprint: {format_fingerprint(key_fp(identity))}")
    attack = attacks.make_attack(
        args.stage,
        args.mode,
        console,
        replace=args.replace,
        known=args.known,
        want=args.want,
        drop=args.drop,
        identity=identity,
    )
    if args.record is not None:  # passive: the attack still decides what is sent
        attack = recording.Recorder(attack, args.record, args.stage)
        console.info(f"recording every frame to {args.record}")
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


def run_eve_decrypt(args: argparse.Namespace) -> None:
    """Later, with a stolen key file: try to read what Eve recorded."""
    console = eve_console(args)
    stage, frames = recording.read_log(args.log)
    console.info(f"read {len(frames)} frames recorded at stage {stage} from {args.log}")
    psk = None if args.psk is None else load_psk(args.psk)  # stolen, any stage
    identity = None
    if args.identity is not None:
        identity = read_identity(args.identity, "--identity", "alice")
    code = recording.steal(stage, frames, console, psk=psk, identity=identity)
    if code != 0:
        sys.exit(code)


def run_spoof(args: argparse.Namespace) -> None:
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    code = arp.main(args.iface, args.target, args.interval, color)
    if code != 0:
        sys.exit(code)


def run_keygen_psk(args: argparse.Namespace) -> None:
    write_new_file(args.out, generate_psk(), args.force)
    say(f"wrote a fresh pre-shared key (k_E || k_M, 64 bytes) to {args.out}")


def key_fp(key: RSAPrivateKey) -> bytes:
    return fingerprint(public_der(key))


def run_keygen_identity(args: argparse.Namespace) -> None:
    if not args.name.isidentifier():
        raise ValueError(f"--name must be a plain name like alice, got {args.name!r}")
    path = args.dir / f"{args.name}.pem"
    key = generate_identity()
    write_new_file(path, identity_pem(key), args.force)
    say(f"wrote {args.name}'s RSA-3072 signing key to {path}")
    say(f"fingerprint: {format_fingerprint(key_fp(key))}")


def run_fingerprint(args: argparse.Namespace) -> None:
    say(format_fingerprint(key_fp(read_identity(args.key, "a key file", "alice"))))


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
        sub.add_argument(
            "--identity", type=Path, help="stage 3: your own signing key (PEM)"
        )
        sub.add_argument(
            "--peer-fingerprint",
            metavar="HEX",
            help="stage 3: the other party's key fingerprint, given out of band",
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
    eve_parser.add_argument(
        "--drop", type=int, metavar="N", help="drop mode: drop alice's N-th frame"
    )
    eve_parser.add_argument(
        "--identity",
        type=Path,
        help="stage 3 mitm: Eve's OWN signing key, to substitute for theirs",
    )
    eve_parser.add_argument(
        "--record",
        type=Path,
        metavar="PATH",
        help="also write every frame seen to PATH (JSON lines), for later",
    )
    eve_parser.add_argument("--no-color", action="store_true")
    eve_parser.set_defaults(run=run_eve)

    steal = roles.add_parser(
        "eve-decrypt", help="later: decrypt a recording with a stolen key file"
    )
    steal.add_argument(
        "--log", type=Path, required=True, help="a recording from eve --record"
    )
    steal.add_argument(
        "--psk", type=Path, help="a stolen copy of the pre-shared key file"
    )
    steal.add_argument(
        "--identity", type=Path, help="a stolen stage 3 signing key (PEM)"
    )
    steal.add_argument("--no-color", action="store_true")
    steal.set_defaults(run=run_eve_decrypt)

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
    ident = kinds.add_parser("identity", help="long-term signing key for stage 3")
    ident.add_argument("--name", required=True, help="alice, bob or eve")
    ident.add_argument("--dir", type=Path, default=Path("keys"))
    ident.add_argument("--force", action="store_true", help="replace an existing file")
    ident.set_defaults(run=run_keygen_identity)

    fp = roles.add_parser("fingerprint", help="print a signing key's fingerprint")
    fp.add_argument("key", type=Path, help="a key file from keygen identity")
    fp.set_defaults(run=run_fingerprint)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (ValueError, NotImplementedError, OSError) as error:
        sys.exit(f"{args.role}: error: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
