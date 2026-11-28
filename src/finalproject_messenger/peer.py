"""The chat loop shared by Alice and Bob.

The loop only moves text between the user and a Channel. It knows nothing about
how a stage protects the text, so every stage reuses it unchanged.
"""

import socket
import threading
from collections.abc import Callable, Iterable

from finalproject_messenger.channel import Channel, Reject
from finalproject_messenger.framing import FramingError, recv_frame, send_frame
from finalproject_messenger.handshake import HandshakeError

Output = Callable[[str], None]


def listen(address: tuple[str, int]) -> socket.socket:
    """Return a TCP socket listening on ``address`` for one connection."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Allow restarting right away on the same port between demo runs.
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(address)
    listener.listen(1)
    return listener


def run_session(
    sock: socket.socket,
    channel: Channel,
    lines: Iterable[str],
    output: Output,
    peer_name: str,
    on_message: Output | None = None,
) -> None:
    """Chat over the connected ``sock`` until the peer closes the connection.

    Runs the channel handshake, then sends each of ``lines`` as one message
    from a background thread while this thread receives and passes everything
    it shows to ``output``. When ``lines`` runs out, the write side of the
    socket is shut down, but receiving goes on until the peer closes.

    Receiving is the thread that decides when the session ends, so a peer that
    hangs up ends the session even while the sender waits for more input.

    Each accepted message is shown, then passed to ``on_message`` if given
    (Bob's payment service). Rejected frames never reach it.

    If the handshake fails, nothing is sent or shown: the session ends at once
    and the caller closes the connection.
    """
    try:
        channel.handshake(sock)
    except (HandshakeError, OSError) as error:
        output(f"[handshake failed: {error}; closing the connection]")
        return
    sender = threading.Thread(
        target=_send_lines, args=(sock, channel, lines, output), daemon=True
    )
    sender.start()
    _receive_until_closed(sock, channel, output, peer_name, on_message)


def _send_lines(
    sock: socket.socket, channel: Channel, lines: Iterable[str], output: Output
) -> None:
    """Send each line as one frame, then half-close the connection."""
    try:
        for line in lines:
            text = line.rstrip("\r\n")
            try:
                send_frame(sock, channel.seal(text.encode("utf-8")))
            except ValueError as error:  # too long, or not encodable as UTF-8
                output(f"[not sent: {error}]")
        output("[end of input: no more messages will be sent]")
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        output("[could not send: the connection is closed]")


def _receive_until_closed(
    sock: socket.socket,
    channel: Channel,
    output: Output,
    peer_name: str,
    on_message: Output | None,
) -> None:
    """Display incoming messages until the peer closes or the stream breaks."""
    while True:
        try:
            body = recv_frame(sock)
        except FramingError as error:
            output(f"[protocol error from {peer_name}: {error}; closing]")
            return
        except OSError as error:
            output(f"[connection to {peer_name} lost: {error}]")
            return

        if body is None:
            output(f"[{peer_name} closed the connection]")
            return

        try:
            plaintext = channel.open(body)
        except Reject as reject:
            # Per the spec: drop the frame, report locally, send nothing back.
            output(f"[warning: rejected a frame from {peer_name}: {reject.reason}]")
            continue
        text = plaintext.decode("utf-8")
        output(f"{peer_name}> {text}")
        if on_message is not None:
            on_message(text)
