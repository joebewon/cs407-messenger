"""Bob's payment service: the application that runs on top of the channel.

Every message Bob accepts is offered to the service. The command format is
public (Kerckhoffs' principle: Eve knows it too):

    pay <payee> <amount> <currency>

lowercase ``pay``, payee ``[a-z]+``, amount a positive decimal integer,
currency ``[a-z]{3}``, separated by single spaces. A line that does not start
with the word ``pay`` is ordinary chat and the service ignores it.

The service trusts the channel completely: whatever the channel hands it, it
executes. That is why every attack on the channel is now an attack on Bob's money.
"""

import re
from collections.abc import Callable
from typing import NamedTuple

PAYEE = re.compile(r"[a-z]+")
AMOUNT = re.compile(r"[0-9]+")
CURRENCY = re.compile(r"[a-z]{3}")


class Pay(NamedTuple):
    payee: str
    amount: int
    currency: str

    def __str__(self) -> str:
        return f"pay {self.payee} {self.amount} {self.currency}"


class MalformedCommand(ValueError):
    """A line that starts with ``pay`` but is not a valid payment order."""


def parse_command(line: str) -> Pay | None:
    """Return the payment order in ``line``, or None if it is just chat.

    Raises MalformedCommand for a ``pay`` line that breaks the format.
    """
    words = line.split(" ")
    if words[0] != "pay":
        return None
    if len(words) != 4:
        raise MalformedCommand("expected 'pay <payee> <amount> <currency>'")
    _, payee, amount, currency = words
    if not PAYEE.fullmatch(payee):
        raise MalformedCommand(f"payee {payee!r} is not lowercase letters")
    if not AMOUNT.fullmatch(amount) or int(amount) == 0:
        raise MalformedCommand(f"amount {amount!r} is not a positive integer")
    if not CURRENCY.fullmatch(currency):
        raise MalformedCommand(f"currency {currency!r} is not three lowercase letters")
    return Pay(payee, int(amount), currency)


class Ledger:
    """Total paid so far, per payee and currency."""

    def __init__(self) -> None:
        self.totals: dict[tuple[str, str], int] = {}

    def record(self, order: Pay) -> None:
        key = (order.payee, order.currency)
        self.totals[key] = self.totals.get(key, 0) + order.amount

    def __str__(self) -> str:
        return ", ".join(
            f"{payee} {total} {currency}"
            for (payee, currency), total in self.totals.items()
        )


class PaymentService:
    """Interpret each accepted message; execute payment orders, report the ledger."""

    def __init__(self, output: Callable[[str], None]) -> None:
        self.output = output
        self.ledger = Ledger()

    def handle(self, text: str) -> None:
        try:
            order = parse_command(text)
        except MalformedCommand as error:
            self.output(f"bob: rejected malformed command: {text!r} ({error})")
            return
        if order is None:
            return  # chat, already shown by the chat loop
        self.output(f"bob: executing: {order}")
        self.ledger.record(order)
        self.output(f"bob: ledger: {self.ledger}")
