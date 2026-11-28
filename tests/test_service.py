"""Bob's payment service: the command parser and the ledger."""

import pytest

from finalproject_messenger.service import (
    Ledger,
    MalformedCommand,
    Pay,
    PaymentService,
    parse_command,
)


def test_parse_accepts_the_published_format():
    assert parse_command("pay bob 100 usd") == Pay("bob", 100, "usd")
    assert parse_command("pay eve 900 usd") == Pay("eve", 900, "usd")
    assert str(Pay("bob", 100, "usd")) == "pay bob 100 usd"


@pytest.mark.parametrize("line", ["hello alice", "", "payday", "Pay bob 100 usd"])
def test_parse_leaves_chat_alone(line):
    assert parse_command(line) is None


@pytest.mark.parametrize(
    "line",
    [
        "pay",
        "pay bob 100",
        "pay bob 100 usd now",
        "pay  bob 100 usd",  # double space
        "pay bob 0 usd",
        "pay bob -5 usd",
        "pay bob 1.5 usd",
        "pay bob 1oo usd",
        "pay Bob 100 usd",
        "pay bob 100 us",
        "pay bob 100 USD",
        "pay b0b 100 usd",
    ],
)
def test_parse_rejects_malformed_orders(line):
    with pytest.raises(MalformedCommand):
        parse_command(line)


def test_ledger_totals_per_payee_and_currency():
    ledger = Ledger()
    for order in [
        Pay("bob", 100, "usd"),
        Pay("eve", 900, "usd"),
        Pay("bob", 100, "usd"),
        Pay("bob", 7, "eur"),
    ]:
        ledger.record(order)
    assert ledger.totals == {
        ("bob", "usd"): 200,
        ("eve", "usd"): 900,
        ("bob", "eur"): 7,
    }
    assert str(ledger) == "bob 200 usd, eve 900 usd, bob 7 eur"


def test_service_executes_orders_and_ignores_chat():
    output: list[str] = []
    service = PaymentService(output.append)
    service.handle("hello")
    service.handle("pay bob 100 usd")
    service.handle("pay bob 100 usd")
    service.handle("pay bob lots usd")
    assert output == [
        "bob: executing: pay bob 100 usd",
        "bob: ledger: bob 100 usd",
        "bob: executing: pay bob 100 usd",
        "bob: ledger: bob 200 usd",
        (
            "bob: rejected malformed command: 'pay bob lots usd' "
            "(amount 'lots' is not a positive integer)"
        ),
    ]
