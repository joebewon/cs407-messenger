"""Unit tests for the ARP frame builder and parser (no root needed)."""

import socket
import struct

import pytest

from finalproject_messenger import arp

EVE = arp.mac_to_bytes("02:00:00:00:00:03")
ALICE = arp.mac_to_bytes("02:00:00:00:00:01")


def test_mac_round_trip():
    assert arp.mac_to_str(EVE) == "02:00:00:00:00:03"
    assert arp.mac_to_bytes("02:00:00:00:00:03") == EVE


def test_build_arp_payload_exact_bytes():
    # A reply: sender 10.0.0.2 at Eve's MAC, target 10.0.0.1 at Alice's MAC.
    payload = arp.build_arp_payload(arp.ARP_REPLY, EVE, "10.0.0.2", ALICE, "10.0.0.1")
    expected = (
        b"\x00\x01"  # htype: Ethernet
        b"\x08\x00"  # ptype: IPv4
        b"\x06"  # hlen
        b"\x04"  # plen
        b"\x00\x02"  # oper: reply
        + EVE  # sender MAC
        + bytes([10, 0, 0, 2])  # sender IP
        + ALICE  # target MAC
        + bytes([10, 0, 0, 1])  # target IP
    )
    assert payload == expected
    assert len(payload) == arp.ARP_PAYLOAD_LEN


def test_build_arp_frame_prepends_ethernet_header():
    frame = arp.build_arp_frame(
        ALICE, EVE, arp.ARP_REPLY, EVE, "10.0.0.2", ALICE, "10.0.0.1"
    )
    assert frame[0:6] == ALICE  # eth dst
    assert frame[6:12] == EVE  # eth src
    assert frame[12:14] == b"\x08\x06"  # ethertype ARP
    assert len(frame) == arp.ARP_FRAME_LEN
    assert frame[arp.ETH_HEADER_LEN :] == arp.build_arp_payload(
        arp.ARP_REPLY, EVE, "10.0.0.2", ALICE, "10.0.0.1"
    )


def test_parse_arp_round_trips_the_builder():
    frame = arp.build_arp_frame(
        ALICE, EVE, arp.ARP_REQUEST, EVE, "10.0.0.2", arp.ZERO_MAC, "10.0.0.1"
    )
    op, sender_mac, sender_ip, target_mac, target_ip = arp.parse_arp(frame)
    assert op == arp.ARP_REQUEST
    assert sender_mac == EVE
    assert sender_ip == "10.0.0.2"
    assert target_mac == arp.ZERO_MAC
    assert target_ip == "10.0.0.1"


def test_parse_arp_rejects_non_arp():
    frame = ALICE + EVE + b"\x08\x00" + bytes(28)  # ethertype IPv4, not ARP
    with pytest.raises(ValueError, match="not an ARP frame"):
        arp.parse_arp(frame)


def test_parse_arp_rejects_short_frame():
    with pytest.raises(ValueError, match="too short"):
        arp.parse_arp(b"\x00" * 10)


def test_spoof_requires_two_targets():
    with pytest.raises(arp.SpooferError, match="exactly two"):
        arp.spoof("eth0", ["10.0.0.1"], 1.0, lambda _: None, color=False)


def test_build_matches_manual_struct_pack():
    # Cross-check against a one-shot struct.pack of the whole payload.
    manual = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        arp.ARP_REPLY,
        EVE,
        socket.inet_aton("10.0.0.2"),
        ALICE,
        socket.inet_aton("10.0.0.1"),
    )
    assert (
        arp.build_arp_payload(arp.ARP_REPLY, EVE, "10.0.0.2", ALICE, "10.0.0.1")
        == manual
    )
