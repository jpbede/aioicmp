"""Tests for packet building and parsing."""

from __future__ import annotations

import socket

from aioicmp.models import ReplyKind
from aioicmp.packet import build_echo_request, checksum, parse

from .conftest import icmp, ipv4_header, ipv6_header

PAYLOAD = b"tokentok" + bytes(48)


def test_checksum_vectors() -> None:
    assert checksum(b"") == 0xFFFF
    # RFC 1071 example data
    assert checksum(bytes([0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7])) == 0x220D
    # odd length is padded
    assert checksum(b"\x01") == checksum(b"\x01\x00")


def test_ipv4_request_checksum_validates() -> None:
    packet = build_echo_request(socket.AF_INET, 0x1234, 7, PAYLOAD)
    assert packet[0] == 8
    assert checksum(packet) == 0


def test_ipv6_request_leaves_checksum_to_kernel() -> None:
    packet = build_echo_request(socket.AF_INET6, 0x1234, 7, PAYLOAD)
    assert packet[0] == 128
    assert packet[2:4] == b"\x00\x00"


def test_parse_ipv4_reply_without_ip_header() -> None:
    msg = parse(icmp(0, 5, 6, PAYLOAD), socket.AF_INET)
    assert msg is not None
    assert (msg.kind, msg.identifier, msg.sequence, msg.payload) == (
        ReplyKind.ECHO_REPLY,
        5,
        6,
        PAYLOAD,
    )


def test_parse_ipv4_reply_with_ip_header() -> None:
    msg = parse(ipv4_header() + icmp(0, 5, 6, PAYLOAD), socket.AF_INET)
    assert msg is not None
    assert msg.sequence == 6
    assert msg.payload == PAYLOAD


def test_parse_ipv6_reply() -> None:
    msg = parse(icmp(129, 5, 6, PAYLOAD), socket.AF_INET6)
    assert msg is not None
    assert msg.kind is ReplyKind.ECHO_REPLY


def test_parse_ignores_requests_and_garbage() -> None:
    assert parse(icmp(8, 1, 1, PAYLOAD), socket.AF_INET) is None
    assert parse(icmp(128, 1, 1, PAYLOAD), socket.AF_INET6) is None
    assert parse(icmp(135, 1, 1, PAYLOAD), socket.AF_INET6) is None  # NDP
    assert parse(b"\x00\x00", socket.AF_INET) is None
    assert parse(b"\x4f", socket.AF_INET) is None  # truncated IP header
    assert parse(b"", socket.AF_INET6) is None


def test_parse_ipv4_destination_unreachable() -> None:
    original = ipv4_header() + icmp(8, 5, 9, PAYLOAD[:8])
    data = ipv4_header("198.51.100.1") + icmp(3, 0, 0, original, code=1)
    msg = parse(data, socket.AF_INET)
    assert msg is not None
    assert msg.kind is ReplyKind.DESTINATION_UNREACHABLE
    assert (msg.identifier, msg.sequence, msg.payload) == (5, 9, PAYLOAD[:8])


def test_parse_ipv6_time_exceeded() -> None:
    original = ipv6_header() + icmp(128, 5, 9, PAYLOAD)
    msg = parse(icmp(3, 0, 0, original), socket.AF_INET6)
    assert msg is not None
    assert msg.kind is ReplyKind.TIME_EXCEEDED
    assert msg.sequence == 9


def test_parse_error_with_foreign_inner_packet_is_ignored() -> None:
    # Embedded packet is not an echo request (e.g. UDP traffic of someone else)
    original = ipv4_header() + icmp(0, 5, 9, PAYLOAD[:8])
    assert parse(icmp(3, 0, 0, original), socket.AF_INET) is None
    # Truncated / bogus embedded headers
    assert parse(icmp(3, 0, 0, b"\x00" * 4), socket.AF_INET) is None
    assert parse(icmp(3, 0, 0, ipv4_header()[:10]), socket.AF_INET) is None
    assert parse(icmp(3, 0, 0, ipv4_header()), socket.AF_INET) is None
    assert parse(icmp(1, 0, 0, b"\x00" * 40), socket.AF_INET6) is None
