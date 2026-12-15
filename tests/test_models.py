"""Tests for result models."""

from __future__ import annotations

import pytest

from aioicmp import EchoReply, Host, ReplyKind


def test_host_statistics() -> None:
    host = Host("192.0.2.1", rtts=(10.0, 20.0, 15.0), packets_sent=4)
    assert host.packets_received == 3
    assert host.packet_loss == pytest.approx(0.25)
    assert host.is_alive
    assert host.min_rtt == 10.0
    assert host.max_rtt == 20.0
    assert host.avg_rtt == pytest.approx(15.0)
    assert host.jitter == pytest.approx(7.5)


def test_host_without_replies() -> None:
    host = Host("192.0.2.1", packets_sent=2)
    assert not host.is_alive
    assert host.packet_loss == 1.0
    assert (host.min_rtt, host.max_rtt, host.avg_rtt, host.jitter) == (0, 0, 0, 0)
    assert Host("x").packet_loss == 1.0


def test_echo_reply_success() -> None:
    assert EchoReply("a", 1, 1.0).is_success
    assert not EchoReply("a", 1, 1.0, ReplyKind.TIME_EXCEEDED).is_success
