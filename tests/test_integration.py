"""Real ICMP over loopback."""

from __future__ import annotations

import os
import socket

import pytest

from aioicmp import Pinger, SocketPermissionError, SocketUnavailableError

pytestmark = pytest.mark.network


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
@pytest.mark.parametrize(
    "privileged",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(
                hasattr(os, "geteuid") and os.geteuid() != 0, reason="needs root"
            ),
        ),
    ],
)
async def test_loopback(address: str, privileged: bool) -> None:
    try:
        async with Pinger(privileged=privileged) as pinger:
            host = await pinger.ping(address, count=3, interval=0.05, timeout=1)
            assert pinger._sockets[host_family(address)].raw is privileged
    except (SocketPermissionError, SocketUnavailableError) as err:
        pytest.skip(str(err))
    assert host.packets_received == 3
    assert 0 <= host.min_rtt <= host.avg_rtt <= host.max_rtt


def host_family(address: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ":" in address else socket.AF_INET


async def test_concurrent_pingers_do_not_steal_replies() -> None:
    try:
        async with Pinger() as a, Pinger() as b:
            hosts = await a.multiping(["127.0.0.1"] * 20, count=3, interval=0.01)
            hosts += await b.multiping(["127.0.0.1"] * 20, count=3, interval=0.01)
    except SocketPermissionError as err:
        pytest.skip(str(err))
    assert all(h.packets_received == 3 for h in hosts)
