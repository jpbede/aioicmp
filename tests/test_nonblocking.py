"""Regression tests: nothing in aioicmp may block the event loop.

Uses real ICMP over loopback with real DNS (c-ares) while blockbuster raises
on any blocking call, synchronous getaddrinfo is booby-trapped and the loop
runs in debug mode reporting slow callbacks.
"""

from __future__ import annotations

import asyncio
import logging
import socket

from blockbuster import blockbuster_ctx
import pytest
import pytest_asyncio

import aioicmp
from aioicmp import SocketPermissionError

pytestmark = pytest.mark.network


@pytest_asyncio.fixture
async def no_blocking(monkeypatch, caplog):
    def forbidden(*_args, **_kwargs):
        msg = "synchronous DNS resolution inside the event loop"
        raise AssertionError(msg)

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "gethostbyname", forbidden)
    monkeypatch.setattr(socket, "gethostbyname_ex", forbidden)
    loop = asyncio.get_running_loop()
    loop.set_debug(True)
    loop.slow_callback_duration = 0.05
    caplog.set_level(logging.WARNING, logger="asyncio")
    with blockbuster_ctx("aioicmp"):
        yield
    loop.set_debug(False)
    slow = [r.getMessage() for r in caplog.records if "took" in r.getMessage()]
    assert not slow, slow


async def _ping_or_skip(coro):
    try:
        return await coro
    except SocketPermissionError as err:
        pytest.skip(f"ICMP sockets not permitted here: {err}")


async def test_ping_hostname_does_not_block(no_blocking) -> None:
    host = await _ping_or_skip(aioicmp.ping("localhost", count=2, interval=0.05))
    assert host.is_alive


async def test_multiping_does_not_block(no_blocking) -> None:
    hosts = await _ping_or_skip(
        aioicmp.multiping(
            ["localhost", "127.0.0.1", "nope.invalid"], count=2, interval=0.05
        )
    )
    assert [h.is_alive for h in hosts] == [True, True, False]
