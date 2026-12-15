"""Tests for the Pinger API with an emulated network."""

from __future__ import annotations

import errno
import socket

import pytest

import aioicmp
from aioicmp import AioIcmpError, NameLookupError, Pinger, ReplyKind, SendError
from aioicmp.transport import IcmpSocket

from .conftest import FakeSocket, icmp


class EchoingSocket(FakeSocket):
    """Answers every echo request except for addresses in ``drop``."""

    def __init__(self, family: socket.AddressFamily, drop: set[str]) -> None:
        super().__init__()
        self.family = family
        self.drop = drop

    def sendto(self, data: bytes, address: tuple[str, int]) -> int:
        super().sendto(data, address)
        if address[0] not in self.drop:
            reply_type = 129 if self.family == socket.AF_INET6 else 0
            self.deliver(
                icmp(reply_type, 1, int.from_bytes(data[6:8], "big"), data[8:]),
                address[0],
            )
        return len(data)


class StaticResolver:
    def __init__(self, table: dict[str, tuple[str, socket.AddressFamily]]) -> None:
        self.table = table
        self.closed = False

    async def resolve(self, host, family=None):
        if (lit := aioicmp.resolver.parse_ip_literal(host, family)) is not None:
            return lit
        if host not in self.table:
            raise NameLookupError(host)
        return self.table[host]

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def network(monkeypatch):
    state = {"drop": set(), "opened": []}

    def fake_open(family, *, privileged=None, source=None):
        state["opened"].append((family, privileged, source))
        return IcmpSocket(family, EchoingSocket(family, state["drop"]), raw=False)

    monkeypatch.setattr("aioicmp.pinger.IcmpSocket.open", fake_open)
    return state


RESOLVER = StaticResolver({"router.lan": ("192.0.2.1", socket.AF_INET)})


async def test_ping_counts_replies(network) -> None:
    network["drop"].add("192.0.2.9")
    async with Pinger(resolver=RESOLVER) as pinger:
        alive = await pinger.ping("router.lan", count=3, interval=0.01)
        dead = await pinger.ping("192.0.2.9", count=2, interval=0.01, timeout=0.05)
    assert alive.address == "192.0.2.1"
    assert alive.packets_sent == 3
    assert alive.packets_received == 3
    assert alive.is_alive
    assert not dead.is_alive
    assert dead.packet_loss == 1.0
    # one socket reused for every ping
    assert len(network["opened"]) == 1


async def test_echo_and_ipv6(network) -> None:
    async with Pinger(
        resolver=RESOLVER, privileged=False, source="2001:db8::5"
    ) as pinger:
        reply = await pinger.echo("2001:db8::1")
        await pinger.echo("192.0.2.1")
    assert reply is not None
    assert reply.kind is ReplyKind.ECHO_REPLY
    assert network["opened"] == [
        (socket.AF_INET6, False, "2001:db8::5"),
        (socket.AF_INET, False, None),
    ]


def test_source_must_be_ip_literal() -> None:
    with pytest.raises(ValueError, match="IP address literal"):
        Pinger(resolver=RESOLVER, source="myhost.lan")


async def test_multiping_keeps_order_and_reports_unresolvable(network) -> None:
    network["drop"].add("192.0.2.3")
    async with Pinger(resolver=RESOLVER) as pinger:
        hosts = await pinger.multiping(
            ["router.lan", "unknown.lan", "192.0.2.3", "::1"],
            count=2,
            interval=0.01,
            timeout=0.05,
            concurrency=2,
        )
    assert [h.address for h in hosts] == [
        "192.0.2.1",
        "unknown.lan",
        "192.0.2.3",
        "::1",
    ]
    assert [h.is_alive for h in hosts] == [True, False, False, True]
    assert hosts[1].packets_sent == 0


async def test_multiping_reports_unsendable_host(network, monkeypatch) -> None:
    echoing_sendto = EchoingSocket.sendto

    def sendto(self, data: bytes, address: tuple[str, int]) -> int:
        if address[0] == "192.0.2.66":
            raise OSError(errno.EHOSTUNREACH, "no route to host")
        return echoing_sendto(self, data, address)

    monkeypatch.setattr(EchoingSocket, "sendto", sendto)
    async with Pinger(resolver=RESOLVER) as pinger:
        hosts = await pinger.multiping(
            ["192.0.2.1", "192.0.2.66"], count=2, interval=0.01
        )
        with pytest.raises(SendError, match="no route"):
            await pinger.ping("192.0.2.66", count=1)
    assert [h.address for h in hosts] == ["192.0.2.1", "192.0.2.66"]
    assert [h.is_alive for h in hosts] == [True, False]
    assert hosts[1].packets_sent == 2
    assert hosts[1].packet_loss == 1.0


async def test_multiping_rejects_zero_concurrency(network) -> None:
    async with Pinger(resolver=RESOLVER) as pinger:
        with pytest.raises(ValueError, match="concurrency"):
            await pinger.multiping(["192.0.2.1"], concurrency=0)


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [({"count": 0}, "count"), ({"count": -1}, "count"), ({"timeout": 0}, "timeout")],
)
async def test_invalid_arguments_are_rejected(network, kwargs, match) -> None:
    async with Pinger(resolver=StaticResolver({})) as pinger:
        with pytest.raises(ValueError, match=match):
            await pinger.ping("192.0.2.1", **kwargs)
        with pytest.raises(ValueError, match=match):
            await pinger.multiping(["192.0.2.1"], **kwargs)
    assert not network["opened"]


async def test_closed_pinger(network) -> None:
    pinger = Pinger(resolver=RESOLVER)
    await pinger.close()
    await pinger.close()
    with pytest.raises(AioIcmpError, match="closed"):
        await pinger.echo("192.0.2.1")


async def test_owned_resolver_closed(network, monkeypatch) -> None:
    resolver = StaticResolver({})
    monkeypatch.setattr("aioicmp.pinger.AiodnsResolver", lambda: resolver)
    async with Pinger():
        pass
    assert resolver.closed
    shared = StaticResolver({})
    async with Pinger(resolver=shared):
        pass
    assert not shared.closed


async def test_module_level_helpers(network) -> None:
    host = await aioicmp.ping("192.0.2.1", count=2, interval=0.01, resolver=RESOLVER)
    assert host.packets_received == 2
    hosts = await aioicmp.multiping(["192.0.2.1", "::1"], count=1, resolver=RESOLVER)
    assert all(h.is_alive for h in hosts)
