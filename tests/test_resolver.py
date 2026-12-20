"""Tests for hostname resolution."""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace

from aiodns.error import DNSError
import pytest

from aioicmp import AiodnsResolver, NameLookupError
from aioicmp.resolver import is_mdns_name, parse_ip_literal


class FakeDNS:
    def __init__(self, nodes=None, error: Exception | None = None) -> None:
        self.nodes = nodes or []
        self.error = error
        self.calls: list[tuple[str, int]] = []
        self.closed = False

    async def getaddrinfo(self, host, family=0, type=0):  # noqa: A002
        self.calls.append((host, family))
        if self.error:
            raise self.error
        return SimpleNamespace(nodes=self.nodes)

    async def close(self) -> None:
        self.closed = True


def node(family, addr):
    return SimpleNamespace(family=family, addr=addr)


def test_parse_ip_literal() -> None:
    assert parse_ip_literal("192.0.2.1") == ("192.0.2.1", socket.AF_INET)
    assert parse_ip_literal("fe80::1%eth0") == ("fe80::1%eth0", socket.AF_INET6)
    assert parse_ip_literal("example.com") is None
    # a scope is only valid on IPv6; anything else would be resolved by the OS
    assert parse_ip_literal("192.0.2.1%eth0") is None
    assert parse_ip_literal("fe80::1%") is None
    with pytest.raises(NameLookupError):
        parse_ip_literal("::1", socket.AF_INET)


async def test_literal_never_hits_dns() -> None:
    dns = FakeDNS()
    resolver = AiodnsResolver(dns)  # type: ignore[arg-type]
    assert await resolver.resolve("::1") == ("::1", socket.AF_INET6)
    assert dns.calls == []


async def test_prefers_ipv4_and_decodes_bytes() -> None:
    dns = FakeDNS(
        [
            node(socket.AF_INET6, (b"2001:db8::1", 0, 0, 0)),
            node(socket.AF_INET, (b"192.0.2.1", 0)),
        ]
    )
    resolver = AiodnsResolver(dns)  # type: ignore[arg-type]
    assert await resolver.resolve("example.com") == ("192.0.2.1", socket.AF_INET)
    assert dns.calls == [("example.com", socket.AF_UNSPEC)]


async def test_family_and_str_addresses() -> None:
    dns = FakeDNS([node(socket.AF_INET6, ("2001:db8::1", 0, 0, 0))])
    resolver = AiodnsResolver(dns)  # type: ignore[arg-type]
    assert await resolver.resolve("example.com", socket.AF_INET6) == (
        "2001:db8::1",
        socket.AF_INET6,
    )
    assert dns.calls == [("example.com", socket.AF_INET6)]


async def test_lookup_errors() -> None:
    resolver = AiodnsResolver(FakeDNS(error=DNSError(4, "not found")))  # type: ignore[arg-type]
    with pytest.raises(NameLookupError, match="not found"):
        await resolver.resolve("nope.invalid")
    resolver = AiodnsResolver(FakeDNS(error=UnicodeError("label empty")))  # type: ignore[arg-type]
    with pytest.raises(NameLookupError, match="label empty"):
        await resolver.resolve("b\u00fccher..example")
    resolver = AiodnsResolver(FakeDNS([]))  # type: ignore[arg-type]
    with pytest.raises(NameLookupError, match="no usable"):
        await resolver.resolve("empty.example")


async def test_shared_resolver_is_not_closed() -> None:
    dns = FakeDNS()
    dns.nodes = [node(socket.AF_INET, (b"192.0.2.1", 0))]
    resolver = AiodnsResolver(dns)  # type: ignore[arg-type]
    await resolver.close()
    assert not dns.closed
    # still usable, and still the shared resolver
    assert await resolver.resolve("example.com") == ("192.0.2.1", socket.AF_INET)
    assert dns.calls == [("example.com", socket.AF_UNSPEC)]


async def test_owned_resolver_is_created_lazily_and_closed(monkeypatch) -> None:
    dns = FakeDNS([node(socket.AF_INET, (b"192.0.2.1", 0))])
    monkeypatch.setattr("aioicmp.resolver.aiodns.DNSResolver", lambda: dns)
    resolver = AiodnsResolver()
    await resolver.close()  # nothing created yet
    assert await resolver.resolve("example.com") == ("192.0.2.1", socket.AF_INET)
    await resolver.close()
    assert dns.closed


def test_is_mdns_name() -> None:
    assert is_mdns_name("printer.local")
    assert is_mdns_name("Printer.LOCAL.")
    assert not is_mdns_name("printer.lan")
    assert not is_mdns_name("local")
    assert not is_mdns_name("example.localhost")


def addrinfo(family, sockaddr):
    return (family, socket.SOCK_DGRAM, 17, "", sockaddr)


@pytest.fixture
def system_dns(monkeypatch):
    """Replace the loop's getaddrinfo and record its calls."""
    calls: list[tuple[str, int]] = []
    result: dict[str, object] = {"infos": []}

    async def getaddrinfo(_loop, host, port, *, family=0, type=0, **_kwargs):  # noqa: A002
        calls.append((host, family))
        if isinstance(result["infos"], Exception):
            raise result["infos"]
        return result["infos"]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", getaddrinfo)
    return SimpleNamespace(calls=calls, result=result)


@pytest.mark.parametrize(
    ("infos", "family", "expected"),
    [
        pytest.param(
            [
                addrinfo(socket.AF_INET6, ("fe80::1", 0, 0, 4)),
                addrinfo(socket.AF_INET, ("192.168.1.20", 0)),
            ],
            None,
            ("192.168.1.20", socket.AF_INET),
            id="prefers_ipv4",
        ),
        pytest.param(
            [addrinfo(socket.AF_INET6, ("fe80::1", 0, 0, 4))],
            socket.AF_INET6,
            ("fe80::1%4", socket.AF_INET6),
            id="link_local_keeps_scope",
        ),
        pytest.param(
            [addrinfo(socket.AF_INET6, ("2001:db8::1", 0, 0, 0))],
            None,
            ("2001:db8::1", socket.AF_INET6),
            id="global_ipv6",
        ),
    ],
)
async def test_mdns_uses_system_resolver(system_dns, infos, family, expected) -> None:
    dns = FakeDNS()
    system_dns.result["infos"] = infos
    resolver = AiodnsResolver(dns)  # type: ignore[arg-type]
    assert await resolver.resolve("printer.local", family) == expected
    assert system_dns.calls == [("printer.local", family or socket.AF_UNSPEC)]
    assert dns.calls == []


async def test_unicast_names_skip_system_resolver(system_dns) -> None:
    dns = FakeDNS([node(socket.AF_INET, (b"192.0.2.1", 0))])
    resolver = AiodnsResolver(dns)  # type: ignore[arg-type]
    assert await resolver.resolve("printer.lan") == ("192.0.2.1", socket.AF_INET)
    assert system_dns.calls == []


@pytest.mark.parametrize(
    ("infos", "match"),
    [
        pytest.param(
            socket.gaierror(socket.EAI_NONAME, "not known"), "not known", id="error"
        ),
        pytest.param([], "no usable", id="empty"),
    ],
)
async def test_mdns_lookup_errors(system_dns, infos, match) -> None:
    system_dns.result["infos"] = infos
    resolver = AiodnsResolver(FakeDNS())  # type: ignore[arg-type]
    with pytest.raises(NameLookupError, match=match):
        await resolver.resolve("printer.local")
