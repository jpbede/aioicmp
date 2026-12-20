"""Non-blocking hostname resolution."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Protocol

import aiodns
from aiodns.error import DNSError

from .exceptions import NameLookupError

_FAMILIES = (socket.AF_INET, socket.AF_INET6)


class Resolver(Protocol):
    """Turns a hostname into an IP address without blocking the event loop."""

    async def resolve(
        self, host: str, family: socket.AddressFamily | None = None
    ) -> tuple[str, socket.AddressFamily]:
        """Return ``(ip_address, family)`` for ``host``."""
        ...

    async def close(self) -> None:
        """Release resources held by the resolver."""
        ...


def parse_ip_literal(
    host: str, family: socket.AddressFamily | None = None
) -> tuple[str, socket.AddressFamily] | None:
    """Return ``(host, family)`` if ``host`` is an IP literal, else None.

    IPv6 scope ids (``fe80::1%eth0``) are kept. A scope on anything else is not
    a literal: the socket layer would resolve it with a blocking lookup.
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    ip_family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    if family is not None and family != ip_family:
        msg = f"{host} is not an {family.name} address"
        raise NameLookupError(msg)
    return host, ip_family


def is_mdns_name(host: str) -> bool:
    """Return True if ``host`` is a multicast DNS name (``.local``)."""
    return host.rstrip(".").lower().endswith(".local")


async def _resolve_system(
    host: str, family: socket.AddressFamily | None
) -> tuple[str, socket.AddressFamily]:
    """Resolve ``host`` with the system resolver in the default executor.

    c-ares cannot do multicast DNS, but the system resolver can (mDNSResponder
    on macOS, nss-mdns on Linux).
    """
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            host, None, family=family or socket.AF_UNSPEC, type=socket.SOCK_DGRAM
        )
    except (OSError, UnicodeError) as err:
        msg = f"Cannot resolve {host}: {err}"
        raise NameLookupError(msg) from err

    infos = [info for info in infos if info[0] in _FAMILIES]
    if not infos:
        msg = f"Cannot resolve {host}: no usable address"
        raise NameLookupError(msg)
    infos.sort(key=lambda info: info[0] != socket.AF_INET)
    info_family, _, _, _, (ip, *extra) = infos[0]
    address = str(ip)
    if info_family == socket.AF_INET:
        return address, socket.AF_INET
    if len(extra) == 3 and isinstance(scope_id := extra[2], int) and scope_id:
        # Link-local addresses, common for mDNS, need the scope to be sent to.
        return f"{address}%{scope_id}", socket.AF_INET6
    return address, socket.AF_INET6


class AiodnsResolver:
    """Resolver backed by c-ares via aiodns: no blocking calls.

    ``.local`` names are resolved by the system resolver in the default
    executor, because c-ares cannot do multicast DNS.

    Pass an existing ``aiodns.DNSResolver`` to share it (it will not be closed),
    otherwise one is created on first use and closed with :meth:`close`.
    """

    def __init__(self, resolver: aiodns.DNSResolver | None = None) -> None:
        """Initialize the resolver."""
        self._resolver = resolver
        self._owned = resolver is None

    async def resolve(
        self, host: str, family: socket.AddressFamily | None = None
    ) -> tuple[str, socket.AddressFamily]:
        """Resolve ``host``; IPv4 is preferred when ``family`` is None."""
        if (literal := parse_ip_literal(host, family)) is not None:
            return literal
        if is_mdns_name(host):
            return await _resolve_system(host, family)
        if self._resolver is None:
            self._resolver = aiodns.DNSResolver()
        try:
            result = await self._resolver.getaddrinfo(
                host, family=family or socket.AF_UNSPEC, type=socket.SOCK_DGRAM
            )
        except (DNSError, UnicodeError) as err:
            # UnicodeError: the name cannot be IDNA encoded.
            msg = f"Cannot resolve {host}: {err}"
            raise NameLookupError(msg) from err

        nodes = [node for node in result.nodes if node.family in _FAMILIES]
        if not nodes:
            msg = f"Cannot resolve {host}: no usable address"
            raise NameLookupError(msg)
        nodes.sort(key=lambda node: node.family != socket.AF_INET)
        node = nodes[0]
        address = node.addr[0]
        if isinstance(address, bytes):
            address = address.decode()
        family = socket.AF_INET if node.family == socket.AF_INET else socket.AF_INET6
        return address, family

    async def close(self) -> None:
        """Close the resolver if it was created by us."""
        if self._owned and self._resolver is not None:
            await self._resolver.close()
            self._resolver = None
