"""High level ping API."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Self

from .exceptions import AioIcmpError, SendError
from .models import EchoReply, Host
from .resolver import AiodnsResolver, Resolver, parse_ip_literal
from .transport import IcmpSocket

if TYPE_CHECKING:
    from collections.abc import Iterable
    import socket
    from types import TracebackType

DEFAULT_PAYLOAD_SIZE = 56


def _validate(count: int, timeout: float) -> None:
    if count < 1:
        msg = "count must be at least 1"
        raise ValueError(msg)
    if timeout <= 0:
        msg = "timeout must be greater than 0"
        raise ValueError(msg)


class Pinger:
    """Pings many hosts over one shared ICMP socket per address family.

    Use as an async context manager::

        async with Pinger() as pinger:
            host = await pinger.ping("example.com")
    """

    def __init__(
        self,
        *,
        privileged: bool | None = None,
        resolver: Resolver | None = None,
        source: str | None = None,
    ) -> None:
        """Initialize the pinger.

        :param privileged: ``None`` tries an unprivileged datagram socket first
            and falls back to a raw socket; ``False``/``True`` force one.
        :param resolver: resolver for hostnames, defaults to aiodns (c-ares).
        :param source: source address to bind to; only applies to its family.
        """
        self._privileged = privileged
        self._resolver: Resolver = resolver or AiodnsResolver()
        self._owns_resolver = resolver is None
        self._source: tuple[str, socket.AddressFamily] | None = None
        if source is not None:
            # Binding a hostname would make bind() call getaddrinfo, which
            # blocks the event loop, so only IP literals are accepted.
            self._source = parse_ip_literal(source)
            if self._source is None:
                msg = f"source must be an IP address literal: {source}"
                raise ValueError(msg)
        self._sockets: dict[socket.AddressFamily, IcmpSocket] = {}
        self._closed = False

    async def __aenter__(self) -> Self:
        """Enter the context manager."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the pinger."""
        await self.close()

    def _socket(self, family: socket.AddressFamily) -> IcmpSocket:
        if self._closed:
            msg = "Pinger is closed"
            raise AioIcmpError(msg)
        if (sock := self._sockets.get(family)) is None:
            source = None
            if self._source is not None and self._source[1] == family:
                source = self._source[0]
            sock = IcmpSocket.open(family, privileged=self._privileged, source=source)
            self._sockets[family] = sock
        return sock

    async def resolve(
        self, address: str, family: socket.AddressFamily | None = None
    ) -> tuple[str, socket.AddressFamily]:
        """Resolve ``address`` to ``(ip, family)`` without blocking."""
        return await self._resolver.resolve(address, family)

    async def echo(
        self,
        address: str,
        *,
        timeout: float = 2.0,
        payload_size: int = DEFAULT_PAYLOAD_SIZE,
        family: socket.AddressFamily | None = None,
    ) -> EchoReply | None:
        """Send a single echo request; return None on timeout."""
        ip, ip_family = await self.resolve(address, family)
        return await self._socket(ip_family).echo(
            ip, timeout=timeout, payload_size=payload_size
        )

    async def ping(
        self,
        address: str,
        *,
        count: int = 4,
        interval: float = 1.0,
        timeout: float = 2.0,
        payload_size: int = DEFAULT_PAYLOAD_SIZE,
        family: socket.AddressFamily | None = None,
    ) -> Host:
        """Ping ``address`` ``count`` times, ``interval`` seconds apart."""
        _validate(count, timeout)
        ip, ip_family = await self.resolve(address, family)
        sock = self._socket(ip_family)
        loop = asyncio.get_running_loop()
        rtts: list[float] = []
        for i in range(count):
            started = loop.time()
            reply = await sock.echo(ip, timeout=timeout, payload_size=payload_size)
            if reply is not None and reply.is_success:
                rtts.append(reply.rtt)
            if i < count - 1:
                await asyncio.sleep(max(0.0, interval - (loop.time() - started)))
        return Host(address=ip, rtts=tuple(rtts), packets_sent=count)

    async def multiping(
        self,
        addresses: Iterable[str],
        *,
        count: int = 2,
        interval: float = 0.5,
        timeout: float = 2.0,
        concurrency: int = 64,
        payload_size: int = DEFAULT_PAYLOAD_SIZE,
        family: socket.AddressFamily | None = None,
    ) -> list[Host]:
        """Ping many hosts concurrently; results keep the input order.

        Hosts whose name cannot be resolved are reported with
        ``packets_sent == 0`` and ``is_alive == False`` instead of raising.
        Hosts an echo request cannot be sent to (e.g. no route) are reported
        with full packet loss. Errors opening a socket (e.g. missing
        permissions) are raised.
        """
        _validate(count, timeout)
        if concurrency < 1:
            msg = "concurrency must be at least 1"
            raise ValueError(msg)
        semaphore = asyncio.Semaphore(concurrency)

        async def _one(address: str) -> Host:
            async with semaphore:
                try:
                    ip, _ = await self.resolve(address, family)
                except AioIcmpError:
                    return Host(address=address)
                try:
                    return await self.ping(
                        ip,
                        count=count,
                        interval=interval,
                        timeout=timeout,
                        payload_size=payload_size,
                    )
                except SendError:
                    return Host(address=ip, packets_sent=count)

        return list(await asyncio.gather(*(_one(a) for a in addresses)))

    async def close(self) -> None:
        """Close all sockets and the resolver we created."""
        if self._closed:
            return
        self._closed = True
        for sock in self._sockets.values():
            sock.close()
        self._sockets.clear()
        if self._owns_resolver:
            await self._resolver.close()


async def ping(
    address: str,
    *,
    count: int = 4,
    interval: float = 1.0,
    timeout: float = 2.0,
    payload_size: int = DEFAULT_PAYLOAD_SIZE,
    family: socket.AddressFamily | None = None,
    privileged: bool | None = None,
    resolver: Resolver | None = None,
    source: str | None = None,
) -> Host:
    """Ping one host with a short-lived :class:`Pinger`."""
    async with Pinger(privileged=privileged, resolver=resolver, source=source) as p:
        return await p.ping(
            address,
            count=count,
            interval=interval,
            timeout=timeout,
            payload_size=payload_size,
            family=family,
        )


async def multiping(
    addresses: Iterable[str],
    *,
    count: int = 2,
    interval: float = 0.5,
    timeout: float = 2.0,
    concurrency: int = 64,
    payload_size: int = DEFAULT_PAYLOAD_SIZE,
    family: socket.AddressFamily | None = None,
    privileged: bool | None = None,
    resolver: Resolver | None = None,
    source: str | None = None,
) -> list[Host]:
    """Ping many hosts with a short-lived :class:`Pinger`."""
    async with Pinger(privileged=privileged, resolver=resolver, source=source) as p:
        return await p.multiping(
            addresses,
            count=count,
            interval=interval,
            timeout=timeout,
            concurrency=concurrency,
            payload_size=payload_size,
            family=family,
        )
