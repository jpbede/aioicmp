"""Non-blocking ICMP socket shared by many concurrent echo requests."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import errno
import ipaddress
import logging
import random
import socket
import time

from .exceptions import (
    AioIcmpError,
    SendError,
    SocketPermissionError,
    SocketUnavailableError,
)
from .models import EchoReply, ReplyKind
from .packet import TOKEN_SIZE, build_echo_request, parse

_LOGGER = logging.getLogger(__name__)

_PERMISSION_ERRNOS = {errno.EACCES, errno.EPERM}
_RECV_SIZE = 65535
# Replies to a burst of echo requests arrive faster than the loop reads them.
# The default buffer can be tiny (8 KiB on macOS, about 40 replies), and the
# kernel silently drops what does not fit, which looks like packet loss.
_RECV_BUFFER_SIZE = 1024 * 1024
# Upper bound of packets handled per reader callback, so a flood of ICMP
# traffic cannot keep the event loop inside one callback.
_MAX_PACKETS_PER_WAKEUP = 256
_SEQ_SPACE = 0x10000
# ENOBUFS means a kernel or interface queue is full. That clears on its own,
# but the socket still reports writable, so we back off instead of waiting.
_NO_BUFFER_RETRY_DELAY = 0.01

# Tokens only need to be unique enough to tell our packets apart from others;
# they are no security boundary, so a non-syscall PRNG is fine and fast.
_rng = random.Random()  # noqa: S311


def _protocol(family: socket.AddressFamily) -> int:
    return socket.IPPROTO_ICMPV6 if family == socket.AF_INET6 else socket.IPPROTO_ICMP


def open_icmp_socket(
    family: socket.AddressFamily, *, privileged: bool | None
) -> tuple[socket.socket, bool]:
    """Open a non-blocking ICMP socket and return it with a "raw" flag.

    ``privileged=None`` tries an unprivileged datagram socket first and falls
    back to a raw socket. Opening a socket is a plain syscall without I/O, so
    this is safe to call inside the event loop. We deliberately do not read
    ``/proc/sys/net/ipv4/ping_group_range``: that would be file I/O.
    """
    kinds: list[tuple[int, bool]] = []
    if not privileged:
        kinds.append((socket.SOCK_DGRAM, False))
    if privileged is not False:
        kinds.append((socket.SOCK_RAW, True))

    last_error: OSError | None = None
    for sock_type, raw in kinds:
        try:
            sock = socket.socket(family, sock_type, _protocol(family))
        except OSError as err:
            last_error = err
            continue
        sock.setblocking(False)  # noqa: FBT003
        _grow_receive_buffer(sock)
        return sock, raw

    assert last_error is not None  # noqa: S101
    if (
        isinstance(last_error, PermissionError)
        or last_error.errno in _PERMISSION_ERRNOS
    ):
        msg = (
            f"Not allowed to open an ICMP socket for {family.name}: {last_error}. "
            "Allow the group in net.ipv4.ping_group_range or grant CAP_NET_RAW."
        )
        raise SocketPermissionError(msg) from last_error
    msg = f"Cannot open an ICMP socket for {family.name}: {last_error}"
    raise SocketUnavailableError(msg) from last_error


def _grow_receive_buffer(sock: socket.socket) -> None:
    """Raise the receive buffer to ``_RECV_BUFFER_SIZE``, best effort.

    The kernel may cap the value (``net.core.rmem_max`` on Linux) or refuse it.
    """
    try:
        if sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < _RECV_BUFFER_SIZE:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RECV_BUFFER_SIZE)
    except OSError as err:
        _LOGGER.debug("Cannot grow ICMP receive buffer: %s", err)


@dataclass(slots=True)
class _Pending:
    destination: ipaddress.IPv4Address | ipaddress.IPv6Address
    token: bytes
    future: asyncio.Future[EchoReply]
    sent_at: float = 0.0


def _ip(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(address.partition("%")[0])


class IcmpSocket:
    """One ICMP socket per address family, demultiplexing replies to futures."""

    def __init__(
        self,
        family: socket.AddressFamily,
        sock: socket.socket,
        *,
        raw: bool,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        """Wrap an already opened non-blocking ICMP socket."""
        self.family = family
        self.raw = raw
        self._sock = sock
        self._loop = loop or asyncio.get_running_loop()
        # On Linux datagram sockets the kernel replaces the identifier with the
        # local "port" and filters replies itself, so it is only checked on raw.
        self.identifier = _rng.getrandbits(16)
        self._next_seq = _rng.getrandbits(16)
        self._pending: dict[int, _Pending] = {}
        self._closed = False
        # Kept so the reader/writer can still be removed once the socket is closed.
        self._fd = sock.fileno()
        self._write_waiters: set[asyncio.Future[None]] = set()
        self._loop.add_reader(self._fd, self._on_readable)

    @classmethod
    def open(
        cls,
        family: socket.AddressFamily,
        *,
        privileged: bool | None = None,
        source: str | None = None,
    ) -> IcmpSocket:
        """Open a socket for ``family``, optionally bound to ``source``."""
        sock, raw = open_icmp_socket(family, privileged=privileged)
        if source is not None:
            try:
                sock.bind((source, 0))
            except OSError as err:
                sock.close()
                msg = f"Cannot bind ICMP socket to {source}: {err}"
                raise SocketUnavailableError(msg) from err
        return cls(family, sock, raw=raw)

    @property
    def in_flight(self) -> int:
        """Return the number of echo requests waiting for an answer."""
        return len(self._pending)

    def _allocate_sequence(self) -> int:
        for _ in range(_SEQ_SPACE):
            seq = self._next_seq
            self._next_seq = (seq + 1) % _SEQ_SPACE
            if seq not in self._pending:
                return seq
        msg = "Too many echo requests in flight"
        raise AioIcmpError(msg)

    async def echo(
        self, destination: str, *, timeout: float, payload_size: int
    ) -> EchoReply | None:
        """Send one echo request and wait for its answer.

        Return None on timeout. ``destination`` must be an IP address literal.
        """
        if self._closed:
            msg = "Socket is closed"
            raise AioIcmpError(msg)
        if timeout <= 0:
            msg = "timeout must be greater than 0"
            raise ValueError(msg)
        if payload_size < TOKEN_SIZE:
            msg = f"payload_size must be at least {TOKEN_SIZE}"
            raise ValueError(msg)

        seq = self._allocate_sequence()
        token = _rng.getrandbits(TOKEN_SIZE * 8).to_bytes(TOKEN_SIZE, "big")
        payload = token + bytes(payload_size - TOKEN_SIZE)
        packet = build_echo_request(self.family, self.identifier, seq, payload)
        pending = _Pending(_ip(destination), token, self._loop.create_future())
        self._pending[seq] = pending
        try:
            async with asyncio.timeout(timeout):
                await self._send(packet, destination, pending)
                return await pending.future
        except TimeoutError:
            return None
        finally:
            self._pending.pop(seq, None)
            if pending.future.done() and not pending.future.cancelled():
                # Mark an exception set by close() as retrieved if we never
                # got to await the future (e.g. still waiting to send).
                pending.future.exception()

    async def _send(self, packet: bytes, destination: str, pending: _Pending) -> None:
        address: tuple[str, int] = (destination, 0)
        while True:
            pending.sent_at = time.perf_counter()
            try:
                self._sock.sendto(packet, address)
            except (BlockingIOError, InterruptedError):
                await self._wait_writable()
            except OSError as err:
                if err.errno == errno.ENOBUFS:
                    # Retried until the echo times out, then it counts as lost.
                    await asyncio.sleep(_NO_BUFFER_RETRY_DELAY)
                    continue
                msg = f"Cannot send echo request to {destination}: {err}"
                raise SendError(msg) from err
            else:
                return

    async def _wait_writable(self) -> None:
        # add_writer keeps a single callback per fd, so all blocked senders
        # share one writer that wakes every waiter.
        waiter: asyncio.Future[None] = self._loop.create_future()
        if not self._write_waiters:
            self._loop.add_writer(self._fd, self._on_writable)
        self._write_waiters.add(waiter)
        try:
            await waiter
        finally:
            self._write_waiters.discard(waiter)
            if not self._write_waiters and not self._closed:
                self._loop.remove_writer(self._fd)

    def _on_writable(self) -> None:
        for waiter in self._write_waiters:
            if not waiter.done():
                waiter.set_result(None)

    def _on_readable(self) -> None:
        """Read a bounded batch of packets and resolve the matching futures.

        The reader is level triggered: if packets are left, the loop calls us
        again after it has run everything else that is ready.
        """
        for _ in range(_MAX_PACKETS_PER_WAKEUP):
            try:
                data, address = self._sock.recvfrom(_RECV_SIZE)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as err:
                _LOGGER.debug("Error receiving from ICMP socket: %s", err)
                return
            self._handle_packet(data, address[0], time.perf_counter())

    def _handle_packet(self, data: bytes, source: str, received_at: float) -> None:
        message = parse(data, self.family)
        if message is None:
            return
        pending = self._pending.get(message.sequence)
        if pending is None or pending.future.done():
            return
        quoted = message.payload[:TOKEN_SIZE]
        if (
            self.raw
            and message.kind is not ReplyKind.ECHO_REPLY
            and len(quoted) < TOKEN_SIZE
        ):
            # RFC 792 only requires errors to quote the first 8 bytes of the
            # offending datagram, i.e. just our echo header. Sequence and the
            # identifier (checked below) then have to be enough.
            if not pending.token.startswith(quoted):
                return
        elif quoted != pending.token:
            return
        if self.raw and message.identifier != self.identifier:
            return
        if message.kind is ReplyKind.ECHO_REPLY and _ip(source) != pending.destination:
            return
        pending.future.set_result(
            EchoReply(
                source=source.partition("%")[0],
                sequence=message.sequence,
                rtt=(received_at - pending.sent_at) * 1000,
                kind=message.kind,
            )
        )

    def close(self) -> None:
        """Stop reading, cancel all pending echoes and close the socket."""
        if self._closed:
            return
        self._closed = True
        self._loop.remove_reader(self._fd)
        if self._write_waiters:
            self._loop.remove_writer(self._fd)
        for waiter in self._write_waiters:
            if not waiter.done():
                waiter.set_exception(AioIcmpError("Socket was closed"))
        self._write_waiters.clear()
        for pending in self._pending.values():
            if not pending.future.done():
                pending.future.set_exception(AioIcmpError("Socket was closed"))
        self._pending.clear()
        self._sock.close()
