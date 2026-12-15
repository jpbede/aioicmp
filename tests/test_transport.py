"""Tests for the shared ICMP socket."""

from __future__ import annotations

import asyncio
import errno
import socket

import pytest

from aioicmp import (
    AioIcmpError,
    ReplyKind,
    SendError,
    SocketPermissionError,
    SocketUnavailableError,
    transport,
)
from aioicmp.transport import IcmpSocket, open_icmp_socket

from .conftest import FakeSocket, icmp, ipv4_header, ipv6_header


def _request_fields(data: bytes) -> tuple[int, int, bytes]:
    ident = int.from_bytes(data[4:6], "big")
    seq = int.from_bytes(data[6:8], "big")
    return ident, seq, data[8:]


async def _send(sock: IcmpSocket, fake: FakeSocket, dest: str, timeout: float = 1.0):
    task = asyncio.create_task(sock.echo(dest, timeout=timeout, payload_size=56))
    while not fake.sent:
        await asyncio.sleep(0)
    return task, _request_fields(fake.sent[-1][0])


async def test_echo_reply_is_matched(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    task, (_ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1")
    # Linux DGRAM rewrites the identifier: it must not matter
    fake_socket.deliver(icmp(0, 4242, seq, payload), "192.0.2.1")
    reply = await task
    assert reply is not None
    assert reply.is_success
    assert reply.source == "192.0.2.1"
    assert reply.sequence == seq
    assert reply.rtt >= 0
    assert sock.in_flight == 0
    sock.close()


async def test_reply_with_ip_header_is_matched(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=True)
    task, (ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1")
    fake_socket.deliver(ipv4_header() + icmp(0, ident, seq, payload), "192.0.2.1")
    assert (await task) is not None
    sock.close()


@pytest.mark.parametrize(
    ("mutate", "source"),
    [
        (lambda i, s, p: icmp(0, i, s, b"wrongtok" + p[8:]), "192.0.2.1"),
        (lambda i, s, p: icmp(0, i, (s + 1) % 65536, p), "192.0.2.1"),
        (lambda i, s, p: icmp(0, i, s, p), "192.0.2.99"),
        (lambda i, s, p: icmp(0, (i + 1) % 65536, s, p), "192.0.2.1"),
        (lambda i, s, p: icmp(8, i, s, p), "192.0.2.1"),
    ],
    ids=["token", "sequence", "source", "identifier-raw", "own-request"],
)
async def test_foreign_packets_are_ignored(
    fake_socket: FakeSocket, mutate, source
) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=True)
    task, (ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1", 0.1)
    fake_socket.deliver(mutate(ident, seq, payload), source)
    assert await task is None
    assert sock.in_flight == 0
    sock.close()


async def test_destination_unreachable_from_router(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=True)
    task, (ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1")
    original = ipv4_header() + icmp(8, ident, seq, payload[:8])
    fake_socket.deliver(icmp(3, 0, 0, original, code=1), "198.51.100.1")
    reply = await task
    assert reply is not None
    assert reply.kind is ReplyKind.DESTINATION_UNREACHABLE
    assert reply.source == "198.51.100.1"
    assert not reply.is_success
    sock.close()


async def test_ipv6_scoped_reply(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET6, fake_socket, raw=False)
    task, (ident, seq, payload) = await _send(sock, fake_socket, "fe80::1%lo0")
    fake_socket.deliver(icmp(129, ident, seq, payload), "fe80::1%lo0")
    reply = await task
    assert reply is not None
    assert reply.source == "fe80::1"
    sock.close()


async def test_ipv6_time_exceeded(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET6, fake_socket, raw=False)
    task, (ident, seq, payload) = await _send(sock, fake_socket, "2001:db8::1")
    fake_socket.deliver(
        icmp(3, 0, 0, ipv6_header() + icmp(128, ident, seq, payload)), "2001:db8::fe"
    )
    reply = await task
    assert reply is not None
    assert reply.kind is ReplyKind.TIME_EXCEEDED
    sock.close()


async def test_many_concurrent_echoes_share_one_socket(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    tasks = [
        asyncio.create_task(sock.echo(f"192.0.2.{i}", timeout=1, payload_size=16))
        for i in range(1, 51)
    ]
    while len(fake_socket.sent) < 50:
        await asyncio.sleep(0)
    assert sock.in_flight == 50
    # answer in reverse order
    for data, (dest, _) in reversed(fake_socket.sent):
        ident, seq, payload = _request_fields(data)
        fake_socket.deliver(icmp(0, ident, seq, payload), dest)
    replies = await asyncio.gather(*tasks)
    assert [r.source for r in replies if r] == [f"192.0.2.{i}" for i in range(1, 51)]
    sock.close()


async def test_reader_handles_a_bounded_batch(
    fake_socket: FakeSocket, monkeypatch
) -> None:
    monkeypatch.setattr(transport, "_MAX_PACKETS_PER_WAKEUP", 10)
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    task, (ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1")
    for _ in range(25):
        fake_socket.deliver(icmp(0, ident, seq + 1, payload), "192.0.2.1")
    fake_socket.deliver(icmp(0, ident, seq, payload), "192.0.2.1")
    sock._on_readable()
    # one call takes only a batch and leaves the rest for the next wakeup
    assert len(fake_socket.inbox) == 16
    assert not task.done()
    assert await task is not None
    assert not fake_socket.inbox
    sock.close()


async def test_sequence_wraps_and_skips_in_flight(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    sock._next_seq = 65535
    sock._pending[0] = object()  # type: ignore[assignment]
    assert sock._allocate_sequence() == 65535
    assert sock._allocate_sequence() == 1
    sock._pending.clear()
    sock._pending.update({i: object() for i in range(65536)})  # type: ignore[misc]
    with pytest.raises(AioIcmpError):
        sock._allocate_sequence()
    sock._pending.clear()
    sock.close()


async def test_send_waits_until_writable(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    fake_socket.send_errors.append(BlockingIOError())
    task, (ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1")
    fake_socket.deliver(icmp(0, ident, seq, payload), "192.0.2.1")
    assert await task is not None
    sock.close()


async def test_concurrent_blocked_senders_all_wake(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    fake_socket.send_errors.extend([BlockingIOError(), BlockingIOError()])
    tasks = [
        asyncio.create_task(sock.echo(f"192.0.2.{i}", timeout=1, payload_size=16))
        for i in (1, 2)
    ]
    while len(fake_socket.sent) < 2:
        await asyncio.sleep(0)
    assert not sock._write_waiters
    for data, (dest, _) in fake_socket.sent:
        ident, seq, payload = _request_fields(data)
        fake_socket.deliver(icmp(0, ident, seq, payload), dest)
    assert all(reply is not None for reply in await asyncio.gather(*tasks))
    sock.close()


async def test_send_retries_when_out_of_buffers(
    fake_socket: FakeSocket, monkeypatch
) -> None:
    monkeypatch.setattr(transport, "_NO_BUFFER_RETRY_DELAY", 0)
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    fake_socket.send_errors.append(OSError(errno.ENOBUFS, "no buffer space"))
    task, (_ident, seq, payload) = await _send(sock, fake_socket, "192.0.2.1")
    fake_socket.deliver(icmp(0, 1, seq, payload), "192.0.2.1")
    assert (await task) is not None
    sock.close()


async def test_out_of_buffers_until_timeout_is_a_lost_echo(
    fake_socket: FakeSocket, monkeypatch
) -> None:
    monkeypatch.setattr(transport, "_NO_BUFFER_RETRY_DELAY", 0.01)
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    fake_socket.send_errors.extend(
        OSError(errno.ENOBUFS, "no buffer space") for _ in range(100)
    )
    assert await sock.echo("192.0.2.1", timeout=0.05, payload_size=56) is None
    assert not fake_socket.sent
    assert sock.in_flight == 0
    sock.close()


async def test_send_error_is_wrapped(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    fake_socket.send_errors.append(OSError(errno.ENETUNREACH, "unreachable"))
    with pytest.raises(SendError, match=r"192\.0\.2\.1.*unreachable"):
        await sock.echo("192.0.2.1", timeout=1, payload_size=56)
    assert sock.in_flight == 0
    sock.close()


@pytest.mark.parametrize(
    ("raw", "ident_offset", "matched"),
    [(True, 0, True), (True, 1, False), (False, 0, False)],
    ids=["raw", "raw-foreign-identifier", "datagram"],
)
async def test_error_quoting_only_the_echo_header(
    fake_socket: FakeSocket, raw: bool, ident_offset: int, matched: bool
) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=raw)
    task, (ident, seq, _payload) = await _send(sock, fake_socket, "192.0.2.1", 0.1)
    # RFC 792: IP header + first 8 bytes of the datagram, so no token
    original = ipv4_header() + icmp(8, (ident + ident_offset) % 65536, seq, b"")
    fake_socket.deliver(icmp(3, 0, 0, original, code=1), "198.51.100.1")
    reply = await task
    assert (reply is not None) is matched
    if reply is not None:
        assert reply.kind is ReplyKind.DESTINATION_UNREACHABLE
    sock.close()


async def test_close_while_waiting_to_send(
    fake_socket: FakeSocket, monkeypatch
) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)

    def blocked(_data: bytes, _address: tuple[str, int]) -> int:
        raise BlockingIOError

    monkeypatch.setattr(fake_socket, "sendto", blocked)
    task = asyncio.create_task(sock.echo("192.0.2.1", timeout=1, payload_size=56))
    while not sock._write_waiters:
        await asyncio.sleep(0)
    sock.close()
    assert not sock._write_waiters
    with pytest.raises(AioIcmpError, match="closed"):
        await task


async def test_close_fails_pending_and_rejects_new(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    task, _ = await _send(sock, fake_socket, "192.0.2.1")
    sock.close()
    sock.close()  # idempotent
    assert fake_socket.closed
    with pytest.raises(AioIcmpError, match="closed"):
        await task
    with pytest.raises(AioIcmpError, match="closed"):
        await sock.echo("192.0.2.1", timeout=1, payload_size=56)


async def test_timeout_must_be_positive(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    with pytest.raises(ValueError, match="timeout"):
        await sock.echo("192.0.2.1", timeout=0, payload_size=56)
    sock.close()


async def test_payload_too_small(fake_socket: FakeSocket) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)
    with pytest.raises(ValueError, match="at least"):
        await sock.echo("192.0.2.1", timeout=1, payload_size=4)
    sock.close()


async def test_recv_error_is_swallowed(fake_socket: FakeSocket, monkeypatch) -> None:
    sock = IcmpSocket(socket.AF_INET, fake_socket, raw=False)

    def broken(_size: int):
        raise OSError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(fake_socket, "recvfrom", broken)
    sock._on_readable()
    sock.close()


class _FakeSocketModule:
    def __init__(self, errors: dict[int, OSError]) -> None:
        self.errors = errors
        self.created: list[int] = []

    def __call__(self, family, sock_type, proto):
        if sock_type in self.errors:
            raise self.errors[sock_type]
        self.created.append(sock_type)
        return _Dummy()


class _Dummy:
    def __init__(self) -> None:
        self.rcvbuf = 8192

    def setblocking(self, flag: bool) -> None:
        assert flag is False

    def getsockopt(self, level: int, option: int) -> int:
        assert (level, option) == (socket.SOL_SOCKET, socket.SO_RCVBUF)
        return self.rcvbuf

    def setsockopt(self, level: int, option: int, value: int) -> None:
        assert (level, option) == (socket.SOL_SOCKET, socket.SO_RCVBUF)
        self.rcvbuf = value

    def bind(self, address) -> None:
        raise OSError(errno.EADDRNOTAVAIL, "nope")

    def close(self) -> None:
        pass


def test_open_falls_back_to_raw(monkeypatch) -> None:
    fake = _FakeSocketModule({socket.SOCK_DGRAM: PermissionError(errno.EACCES, "no")})
    monkeypatch.setattr(transport.socket, "socket", fake)
    _sock, raw = open_icmp_socket(socket.AF_INET, privileged=None)
    assert raw
    assert fake.created == [socket.SOCK_RAW]


def test_open_grows_receive_buffer(monkeypatch) -> None:
    monkeypatch.setattr(transport.socket, "socket", _FakeSocketModule({}))
    sock, _raw = open_icmp_socket(socket.AF_INET, privileged=False)
    assert sock.rcvbuf == transport._RECV_BUFFER_SIZE


def test_receive_buffer_is_best_effort() -> None:
    big = _Dummy()
    big.rcvbuf = transport._RECV_BUFFER_SIZE * 2
    transport._grow_receive_buffer(big)  # type: ignore[arg-type]
    assert big.rcvbuf == transport._RECV_BUFFER_SIZE * 2

    class Refusing(_Dummy):
        def setsockopt(self, level: int, option: int, value: int) -> None:
            raise OSError(errno.ENOBUFS, "no buffer space")

    refusing = Refusing()
    transport._grow_receive_buffer(refusing)  # type: ignore[arg-type]
    assert refusing.rcvbuf == 8192


def test_open_forced_modes(monkeypatch) -> None:
    fake = _FakeSocketModule({})
    monkeypatch.setattr(transport.socket, "socket", fake)
    assert open_icmp_socket(socket.AF_INET, privileged=False)[1] is False
    assert open_icmp_socket(socket.AF_INET, privileged=True)[1] is True


def test_open_permission_denied(monkeypatch) -> None:
    err = PermissionError(errno.EPERM, "no")
    fake = _FakeSocketModule({socket.SOCK_DGRAM: err, socket.SOCK_RAW: err})
    monkeypatch.setattr(transport.socket, "socket", fake)
    with pytest.raises(SocketPermissionError, match="ping_group_range"):
        open_icmp_socket(socket.AF_INET, privileged=None)


def test_open_unavailable(monkeypatch) -> None:
    err = OSError(errno.EAFNOSUPPORT, "no ipv6")
    fake = _FakeSocketModule({socket.SOCK_DGRAM: err})
    monkeypatch.setattr(transport.socket, "socket", fake)
    with pytest.raises(SocketUnavailableError):
        open_icmp_socket(socket.AF_INET6, privileged=False)


def test_open_bind_failure(monkeypatch) -> None:
    monkeypatch.setattr(transport.socket, "socket", _FakeSocketModule({}))
    with pytest.raises(SocketUnavailableError, match="bind"):
        IcmpSocket.open(socket.AF_INET, source="192.0.2.55")
