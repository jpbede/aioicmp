"""Shared fixtures."""

from __future__ import annotations

from collections import deque
import socket
import struct

import pytest

from aioicmp.packet import checksum


class FakeSocket:
    """Socket double backed by a socketpair so the loop reader really fires."""

    def __init__(self) -> None:
        self._rx, self._wake = socket.socketpair()
        self._rx.setblocking(False)
        self.inbox: deque[tuple[bytes, str]] = deque()
        self.sent: list[tuple[bytes, tuple[str, int]]] = []
        self.send_errors: list[OSError] = []
        self.closed = False

    def fileno(self) -> int:
        return self._rx.fileno()

    def sendto(self, data: bytes, address: tuple[str, int]) -> int:
        if self.send_errors:
            raise self.send_errors.pop(0)
        self.sent.append((data, address))
        return len(data)

    def deliver(self, data: bytes, source: str) -> None:
        self.inbox.append((data, source))
        self._wake.send(b"x")

    def recvfrom(self, _size: int) -> tuple[bytes, tuple[str, int]]:
        if not self.inbox:
            raise BlockingIOError
        self._rx.recv(1)
        data, source = self.inbox.popleft()
        return data, (source, 0)

    def close(self) -> None:
        self.closed = True
        self._rx.close()
        self._wake.close()


@pytest.fixture
def fake_socket():
    sock = FakeSocket()
    yield sock
    if not sock.closed:
        sock.close()


def icmp(icmp_type: int, ident: int, seq: int, payload: bytes, code: int = 0) -> bytes:
    header = struct.pack("!BBHHH", icmp_type, code, 0, ident, seq)
    csum = checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, code, csum, ident, seq) + payload


def ipv4_header(src: str = "192.0.2.1", dst: str = "192.0.2.2") -> bytes:
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        0,
        0,
        0,
        64,
        1,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )


def ipv6_header() -> bytes:
    return bytes([0x60]) + bytes(39)
