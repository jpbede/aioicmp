"""Building and parsing ICMP / ICMPv6 packets."""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import NamedTuple

from .models import ReplyKind

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACH = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11

ICMPV6_DEST_UNREACH = 1
ICMPV6_TIME_EXCEEDED = 3
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129

# Size of the random token at the start of every payload, used for matching.
TOKEN_SIZE = 8

_HEADER = struct.Struct("!BBHHH")
_IPV6_HEADER_SIZE = 40

_V4_KINDS = {
    ICMP_ECHO_REPLY: ReplyKind.ECHO_REPLY,
    ICMP_DEST_UNREACH: ReplyKind.DESTINATION_UNREACHABLE,
    ICMP_TIME_EXCEEDED: ReplyKind.TIME_EXCEEDED,
}
_V6_KINDS = {
    ICMPV6_ECHO_REPLY: ReplyKind.ECHO_REPLY,
    ICMPV6_DEST_UNREACH: ReplyKind.DESTINATION_UNREACHABLE,
    ICMPV6_TIME_EXCEEDED: ReplyKind.TIME_EXCEEDED,
}


@dataclass(frozen=True, slots=True)
class IcmpMessage:
    """A parsed ICMP message that refers to one of our echo requests.

    For error messages, ``identifier``, ``sequence`` and ``payload`` are taken
    from the original echo request embedded in the error.
    """

    kind: ReplyKind
    identifier: int
    sequence: int
    payload: bytes


class _Header(NamedTuple):
    """The fields of an ICMP header in echo layout, and what follows it."""

    icmp_type: int
    identifier: int
    sequence: int
    payload: bytes


def checksum(data: bytes) -> int:
    """Return the RFC 1071 internet checksum of ``data``."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return int(~total & 0xFFFF)


def build_echo_request(
    family: socket.AddressFamily, identifier: int, sequence: int, payload: bytes
) -> bytes:
    """Build an echo request for the given address family.

    The ICMPv6 checksum is always filled in by the kernel (RFC 3542), so it is
    only computed for IPv4.
    """
    if family == socket.AF_INET6:
        return _HEADER.pack(ICMPV6_ECHO_REQUEST, 0, 0, identifier, sequence) + payload
    header = _HEADER.pack(ICMP_ECHO_REQUEST, 0, 0, identifier, sequence)
    csum = checksum(header + payload)
    return _HEADER.pack(ICMP_ECHO_REQUEST, 0, csum, identifier, sequence) + payload


def parse(data: bytes, family: socket.AddressFamily) -> IcmpMessage | None:
    """Parse a received packet; return None if it is not relevant to us."""
    if family == socket.AF_INET6:
        kinds, echo_request = _V6_KINDS, ICMPV6_ECHO_REQUEST
        header = _unpack(data)
    else:
        kinds, echo_request = _V4_KINDS, ICMP_ECHO_REQUEST
        header = _unpack(_strip_ipv4_header(data))

    if header is None or (kind := kinds.get(header.icmp_type)) is None:
        return None

    if kind is not ReplyKind.ECHO_REPLY:
        # Error message: its payload is the offending IP packet, which holds
        # the echo request we are interested in.
        header = _unpack(_embedded_icmp(header.payload, family))
        if header is None or header.icmp_type != echo_request:
            return None

    return IcmpMessage(kind, header.identifier, header.sequence, header.payload)


def _unpack(data: bytes | None) -> _Header | None:
    """Split an ICMP message into its header fields and payload."""
    if data is None or len(data) < _HEADER.size:
        return None
    icmp_type, _code, _checksum, identifier, sequence = _HEADER.unpack_from(data)
    return _Header(icmp_type, identifier, sequence, data[_HEADER.size :])


def _strip_ipv4_header(data: bytes) -> bytes | None:
    """Strip a leading IPv4 header if present; return None if it is malformed.

    Raw sockets and macOS datagram sockets deliver the IP header, Linux datagram
    sockets do not. ICMP types we care about are all < 64, so a version nibble
    of 4 can only mean an IP header.
    """
    if data and data[0] >> 4 == 4:
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        return data[ihl:]
    return data


def _embedded_icmp(inner: bytes, family: socket.AddressFamily) -> bytes | None:
    """Return the original ICMP message quoted inside an ICMP error."""
    if family == socket.AF_INET6:
        # Extension headers are not expected on our own echo requests.
        if len(inner) < _IPV6_HEADER_SIZE or inner[0] >> 4 != 6:
            return None
        return inner[_IPV6_HEADER_SIZE:]
    if not inner or inner[0] >> 4 != 4:
        return None
    return _strip_ipv4_header(inner)
