"""Exceptions raised by aioicmp."""

from __future__ import annotations


class AioIcmpError(Exception):
    """Base class for all aioicmp errors."""


class NameLookupError(AioIcmpError):
    """A hostname could not be resolved."""


class SendError(AioIcmpError):
    """An echo request could not be sent, e.g. there is no route to the host."""


class SocketPermissionError(AioIcmpError):
    """The process may not open an ICMP socket.

    On Linux either allow the group in ``net.ipv4.ping_group_range`` (for
    unprivileged datagram sockets) or grant ``CAP_NET_RAW`` (for raw sockets).
    """


class SocketUnavailableError(AioIcmpError):
    """An ICMP socket could not be opened, e.g. IPv6 is disabled on this host."""
