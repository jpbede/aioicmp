"""Result models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from statistics import fmean


class ReplyKind(StrEnum):
    """What kind of ICMP message answered an echo request."""

    ECHO_REPLY = "echo_reply"
    DESTINATION_UNREACHABLE = "destination_unreachable"
    TIME_EXCEEDED = "time_exceeded"


@dataclass(frozen=True, slots=True)
class EchoReply:
    """The answer to a single echo request."""

    source: str
    """Address the answer came from (a router for error messages)."""
    sequence: int
    rtt: float
    """Round trip time in milliseconds."""
    kind: ReplyKind = ReplyKind.ECHO_REPLY

    @property
    def is_success(self) -> bool:
        """Return True if the target answered with an echo reply."""
        return self.kind is ReplyKind.ECHO_REPLY


@dataclass(frozen=True, slots=True)
class Host:
    """Aggregated result of pinging one host."""

    address: str
    rtts: tuple[float, ...] = ()
    """Round trip times of all successful echoes in milliseconds."""
    packets_sent: int = 0

    @property
    def packets_received(self) -> int:
        """Return the number of echo replies received."""
        return len(self.rtts)

    @property
    def packet_loss(self) -> float:
        """Return the packet loss as a fraction between 0.0 and 1.0."""
        if self.packets_sent == 0:
            return 1.0
        return 1.0 - self.packets_received / self.packets_sent

    @property
    def is_alive(self) -> bool:
        """Return True if at least one echo reply was received."""
        return self.packets_received > 0

    @property
    def min_rtt(self) -> float:
        """Return the minimum round trip time in ms, 0.0 without replies."""
        return min(self.rtts, default=0.0)

    @property
    def max_rtt(self) -> float:
        """Return the maximum round trip time in ms, 0.0 without replies."""
        return max(self.rtts, default=0.0)

    @property
    def avg_rtt(self) -> float:
        """Return the mean round trip time in ms, 0.0 without replies."""
        return fmean(self.rtts) if self.rtts else 0.0

    @property
    def jitter(self) -> float:
        """Return the mean absolute difference of consecutive RTTs in ms."""
        if len(self.rtts) < 2:
            return 0.0
        return fmean(abs(b - a) for a, b in zip(self.rtts, self.rtts[1:], strict=False))
