# aioicmp

Fully asynchronous ICMP echo (ping) for `asyncio`. It never blocks the event loop.

- **No blocking DNS.** Hostnames are resolved with c-ares through [aiodns], with no
  sync `getaddrinfo` on the event loop. IP literals skip DNS entirely. c-ares cannot
  do multicast DNS, so `.local` names are resolved by the system resolver in the
  default executor.
- **No blocking I/O.** Sockets are non-blocking and driven by `loop.add_reader`.
  There are no `/proc` reads and no `time.sleep`.
- **One socket for many hosts.** A `Pinger` keeps one ICMP socket per address family
  and matches replies to waiting requests by sequence number and a random payload
  token. This lets it ping hundreds of hosts concurrently.
- **IPv4 and IPv6**, on Linux (unprivileged or raw) and macOS (unprivileged).
  Windows is not supported.

The test suite runs real pings while [blockbuster] fails on any blocking call and
synchronous `getaddrinfo` is patched to raise.

## Installation

```bash
pip install aioicmp
```

Requires Python 3.12 or newer.

## Usage

```python
import asyncio
import aioicmp


async def main() -> None:
    # one-off
    host = await aioicmp.ping("example.com", count=4, interval=1.0, timeout=2.0)
    print(host.is_alive, host.avg_rtt, host.packet_loss)

    # long-lived: one socket per family, reused for every request
    async with aioicmp.Pinger() as pinger:
        hosts = await pinger.multiping(["192.168.1.1", "nas.lan", "::1"], count=2)
        reply = await pinger.echo("1.1.1.1", timeout=1.0)  # EchoReply | None


asyncio.run(main())
```

### `Pinger(privileged=None, resolver=None, source=None)`

| Argument     | Meaning                                                                                                                                        |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `privileged` | `None`: try an unprivileged datagram socket and fall back to a raw socket. `False`/`True` force one or the other.                                 |
| `resolver`   | Any object that implements the `aioicmp.Resolver` protocol. Use `AiodnsResolver(existing_aiodns_resolver)` to share an existing aiodns resolver. |
| `source`     | Source IP to bind to. It applies only to sockets of the same family.                                                                            |

Methods: `echo()`, `ping()`, `multiping()`, `resolve()`, `close()`.

### Results

`Host`: `address`, `rtts`, `packets_sent`, `packets_received`, `packet_loss` (0.0 to 1.0),
`is_alive`, `min_rtt`, `avg_rtt`, `max_rtt`, `jitter` (all in milliseconds).

`EchoReply`: `source`, `sequence`, `rtt`, `kind` (`ReplyKind.ECHO_REPLY`,
`DESTINATION_UNREACHABLE` or `TIME_EXCEEDED`). ICMP errors are only visible on raw sockets.

Lost or unreachable echoes count as packet loss. In `multiping`, a host that cannot
be resolved is returned with `packets_sent == 0` instead of raising, and a host an
echo request cannot be sent to (for example, no route) is returned with full packet
loss. `ping()` and `echo()` raise `NameLookupError` and `SendError` in those cases.
Missing permissions raise `SocketPermissionError`.

## Permissions

- **Linux, unprivileged.** The process's group must be inside
  `net.ipv4.ping_group_range` (Docker and most distributions allow everyone by
  default): `sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"`.
- **Linux, raw.** Run as root or grant `CAP_NET_RAW`.
- **macOS.** Unprivileged ICMP sockets work out of the box.

## Development

```bash
uv sync
uv run pytest
uv run prek install
```

[aiodns]: https://github.com/aio-libs/aiodns
[blockbuster]: https://github.com/cbornet/blockbuster
