"""IPv6-optional compatibility for the aioquic client.

`aioquic.asyncio.client.connect` unconditionally opens an `AF_INET6` socket, sets
`IPV6_V6ONLY=0`, and reaches IPv4 peers through v4-mapped addresses. That is fine on a normal
desktop and fails outright anywhere IPv6 is disabled — most minimal containers and a good share of
CI runners — with `Address family not supported by protocol` or `Protocol not available`.

The whole testbed talks to `127.0.0.1`, so an AF_INET socket loses nothing. `connect_compat`
mirrors aioquic's own `connect` over IPv4 and is used **only** when IPv6 is genuinely unavailable,
so behaviour on a normal machine is byte-for-byte unchanged.

Scope note: this is a portability shim, not part of the threat model. It changes which socket the
*client* opens; it does not change what is measured, captured, or labelled.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any, cast

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

logger = logging.getLogger(__name__)

_warned = False


def ipv6_available() -> bool:
    """True when this host can actually open a dual-stack UDP socket."""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        return False
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except OSError:
        return False
    finally:
        sock.close()
    return True


@asynccontextmanager
async def connect_compat(
    host: str,
    port: int,
    *,
    configuration: QuicConfiguration | None = None,
    create_protocol: Callable[..., Any] | None = QuicConnectionProtocol,
    session_ticket_handler: Any = None,
    token_handler: Any = None,
    wait_connected: bool = True,
    local_port: int = 0,
) -> AsyncIterator[QuicConnectionProtocol]:
    """IPv4 equivalent of `aioquic.asyncio.client.connect`, used on IPv6-less hosts."""
    global _warned
    loop = asyncio.get_running_loop()

    infos = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_DGRAM)
    addr = infos[0][4]

    if configuration is None:
        configuration = QuicConfiguration(is_client=True)
    if configuration.server_name is None:
        configuration.server_name = host

    connection = QuicConnection(
        configuration=configuration,
        session_ticket_handler=session_ticket_handler,
        token_handler=token_handler,
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    completed = False
    try:
        sock.bind(("0.0.0.0", local_port))
        completed = True
    finally:
        if not completed:
            sock.close()

    if not _warned:
        logger.info(
            "IPv6 unavailable; using the IPv4 QUIC client shim (veritas.testbed.net_compat)"
        )
        _warned = True

    transport, protocol = await loop.create_datagram_endpoint(
        lambda: create_protocol(connection, stream_handler=None),  # type: ignore[misc]
        sock=sock,
    )
    protocol = cast(QuicConnectionProtocol, protocol)
    try:
        protocol.connect(addr, transmit=wait_connected)
        if wait_connected:
            await protocol.wait_connected()
        yield protocol
    finally:
        protocol.close()
        await protocol.wait_closed()
        transport.close()


def quic_connect(*args, **kwargs):
    """`aioquic.asyncio.connect` where IPv6 works, the IPv4 shim where it does not."""
    from aioquic.asyncio.client import connect as aioquic_connect

    if ipv6_available():
        return aioquic_connect(*args, **kwargs)
    return connect_compat(*args, **kwargs)


def normalize_peer(host: str) -> str:
    """Strip the ::ffff: prefix aioquic uses for v4-mapped addresses on dual-stack sockets."""
    return host[7:] if host.startswith("::ffff:") else host