from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING

from roughly import server, transports

if TYPE_CHECKING:
    from collections.abc import AsyncIterator


async def noop(result: bytes | server.DropAction) -> None:
    del result


def wire_udp(data: bytes) -> server.WireRequest:
    return server.WireRequest(data=data, protocol="udp", complete=noop)


@contextlib.asynccontextmanager
async def run_udp_server(
    srv: server.Server,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    window_ms: float | None = None,
) -> AsyncIterator[tuple[str, int]]:
    transport = await server._start_udp_server(
        lambda: server.UDPHandler(srv),
        host=host,
        port=port,
    )
    batch_task = asyncio.create_task(
        srv._batch_processor(window_ms=srv.window_ms if window_ms is None else window_ms)
    )
    try:
        bound_host, bound_port = transport.get_extra_info("sockname")[:2]
        yield (bound_host, bound_port)
    finally:
        batch_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await batch_task
        transport.close()


@contextlib.asynccontextmanager
async def run_tcp_server(
    srv: server.Server,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    window_ms: float | None = None,
    max_msg_len: int = transports.TCP_MAX_MSG_LEN,
    read_timeout: float = transports.TCP_READ_TIMEOUT,
    connection_timeout: float = transports.TCP_CONNECTION_TIMEOUT,
    max_in_flight: int = transports.TCP_MAX_IN_FLIGHT,
    max_connections: int = transports.TCP_MAX_CONNECTIONS,
) -> AsyncIterator[tuple[str, int]]:
    tcp_server = await server._start_tcp_server(
        srv.queue,
        host,
        port,
        max_msg_len=max_msg_len,
        read_timeout=read_timeout,
        connection_timeout=connection_timeout,
        max_in_flight=max_in_flight,
        max_connections=max_connections,
    )
    batch_task = asyncio.create_task(
        srv._batch_processor(window_ms=srv.window_ms if window_ms is None else window_ms)
    )
    bound_host, bound_port = tcp_server.sockets[0].getsockname()[:2]
    try:
        yield bound_host, bound_port
    finally:
        tcp_server.close()
        batch_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await batch_task
        await tcp_server.wait_closed()
