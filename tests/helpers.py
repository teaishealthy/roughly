from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING

from roughly import server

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
