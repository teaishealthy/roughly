from __future__ import annotations

import asyncio
import contextlib
import enum
import logging
import struct
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from roughly.models import Packet

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from roughly.server import Server

logger = logging.getLogger(__name__)

TCP_MAX_MSG_LEN = 4096
TCP_READ_TIMEOUT = 5.0
TCP_CONNECTION_TIMEOUT = 60.0
TCP_MAX_IN_FLIGHT = 16
TCP_MAX_CONNECTIONS = 1024


class DropAction(enum.Enum):
    """Action a transport takes when a request produces no response."""

    IGNORE = enum.auto()
    CLOSE = enum.auto()


class WireRequest(NamedTuple):
    data: bytes
    protocol: Literal["udp", "tcp"]
    complete: Callable[[bytes | DropAction], Awaitable[None]]


class UDPHandler(asyncio.DatagramProtocol):
    def __init__(self, server: Server) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        async def complete(result: bytes | DropAction) -> None:
            if self.transport and isinstance(result, bytes):
                self.transport.sendto(result, (addr[0], addr[1]))

        self.server.queue.put_nowait(WireRequest(data=data, protocol="udp", complete=complete))


async def _start_udp_server(
    factory: Callable[[], asyncio.DatagramProtocol],
    host: str,
    port: int,
) -> asyncio.DatagramTransport:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(factory, local_addr=(host, port))
    bound_host, bound_port = transport.get_extra_info("sockname")[:2]
    logger.info("Listening on UDP %s:%d", bound_host, bound_port)
    return transport


class _TCPConnection:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        addr: Any,
        queue: asyncio.Queue[WireRequest],
        *,
        max_msg_len: int,
        read_timeout: float,
        connection_timeout: float,
        max_in_flight: int,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.addr = addr
        self.queue = queue
        self.max_msg_len = max_msg_len
        self.read_timeout = read_timeout
        self.connection_timeout = connection_timeout
        self.max_in_flight = max_in_flight

        self.resp_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.closed = False
        self.read_done = False
        self.in_flight = 0
        self._writer_task: asyncio.Task[None] | None = None

    def request_close(self) -> None:
        if not self.closed:
            self.closed = True
            if self._writer_task is not None and self._writer_task is not asyncio.current_task():
                self._writer_task.cancel()
            self.writer.close()

    def _maybe_finish_writer(self) -> None:
        if self.read_done and self.in_flight == 0 and not self.closed:
            self.resp_queue.put_nowait(None)

    async def complete(self, result: bytes | DropAction) -> None:
        if self.closed:
            return
        if result is DropAction.CLOSE:
            self.request_close()
            return
        if result is DropAction.IGNORE:
            self.in_flight -= 1
            self._maybe_finish_writer()
            return
        self.resp_queue.put_nowait(result)

    async def _read_packet(self) -> bytes | None:
        async with asyncio.timeout(self.read_timeout):
            header = await self.reader.readexactly(Packet.header_size)
            if self.in_flight >= self.max_in_flight:
                logger.debug(
                    "TCP %s exceeded max_in_flight (%d), closing", self.addr, self.max_in_flight
                )
                return None
            magic, msg_len = struct.unpack("<QI", header)
            if magic != Packet.magic:
                logger.debug("TCP %s sent invalid magic, closing", self.addr)
                return None
            if msg_len > self.max_msg_len:
                logger.debug(
                    "TCP %s declared oversized message (%d > %d), closing",
                    self.addr,
                    msg_len,
                    self.max_msg_len,
                )
                return None
            data = await self.reader.readexactly(msg_len)
        return header + data

    async def _writer_loop(self) -> None:
        try:
            while (item := await self.resp_queue.get()) is not None:
                self.writer.write(item)
                await self.writer.drain()
                self.in_flight -= 1
                self._maybe_finish_writer()
        except (ConnectionError, OSError):
            logger.debug("TCP %s write failed, closing", self.addr)
            self.request_close()

    async def _reader_loop(self) -> None:
        while not self.closed:
            try:
                packet = await self._read_packet()
            except asyncio.IncompleteReadError as exc:
                if self.closed:
                    return
                if exc.partial:
                    logger.debug("TCP %s sent truncated packet, closing", self.addr)
                    self.request_close()
                else:
                    self.read_done = True
                    self._maybe_finish_writer()
                return
            except (TimeoutError, ConnectionError, OSError):
                logger.debug("TCP %s read failed, closing", self.addr)
                self.request_close()
                return

            if packet is None:
                self.request_close()
                return
            if self.closed:
                return

            self.in_flight += 1
            self.queue.put_nowait(
                WireRequest(data=packet, protocol="tcp", complete=self.complete)
            )

    async def run(self) -> None:
        self._writer_task = asyncio.create_task(self._writer_loop())
        try:
            async with asyncio.timeout(self.connection_timeout):
                await self._reader_loop()
                if not self.closed:
                    with contextlib.suppress(asyncio.CancelledError):
                        await self._writer_task
        except TimeoutError:
            logger.debug("TCP %s connection timed out, closing", self.addr)
        finally:
            self.closed = True
            self._writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._writer_task
            await _close_stream(self.writer)


async def _close_stream(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()


async def _start_tcp_server(
    queue: asyncio.Queue[WireRequest],
    host: str,
    port: int,
    *,
    max_msg_len: int = TCP_MAX_MSG_LEN,
    read_timeout: float = TCP_READ_TIMEOUT,
    connection_timeout: float = TCP_CONNECTION_TIMEOUT,
    max_in_flight: int = TCP_MAX_IN_FLIGHT,
    max_connections: int = TCP_MAX_CONNECTIONS,
) -> asyncio.AbstractServer:
    active_connections = 0

    async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal active_connections
        addr = writer.get_extra_info("peername")
        if addr is None:
            logger.warning("TCP connection with no peername, closing")
            await _close_stream(writer)
            return

        if active_connections >= max_connections:
            logger.warning("TCP connection limit reached (%d), closing %s", max_connections, addr)
            await _close_stream(writer)
            return

        active_connections += 1
        try:
            conn = _TCPConnection(
                reader,
                writer,
                addr,
                queue,
                max_msg_len=max_msg_len,
                read_timeout=read_timeout,
                connection_timeout=connection_timeout,
                max_in_flight=max_in_flight,
            )
            await conn.run()
        finally:
            active_connections -= 1

    server = await asyncio.start_server(handle_tcp, host, port)
    if server.sockets:
        bound_host, bound_port = server.sockets[0].getsockname()[:2]
        logger.info("Listening on TCP %s:%d", bound_host, bound_port)
    return server
