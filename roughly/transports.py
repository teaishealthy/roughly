from __future__ import annotations

import asyncio
import contextlib
import enum
import errno
import logging
import socket
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from roughly.errors import PacketError, RoughtimeError
from roughly.models import Packet
from roughly.shared import PACKET_SIZE

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from roughly.server import Server

type Protocol = Literal["udp", "tcp"]
type UDPPeer = tuple[str, int] | tuple[str, int, int, int]

logger = logging.getLogger(__name__)

TCP_MAX_MSG_LEN = 4096
TCP_READ_TIMEOUT = 5.0
TCP_CONNECTION_TIMEOUT = 60.0
TCP_CLOSE_TIMEOUT = 1.0
TCP_MAX_IN_FLIGHT = 16
TCP_MAX_CONNECTIONS = 1024
UDP_MAX_PACKET_SIZE = 4096


class DropAction(enum.Enum):
    """Action a transport takes when a request produces no response."""

    IGNORE = enum.auto()
    CLOSE = enum.auto()


class WireRequest(NamedTuple):
    data: bytes
    protocol: Protocol
    complete: Callable[[bytes | DropAction], Awaitable[None]]


class QueueDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.queue: asyncio.Queue[tuple[bytes, UDPPeer] | Exception] = asyncio.Queue()

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: UDPPeer) -> None:
        self.queue.put_nowait((data, addr))

    def error_received(self, exc: Exception) -> None:
        self.queue.put_nowait(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc:
            self.queue.put_nowait(exc)
        self.queue.put_nowait(RoughtimeError("Connection closed unexpectedly"))

    async def recv(self) -> bytes:
        item = await self.queue.get()
        if isinstance(item, Exception):
            raise item
        return item[0]


async def open_udp_socket(host: str, port: int):  # noqa: ANN201
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        QueueDatagramProtocol,
        remote_addr=(host, port),
    )
    return transport, protocol


async def _send_udp(host: str, port: int, payload: bytes) -> bytes:
    transport, protocol = await open_udp_socket(host, port)
    logger.debug("Opened UDP socket to %s:%d", host, port)
    try:
        transport.sendto(payload)
        logger.debug("Sent UDP request to %s:%d", host, port)
        return await protocol.recv()
    finally:
        transport.close()


async def _read_tcp_packet(
    reader: asyncio.StreamReader,
    *,
    max_msg_len: int = TCP_MAX_MSG_LEN,
) -> bytes:
    try:
        header = await reader.readexactly(Packet.header_size)
    except asyncio.IncompleteReadError as exc:
        raise PacketError(
            f"TCP connection closed while reading header ({len(exc.partial)} bytes received)"
        ) from exc

    msg_len = Packet.parse_header(header, max_msg_len=max_msg_len)

    try:
        body = await reader.readexactly(msg_len)
    except asyncio.IncompleteReadError as exc:
        raise PacketError(
            f"TCP connection closed while reading message "
            f"({len(exc.partial)} of {msg_len} bytes received)"
        ) from exc

    return header + body


async def _send_tcp(
    host: str,
    port: int,
    payload: bytes,
    *,
    max_msg_len: int = TCP_MAX_MSG_LEN,
) -> bytes:
    reader, writer = await asyncio.open_connection(host, port)
    logger.debug("Opened TCP connection to %s:%d", host, port)
    try:
        writer.write(payload)
        await writer.drain()
        logger.debug("Sent TCP request to %s:%d", host, port)
        return await _read_tcp_packet(reader, max_msg_len=max_msg_len)
    finally:
        await _close_stream(writer)


def validate_protocol(value: object, *, what: str = "transport protocol") -> Protocol:
    """Validate and narrow a transport protocol name."""
    if value == "udp":
        return "udp"
    if value == "tcp":
        return "tcp"
    raise ValueError(f"Unsupported {what}: {value!r}")


async def send_packet(
    host: str,
    port: int,
    payload: bytes,
    *,
    protocol: Protocol = "udp",
) -> bytes:
    validated = validate_protocol(protocol)
    if validated == "udp":
        return await _send_udp(host, port, payload)
    return await _send_tcp(host, port, payload)


class UDPHandler(asyncio.DatagramProtocol):
    def __init__(
        self,
        server: Server,
        *,
        max_packet_size: int = UDP_MAX_PACKET_SIZE,
    ) -> None:
        if max_packet_size < PACKET_SIZE:
            raise ValueError(f"max_packet_size must be at least {PACKET_SIZE}")
        self.server = server
        self.max_packet_size = max_packet_size
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self.transport = None

    def datagram_received(self, data: bytes, addr: UDPPeer) -> None:
        if len(data) < PACKET_SIZE or len(data) > self.max_packet_size:
            logger.debug(
                "Dropped UDP datagram of invalid size %d from %s (allowed: %d..%d)",
                len(data),
                addr,
                PACKET_SIZE,
                self.max_packet_size,
            )
            return

        async def complete(result: bytes | DropAction) -> None:
            transport = self.transport
            if transport is None or transport.is_closing() or not isinstance(result, bytes):
                return
            try:
                transport.sendto(result, addr)
            except OSError:
                logger.debug("Failed to send UDP response to %s", addr, exc_info=True)

        try:
            self.server.queue.put_nowait(WireRequest(data=data, protocol="udp", complete=complete))
        except asyncio.QueueFull:
            logger.debug("Server queue full, dropping UDP request from %s", addr)


class _UDPServer:
    def __init__(self, transports: Sequence[asyncio.DatagramTransport]) -> None:
        self.transports = tuple(transports)

    @property
    def sockets(self) -> tuple[socket.socket, ...]:
        return tuple(
            sock
            for transport in self.transports
            if (sock := transport.get_extra_info("socket")) is not None
        )

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if not self.transports:
            return default
        return self.transports[0].get_extra_info(name, default)

    def is_closing(self) -> bool:
        return all(transport.is_closing() for transport in self.transports)

    def close(self) -> None:
        for transport in self.transports:
            transport.close()


def _bind_udp_socket(
    af: int,
    socktype: int,
    proto: int,
    bind_addr: Any,
) -> socket.socket | None:
    try:
        sock = socket.socket(af, socktype, proto)
    except OSError:
        logger.debug("Skipping unsupported UDP socket (%r, %r, %r)", af, socktype, proto)
        return None

    if af == socket.AF_INET6 and hasattr(socket, "IPPROTO_IPV6") and hasattr(socket, "IPV6_V6ONLY"):
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)

    try:
        sock.bind(bind_addr)
    except OSError as err:
        sock.close()
        if err.errno == errno.EADDRNOTAVAIL:
            logger.debug("Skipping unavailable UDP bind address %r", bind_addr)
            return None
        raise

    sock.settimeout(0.0)
    return sock


async def _start_udp_server(
    factory: Callable[[], asyncio.DatagramProtocol],
    host: str,
    port: int,
) -> _UDPServer:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(
        host or None,
        port,
        type=socket.SOCK_DGRAM,
        flags=socket.AI_PASSIVE,
    )
    unique_infos = list(
        dict.fromkeys((af, socktype, proto, sa) for af, socktype, proto, _, sa in infos)
    )

    sockets: list[socket.socket] = []
    transports: list[asyncio.DatagramTransport] = []
    bound_port: int | None = None
    completed = False
    try:
        for af, socktype, proto, sa in unique_infos:
            bind_addr = (sa[0], bound_port, *sa[2:]) if port == 0 and bound_port is not None else sa
            sock = _bind_udp_socket(af, socktype, proto, bind_addr)
            if sock is None:
                continue
            sockets.append(sock)
            if bound_port is None:
                bound_port = sock.getsockname()[1]

        if not sockets:
            raise OSError(f"Could not bind UDP socket on any address for {host!r}:{port}")

        for sock in sockets:
            transport, _ = await loop.create_datagram_endpoint(factory, sock=sock)
            transports.append(transport)
            bound_host, actual_port = transport.get_extra_info("sockname")[:2]
            logger.info("Listening on UDP %s:%d", bound_host, actual_port)

        completed = True
    finally:
        if not completed:
            for transport in transports:
                transport.close()
            for sock in sockets[len(transports) :]:
                sock.close()

    return _UDPServer(transports)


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
        close_timeout: float = TCP_CLOSE_TIMEOUT,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.addr = addr
        self.queue = queue
        self.max_msg_len = max_msg_len
        self.read_timeout = read_timeout
        self.connection_timeout = connection_timeout
        self.close_timeout = close_timeout
        self.max_in_flight = max_in_flight

        self.resp_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.closed = False
        self._abort = False
        self.read_done = False
        self.in_flight = 0
        self._writer_task: asyncio.Task[None] | None = None

    def request_close(self, *, abort: bool = False) -> None:
        if abort:
            self._abort = True
        if not self.closed:
            self.closed = True
            if self._writer_task is not None and self._writer_task is not asyncio.current_task():
                self._writer_task.cancel()
        if abort:
            self.writer.transport.abort()
        else:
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
            try:
                msg_len = Packet.parse_header(header, max_msg_len=self.max_msg_len)
            except PacketError as exc:
                logger.debug("TCP %s %s, closing", self.addr, exc)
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
            self.request_close(abort=True)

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
            try:
                self.queue.put_nowait(
                    WireRequest(data=packet, protocol="tcp", complete=self.complete)
                )
            except asyncio.QueueFull:
                self.in_flight -= 1
                logger.debug("Server queue full, closing TCP %s", self.addr)
                self.request_close()
                return

    async def run(self) -> None:
        self._writer_task = asyncio.create_task(self._writer_loop())
        try:
            async with asyncio.timeout(self.connection_timeout):
                await self._reader_loop()
                if not self.closed:
                    with contextlib.suppress(asyncio.CancelledError):
                        await self._writer_task
        except TimeoutError:
            self._abort = True
            logger.debug("TCP %s connection timed out, closing", self.addr)
        finally:
            graceful = not self.closed and not self._abort
            self.closed = True
            self._writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._writer_task
            await _close_stream(
                self.writer,
                timeout=min(self.close_timeout, self.connection_timeout),
                abort=not graceful,
            )


async def _close_stream(
    writer: asyncio.StreamWriter,
    *,
    timeout: float = TCP_CLOSE_TIMEOUT,
    abort: bool = False,
) -> None:
    if abort:
        writer.transport.abort()
    else:
        writer.close()
    try:
        async with asyncio.timeout(timeout):
            await writer.wait_closed()
    except TimeoutError:
        writer.transport.abort()
        with contextlib.suppress(OSError, TimeoutError):
            async with asyncio.timeout(timeout):
                await writer.wait_closed()
    except OSError:
        pass


class _TCPServer:
    def __init__(
        self,
        server: asyncio.AbstractServer,
        connections: set[_TCPConnection],
        on_close: Callable[[], None],
    ) -> None:
        self._server = server
        self._connections = connections
        self._on_close = on_close

    @property
    def sockets(self) -> tuple[socket.socket, ...]:
        return tuple(self._server.sockets)

    def close(self) -> None:
        self._on_close()
        self._server.close()
        for conn in list(self._connections):
            conn.request_close(abort=True)

    async def wait_closed(self) -> None:
        await self._server.wait_closed()


async def _start_tcp_server(
    queue: asyncio.Queue[WireRequest],
    host: str,
    port: int,
    *,
    max_msg_len: int = TCP_MAX_MSG_LEN,
    read_timeout: float = TCP_READ_TIMEOUT,
    connection_timeout: float = TCP_CONNECTION_TIMEOUT,
    close_timeout: float = TCP_CLOSE_TIMEOUT,
    max_in_flight: int = TCP_MAX_IN_FLIGHT,
    max_connections: int = TCP_MAX_CONNECTIONS,
) -> _TCPServer:
    active_connections = 0
    connections: set[_TCPConnection] = set()
    closing = False

    def mark_closing() -> None:
        nonlocal closing
        closing = True

    async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal active_connections
        if closing:
            await _close_stream(writer, timeout=close_timeout, abort=True)
            return

        addr = writer.get_extra_info("peername")
        if addr is None:
            logger.warning("TCP connection with no peername, closing")
            await _close_stream(writer, timeout=close_timeout, abort=True)
            return

        if active_connections >= max_connections:
            logger.warning("TCP connection limit reached (%d), closing %s", max_connections, addr)
            await _close_stream(writer, timeout=close_timeout, abort=True)
            return

        active_connections += 1
        conn = _TCPConnection(
            reader,
            writer,
            addr,
            queue,
            max_msg_len=max_msg_len,
            read_timeout=read_timeout,
            connection_timeout=connection_timeout,
            close_timeout=close_timeout,
            max_in_flight=max_in_flight,
        )
        connections.add(conn)
        try:
            await conn.run()
        finally:
            connections.discard(conn)
            active_connections -= 1

    server = await asyncio.start_server(handle_tcp, host or None, port)
    for sock in server.sockets:
        bound_host, bound_port = sock.getsockname()[:2]
        logger.info("Listening on TCP %s:%d", bound_host, bound_port)
    return _TCPServer(server, connections, mark_closing)
