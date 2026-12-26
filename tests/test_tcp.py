"""Tests for TCP server framing, pipelining, DropAction semantics, and DoS limits."""

from __future__ import annotations

import asyncio
import contextlib
import os
import struct
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from click.testing import CliRunner

from roughly import cli, client, server, tags, transports
from roughly.errors import PacketError
from roughly.models import Packet
from roughly.shared import PACKET_SIZE, ROUGHTIM
from tests.helpers import run_tcp_server

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


async def read_packet(reader: asyncio.StreamReader, *, timeout: float = 2.0) -> bytes:
    async with asyncio.timeout(timeout):
        header = await reader.readexactly(Packet.header_size)
        magic, msg_len = struct.unpack("<QI", header)
        assert magic == Packet.magic
        body = await reader.readexactly(msg_len)
        return header + body


async def assert_eof(reader: asyncio.StreamReader, *, timeout: float = 2.0) -> None:
    async with asyncio.timeout(timeout):
        data = await reader.read(1)
    assert data == b"", f"Expected connection close (EOF), got {data!r}"


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_tcp_roundtrip_and_small_request() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    request = client.build_request(pad=False).dump()
    assert len(request) < 1024

    async with run_tcp_server(srv) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            writer.write(request)
            await writer.drain()
            raw = await read_packet(reader)
        finally:
            await _close_writer(writer)

    assert len(raw) > len(request)
    verified = client.VerifiableResponse.from_packet(raw=raw, request=request)
    assert verified.verify(pubkey)


@pytest.mark.asyncio
async def test_tcp_pipelined_requests_and_clean_eof_drain() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    requests = [client.build_request(pad=False).dump() for _ in range(4)]

    async with run_tcp_server(srv, window_ms=20.0) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            for req in requests:
                writer.write(req)
            await writer.drain()
            writer.write_eof()

            responses = [await read_packet(reader) for _ in requests]
            await assert_eof(reader)
        finally:
            await _close_writer(writer)

    verified = [
        client.VerifiableResponse.from_packet(raw=resp, request=req)
        for req, resp in zip(requests, responses, strict=True)
    ]
    for resp in verified:
        assert resp.verify(pubkey)
    assert len({resp.signed_response.root for resp in verified}) == 1


@pytest.mark.asyncio
async def test_mixed_udp_and_tcp_share_merkle_batch() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    udp_req = client.build_request().dump()
    tcp_req = client.build_request(pad=False).dump()

    udp_transport = await server._start_udp_server(
        lambda: server.UDPHandler(srv), host="127.0.0.1", port=0
    )
    udp_addr = udp_transport.get_extra_info("sockname")
    tcp_server = await server._start_tcp_server(srv.queue, "127.0.0.1", 0)
    tcp_host, tcp_port = tcp_server.sockets[0].getsockname()[:2]
    batch_task = asyncio.create_task(srv._batch_processor(window_ms=30.0))

    try:
        loop = asyncio.get_running_loop()
        client_transport, protocol = await loop.create_datagram_endpoint(
            client.QueueDatagramProtocol, remote_addr=udp_addr
        )
        reader, writer = await asyncio.open_connection(tcp_host, tcp_port)
        try:
            client_transport.sendto(udp_req)
            writer.write(tcp_req)
            await writer.drain()

            udp_raw, tcp_raw = await asyncio.gather(
                asyncio.wait_for(protocol.recv(), timeout=2.0),
                read_packet(reader),
            )
        finally:
            client_transport.close()
            await _close_writer(writer)
    finally:
        tcp_server.close()
        batch_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await batch_task
        await tcp_server.wait_closed()
        udp_transport.close()

    udp_resp = client.VerifiableResponse.from_packet(raw=udp_raw, request=udp_req)
    tcp_resp = client.VerifiableResponse.from_packet(raw=tcp_raw, request=tcp_req)
    assert udp_resp.verify(pubkey)
    assert tcp_resp.verify(pubkey)
    assert udp_resp.signed_response.root == tcp_resp.signed_response.root


def _ignored_tcp_requests() -> list[tuple[str, bytes]]:
    unknown_srv = client.build_request(public_key=os.urandom(32)).dump()

    missing_nonc = client.build_request(pad=False)
    missing_nonc.message.tags = [t for t in missing_nonc.message.tags if t.tag != tags.NONC]

    return [
        ("unknown-srv", unknown_srv),
        ("missing-nonc", missing_nonc.dump()),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(("name", "ignored"), _ignored_tcp_requests(), ids=lambda x: x)
async def test_tcp_ignore_keeps_connection_open(name: str, ignored: bytes) -> None:
    del name
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    valid = client.build_request(pad=False).dump()

    async with run_tcp_server(srv) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            writer.write(ignored)
            await writer.drain()
            # Follow immediately with a valid request on the same connection.
            writer.write(valid)
            await writer.drain()
            raw = await read_packet(reader)
        finally:
            await _close_writer(writer)

    assert client.VerifiableResponse.from_packet(raw=raw, request=valid).verify(pubkey)


def _closed_tcp_payloads() -> list[tuple[str, bytes]]:
    bad_magic = struct.pack("<QI", 0xDEADBEEF, 0)
    oversized = struct.pack("<QI", ROUGHTIM, transports.TCP_MAX_MSG_LEN + 1)
    truncated = struct.pack("<QI", ROUGHTIM, 64) + b"\x00" * 10
    bad_format = struct.pack("<QI", ROUGHTIM, 4) + struct.pack("<I", 0)
    wrong_nonce = client.build_request(nonce=os.urandom(16), pad=False).dump()

    return [
        ("bad-magic", bad_magic),
        ("oversized", oversized),
        ("truncated", truncated),
        ("bad-format", bad_format),
        ("wrong-nonce", wrong_nonce),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(("name", "payload"), _closed_tcp_payloads(), ids=lambda x: x)
async def test_tcp_close_on_protocol_errors(name: str, payload: bytes) -> None:
    srv = server.Server.create()
    async with run_tcp_server(srv) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            writer.write(payload)
            await writer.drain()
            if name == "truncated":
                writer.write_eof()
            await assert_eof(reader)
        finally:
            await _close_writer(writer)


@pytest.mark.asyncio
async def test_tcp_read_timeout_closes_connection() -> None:
    srv = server.Server.create()
    async with run_tcp_server(srv, read_timeout=0.05) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            # Trickle a partial header and stall.
            writer.write(struct.pack("<Q", ROUGHTIM))
            await writer.drain()
            await assert_eof(reader, timeout=1.0)
        finally:
            await _close_writer(writer)


@pytest.mark.asyncio
async def test_tcp_connection_timeout_closes_connection() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    async with run_tcp_server(srv, read_timeout=0.5, connection_timeout=0.12) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            req = client.build_request(pad=False).dump()
            writer.write(req)
            await writer.drain()
            resp = await read_packet(reader)
            assert client.VerifiableResponse.from_packet(raw=resp, request=req).verify(pubkey)
            await assert_eof(reader, timeout=1.0)
        finally:
            await _close_writer(writer)


@pytest.mark.asyncio
async def test_tcp_max_in_flight_overflow_closes_connection() -> None:
    srv = server.Server.create()
    max_in_flight = 2
    # Do not start batch_processor so requests remain in flight.
    tcp_server = await server._start_tcp_server(
        srv.queue, "127.0.0.1", 0, max_in_flight=max_in_flight
    )
    host, port = tcp_server.sockets[0].getsockname()[:2]
    try:
        reader, writer = await asyncio.open_connection(host, port)
        try:
            for _ in range(max_in_flight + 1):
                writer.write(client.build_request(pad=False).dump())
            await writer.drain()
            await assert_eof(reader, timeout=1.0)
        finally:
            await _close_writer(writer)
    finally:
        tcp_server.close()
        await tcp_server.wait_closed()


@pytest.mark.asyncio
async def test_tcp_max_connections_rejects_excess() -> None:
    srv = server.Server.create()
    async with run_tcp_server(srv, max_connections=1, read_timeout=1.0) as (host, port):
        first_reader, first_writer = await asyncio.open_connection(host, port)
        second_reader, second_writer = await asyncio.open_connection(host, port)
        try:
            await assert_eof(second_reader, timeout=1.0)
            req = client.build_request(pad=False).dump()
            first_writer.write(req)
            await first_writer.drain()
            raw = await read_packet(first_reader)
            assert client.VerifiableResponse.from_packet(raw=raw, request=req).verify(
                server.public_key_bytes(srv.long_term_key)
            )
        finally:
            await _close_writer(first_writer)
            await _close_writer(second_writer)


@pytest.mark.asyncio
async def test_tcp_batch_exception_closes_connection_cleanly() -> None:
    srv = server.Server.create()
    async with run_tcp_server(srv) as (host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            with patch.object(srv, "handle_batch", side_effect=RuntimeError("boom")):
                writer.write(client.build_request(pad=False).dump())
                await writer.drain()
                await assert_eof(reader, timeout=1.0)
        finally:
            await _close_writer(writer)


@pytest.mark.asyncio
async def test_tcp_client_disconnect_while_queued_does_not_break_batcher() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)

    async with run_tcp_server(srv, window_ms=30.0) as (host, port):
        _, writer1 = await asyncio.open_connection(host, port)
        writer1.write(client.build_request(pad=False).dump())
        await writer1.drain()
        await _close_writer(writer1)

        reader2, writer2 = await asyncio.open_connection(host, port)
        try:
            req2 = client.build_request(pad=False).dump()
            writer2.write(req2)
            await writer2.drain()
            raw2 = await read_packet(reader2)
        finally:
            await _close_writer(writer2)

    assert client.VerifiableResponse.from_packet(raw=raw2, request=req2).verify(pubkey)


@contextlib.contextmanager
def _stub_transports() -> Iterator[tuple[MagicMock, MagicMock, AsyncMock, AsyncMock]]:
    udp_transport = MagicMock()
    udp_transport.get_extra_info.return_value = ("127.0.0.1", 5319)
    tcp_server = MagicMock()
    tcp_server.wait_closed = AsyncMock()
    mock_udp = AsyncMock(return_value=udp_transport)
    mock_tcp = AsyncMock(return_value=tcp_server)
    with (
        patch.object(server, "_start_udp_server", mock_udp),
        patch.object(server, "_start_tcp_server", mock_tcp),
    ):
        yield udp_transport, tcp_server, mock_udp, mock_tcp


@pytest.mark.asyncio
async def test_server_serve_respects_tcp_false() -> None:
    srv = server.Server.create()
    with _stub_transports() as (_, _, mock_udp, mock_tcp):
        task = asyncio.create_task(srv.serve("127.0.0.1", [0], tcp=False))
        await asyncio.sleep(0.02)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    mock_udp.assert_awaited_once()
    mock_tcp.assert_not_awaited()


@pytest.mark.asyncio
async def test_server_serve_multiple_ports() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    bound_ports: list[int] = []
    ready = asyncio.Event()

    real_start_udp = server._start_udp_server

    async def capture_udp(
        factory: Callable[[], asyncio.DatagramProtocol], host: str, port: int
    ) -> asyncio.DatagramTransport:
        transport = await real_start_udp(factory, host, port)
        bound_ports.append(transport.get_extra_info("sockname")[1])
        if len(bound_ports) == 2:
            ready.set()
        return transport

    with patch.object(server, "_start_udp_server", capture_udp):
        task = asyncio.create_task(srv.serve("127.0.0.1", [0, 0], tcp=True))
        try:
            await asyncio.wait_for(ready.wait(), timeout=2.0)
            await asyncio.sleep(0.02)
            assert len(set(bound_ports)) == 2

            resp = await client.send_request("127.0.0.1", bound_ports[0], pubkey)
            assert resp.signed_response.radius > 0

            tcp_resp = await client.send_request(
                "127.0.0.1", bound_ports[1], pubkey, protocol="tcp"
            )
            assert tcp_resp.signed_response.radius > 0
            assert len(tcp_resp.request) < PACKET_SIZE
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


@pytest.mark.asyncio
async def test_server_serve_rejects_empty_ports() -> None:
    srv = server.Server.create()
    with pytest.raises(ValueError, match="At least one port"):
        await srv.serve("127.0.0.1", [])


@pytest.mark.asyncio
async def test_server_serve_cleans_up_on_bind_failure() -> None:
    srv = server.Server.create()
    with _stub_transports() as (udp_transport, tcp_server, mock_udp, _):
        mock_udp.side_effect = [udp_transport, OSError("address in use")]
        with pytest.raises(OSError, match="address in use"):
            await srv.serve("127.0.0.1", [5319, 2002], tcp=True)

    udp_transport.close.assert_called_once()
    tcp_server.close.assert_called_once()
    tcp_server.wait_closed.assert_awaited_once()


@pytest.mark.parametrize(
    ("args", "env", "expected_ports", "expected_tcp", "expected_output"),
    [
        (["serve", "--no-tcp", "--port", "5319"], None, (5319,), False, "0.0.0.0:5319"),
        (
            ["serve", "--port", "5319", "-p", "2002"],
            None,
            (5319, 2002),
            True,
            "0.0.0.0:5319, 0.0.0.0:2002",
        ),
        (["serve"], {"ROUGHLY_PORT": "5319 2002"}, (5319, 2002), True, "0.0.0.0:5319, 0.0.0.0:2002"),
    ],
    ids=["no-tcp", "multi-flag", "multi-env"],
)
def test_cli_serve_options(
    args: list[str],
    env: dict[str, str] | None,
    expected_ports: tuple[int, ...],
    *,
    expected_tcp: bool,
    expected_output: str,
) -> None:
    runner = CliRunner()
    serve_mock = AsyncMock()
    with patch.object(server.Server, "serve", serve_mock):
        result = runner.invoke(cli.cli, args, env=env)
    assert result.exit_code == 0, result.output
    assert expected_output in result.output
    serve_mock.assert_awaited_once_with("0.0.0.0", expected_ports, tcp=expected_tcp)  # noqa: S104


def test_build_request_padding() -> None:
    padded = client.build_request()
    unpadded = client.build_request(pad=False)

    assert len(padded.dump()) == PACKET_SIZE
    assert any(t.tag == tags.ZZZZ for t in padded.message.tags)
    assert len(unpadded.dump()) < PACKET_SIZE
    assert all(t.tag != tags.ZZZZ for t in unpadded.message.tags)
    unpadded_tags = [t.tag for t in unpadded.message.tags]
    assert unpadded_tags == sorted(unpadded_tags)


@pytest.mark.asyncio
async def test_client_send_request_tcp() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)

    async with run_tcp_server(srv) as (host, port):
        response = await client.send_request(host, port, pubkey, protocol="tcp")

    assert len(response.request) < PACKET_SIZE
    assert len(response.raw) > len(response.request)
    assert response.signed_response.radius > 0


@pytest.mark.asyncio
async def test_client_send_request_rejects_invalid_protocol() -> None:
    with pytest.raises(ValueError, match="Unsupported transport protocol"):
        await client.send_request("127.0.0.1", 5319, os.urandom(32), protocol=cast(Any, "sctp"))
    with pytest.raises(ValueError, match="Unsupported transport protocol"):
        await transports.send_packet("127.0.0.1", 5319, b"", protocol=cast(Any, "sctp"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "reply"),
    [
        ("empty-eof", b""),
        ("truncated-header", b"ROUG"),
        ("bad-magic", struct.pack("<QI", 0xDEADBEEF, 0)),
        ("oversized", struct.pack("<QI", ROUGHTIM, transports.TCP_MAX_MSG_LEN + 1)),
        ("truncated-body", struct.pack("<QI", ROUGHTIM, 64) + b"\x00" * 10),
    ],
    ids=lambda x: x,
)
async def test_client_tcp_rejects_malformed_stream(name: str, reply: bytes) -> None:
    del name

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            await reader.read(4096)
            if reply:
                writer.write(reply)
                await writer.drain()
        await _close_writer(writer)

    fake_server = await asyncio.start_server(handle, "127.0.0.1", 0)
    host, port = fake_server.sockets[0].getsockname()[:2]
    try:
        with pytest.raises(PacketError):
            await client.send_request(host, port, os.urandom(32), protocol="tcp")
    finally:
        fake_server.close()
        await fake_server.wait_closed()
