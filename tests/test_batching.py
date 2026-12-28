"""Tests for multi-request batching: Merkle trees, cross-group routing, BatchUDPHandler."""

from __future__ import annotations

import asyncio
import os
from contextlib import suppress
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import roughly.client
import roughly.server
from roughly.shared import DRAFT_VERSION_ZERO, PACKET_SIZE, ProtocolProfile
from roughly.transports import UDP_MAX_PACKET_SIZE
from tests.helpers import run_udp_server, wire_udp

VERS_11 = (DRAFT_VERSION_ZERO | 10, DRAFT_VERSION_ZERO | 11)
VERS_15 = tuple(roughly.server.build_supported_versions(12, 15))


def make_request(versions: tuple[int, ...]) -> bytes:
    return roughly.client.build_request(versions=versions).dump()


def test_empty_batch() -> None:
    server = roughly.server.Server.create()
    assert server.handle_batch(()) == []


def verify_batch(
    server: roughly.server.Server,
    requests: list[bytes],
    responses: list[bytes | roughly.server.DropAction],
) -> list[roughly.client.VerifiableResponse]:
    public_key = roughly.server.public_key_bytes(server.long_term_key)
    verified: list[roughly.client.VerifiableResponse] = []
    for request, response in zip(requests, responses, strict=True):
        assert isinstance(response, bytes)
        parsed = roughly.client.VerifiableResponse.from_packet(raw=response, request=request)
        assert parsed.verify(public_key)
        verified.append(parsed)
    return verified


@pytest.mark.parametrize("size", [1, 2, 4, 5])
def test_same_group_merkle_proofs(size: int) -> None:
    """A same-version batch shares a Merkle root and gives each request its own index."""
    server = roughly.server.Server.create()
    raws = [make_request(VERS_15) for _ in range(size)]
    responses = verify_batch(server, raws, server.handle_batch([wire_udp(r) for r in raws]))

    assert len({response.signed_response.root for response in responses}) == 1
    assert {response.index for response in responses} == set(range(size))
    assert {len(response.path) for response in responses} == {(size - 1).bit_length()}


@pytest.mark.parametrize(
    "versions",
    [
        (DRAFT_VERSION_ZERO | 10, DRAFT_VERSION_ZERO | 11),
        (DRAFT_VERSION_ZERO | 11, DRAFT_VERSION_ZERO | 10),
        (DRAFT_VERSION_ZERO | 12, DRAFT_VERSION_ZERO | 15),
        (DRAFT_VERSION_ZERO | 15, DRAFT_VERSION_ZERO | 12),
        (1, DRAFT_VERSION_ZERO | 12),
        (DRAFT_VERSION_ZERO | 12, 1),
    ],
)
def test_different_versions_same_group(versions: tuple[int, int]) -> None:
    """Different selected versions share a Merkle tree and produce verifiable responses."""
    server = roughly.server.Server.create(versions=tuple(sorted(versions)))
    profiles = [ProtocolProfile.from_version(version) for version in versions]
    assert profiles[0].key == profiles[1].key
    request_versions = versions * 2
    raws = [make_request((version,)) for version in request_versions]

    responses = verify_batch(server, raws, server.handle_batch([wire_udp(r) for r in raws]))
    signatures: dict[int, set[bytes]] = {}
    for version, response in zip(request_versions, responses, strict=True):
        assert response.version == version
        signatures.setdefault(version, set()).add(response.signature)

    assert len({response.signed_response.root for response in responses}) == 1
    assert len({response.index for response in responses}) == len(raws)
    assert all(len(values) == 1 for values in signatures.values())


@pytest.mark.parametrize(("draft_11_count", "draft_15_count"), [(1, 1), (3, 2)])
def test_cross_group_root_isolation(draft_11_count: int, draft_15_count: int) -> None:
    """Each compatibility group's root covers only its own requests."""
    server = roughly.server.Server.create()
    raws = [make_request(VERS_11) for _ in range(draft_11_count)]
    raws.extend(make_request(VERS_15) for _ in range(draft_15_count))
    responses = verify_batch(server, raws, server.handle_batch([wire_udp(r) for r in raws]))

    draft_11_roots = {response.signed_response.root for response in responses[:draft_11_count]}
    draft_15_roots = {response.signed_response.root for response in responses[draft_11_count:]}
    assert len(draft_11_roots) == len(draft_15_roots) == 1
    assert draft_11_roots.isdisjoint(draft_15_roots)


def test_invalid_requests_yield_drop_actions() -> None:
    """Invalid requests retain their positions in a batch with a valid request."""
    server = roughly.server.Server.create()
    valid = make_request(VERS_15)
    too_small = b"\x00" * 32
    wrong_srv = roughly.client.build_request(versions=VERS_15, public_key=os.urandom(32)).dump()

    responses = server.handle_batch((wire_udp(too_small), wire_udp(valid), wire_udp(wrong_srv)))
    assert len(responses) == 3
    assert responses[0] is roughly.server.DropAction.IGNORE
    assert isinstance(responses[1], bytes)
    assert responses[2] is roughly.server.DropAction.IGNORE


def test_all_invalid_returns_drop_actions() -> None:
    server = roughly.server.Server.create()
    responses = server.handle_batch((wire_udp(b"\x00" * 32), wire_udp(b"\x01" * 64)))
    assert responses == [roughly.server.DropAction.IGNORE, roughly.server.DropAction.IGNORE]


@pytest.mark.parametrize(
    ("versions", "leaf_from_request"),
    [
        pytest.param(VERS_11, False, id="nonce-leaf"),
        pytest.param(VERS_15, True, id="request-leaf"),
    ],
)
def test_single_leaf_root(versions: tuple[int, ...], *, leaf_from_request: bool) -> None:
    raw = make_request(versions)
    request = roughly.server.Request.from_bytes(wire_udp(raw))
    assert request is not None
    profile = ProtocolProfile.from_version(versions[-1])

    root, levels = roughly.server.build_merkle_tree(profile, (request,))

    assert profile.leaf_from_request is leaf_from_request
    assert roughly.server.get_merkle_path(levels, 0) == []
    leaf = raw if leaf_from_request else request.nonce
    assert root == profile.hasher(b"\x00" + leaf)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("offset", "rotated", "direct"),
    [(10, False, False), (11, True, False), (11, True, True), (-1, True, True)],
)
async def test_batch_refreshes_expired_delegation(
    offset: int, *, rotated: bool, direct: bool
) -> None:
    start = 1_800_000_000
    with patch.object(roughly.server.Server, "get_time", return_value=start) as get_time:
        server = roughly.server.Server.create(validity_seconds=10)
        original_key = roughly.server.public_key_bytes(server.certificates.delegated_key)
        get_time.return_value = start + offset
        raw = make_request(VERS_15)
        if direct:
            reply = server.handle_batch([wire_udp(raw)])[0]
        else:
            replies: asyncio.Queue[bytes | roughly.server.DropAction] = asyncio.Queue()
            task = asyncio.create_task(server._batch_processor(window_ms=0))
            try:
                await server.queue.put(roughly.server.WireRequest(raw, "udp", replies.put))
                reply = await asyncio.wait_for(replies.get(), timeout=1)
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

        dele = verify_batch(server, [raw], [reply])[0].certificate.delegation
        assert (dele.public_key != original_key) is rotated
        expected = start + offset if rotated else start
        assert (dele.min_time, dele.max_time) == (expected, expected + 10)
        assert (
            verify_batch(server, [raw], server.handle_batch([wire_udp(raw)]))[
                0
            ].certificate.delegation
            == dele
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(("size", "window_ms"), [(1, 2.0), (4, 20.0)])
async def test_udp_batch(size: int, window_ms: float) -> None:
    server = roughly.server.Server.create()
    raws = [make_request(VERS_15) for _ in range(size)]

    async with run_udp_server(server, window_ms=window_ms) as addr:
        loop = asyncio.get_running_loop()
        recv_transport, protocol = await loop.create_datagram_endpoint(
            roughly.client.QueueDatagramProtocol,
            remote_addr=addr,
        )
        try:
            for raw in raws:
                recv_transport.sendto(raw)
            responses: list[bytes | roughly.server.DropAction] = [
                await asyncio.wait_for(protocol.recv(), timeout=2.0) for _ in raws
            ]
        finally:
            recv_transport.close()

        verified = verify_batch(server, raws, responses)
        assert len({response.signed_response.root for response in verified}) == 1


@pytest.mark.parametrize("bad_validity", [0, -1])
def test_create_rejects_nonpositive_validity_seconds(bad_validity: int) -> None:
    with pytest.raises(ValueError, match="validity_seconds"):
        roughly.server.Server.create(validity_seconds=bad_validity)


@pytest.mark.asyncio
async def test_udp_handler_ipv6_addr_and_error_safety() -> None:
    srv = roughly.server.Server.create()
    handler = roughly.server.UDPHandler(srv)
    transport = MagicMock(is_closing=lambda: False)
    transport.sendto.side_effect = [OSError("unreachable"), None]
    handler.connection_made(transport)
    peer = ("fe80::1", 54321, 0, 2)
    req1 = b"a" * PACKET_SIZE
    req2 = b"b" * PACKET_SIZE
    handler.datagram_received(req1, peer)
    handler.datagram_received(req2, peer)
    await srv.queue.get_nowait().complete(b"r1")
    queued2 = srv.queue.get_nowait()
    await queued2.complete(b"r2")
    assert [c.args for c in transport.sendto.call_args_list] == [(b"r1", peer), (b"r2", peer)]
    handler.connection_lost(None)
    await queued2.complete(b"r3")
    assert handler.transport is None
    assert transport.sendto.call_count == 2


def test_udp_handler_drops_invalid_sizes_and_full_queue() -> None:
    srv = roughly.server.Server.create(max_queue_size=2)
    with pytest.raises(ValueError, match="max_packet_size"):
        roughly.server.UDPHandler(srv, max_packet_size=PACKET_SIZE - 1)

    handler = roughly.server.UDPHandler(srv)
    peer = ("127.0.0.1", 54321)

    handler.datagram_received(b"x" * (PACKET_SIZE - 1), peer)
    handler.datagram_received(b"x" * (UDP_MAX_PACKET_SIZE + 1), peer)
    assert srv.queue.qsize() == 0

    valid = b"x" * PACKET_SIZE
    handler.datagram_received(valid, peer)
    handler.datagram_received(b"y" * UDP_MAX_PACKET_SIZE, peer)
    handler.datagram_received(valid, peer)  # Dropped cleanly when queue is full.
    assert srv.queue.qsize() == 2


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"max_batch_size": 0}, "max_batch_size"),
        ({"max_batch_size": -1}, "max_batch_size"),
        ({"max_batch_size": (1 << roughly.server.MAX_MERKLE_HEIGHT) + 1}, "max_batch_size"),
        ({"max_queue_size": 0}, "max_queue_size"),
        ({"max_queue_size": -5}, "max_queue_size"),
    ],
)
def test_create_rejects_invalid_limits(kwargs: dict[str, int], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        roughly.server.Server.create(**kwargs)


def test_handle_batch_splits_groups_by_max_batch_size() -> None:
    srv = roughly.server.Server.create(max_batch_size=2)
    raws = [make_request(VERS_15) for _ in range(5)]
    responses = verify_batch(srv, raws, srv.handle_batch([wire_udp(r) for r in raws]))

    assert responses[0].signed_response.root == responses[1].signed_response.root
    assert responses[2].signed_response.root == responses[3].signed_response.root
    assert len({r.signed_response.root for r in responses}) == 3
    assert all(len(r.path) <= 1 for r in responses)


@pytest.mark.asyncio
async def test_batch_processor_respects_max_batch_size() -> None:
    srv = roughly.server.Server.create(max_batch_size=3, max_queue_size=10)
    raws = [make_request(VERS_15) for _ in range(7)]
    batch_sizes: list[int] = []
    real_handle_batch = srv.handle_batch

    def spy_handle_batch(
        requests: list[roughly.server.WireRequest],
    ) -> list[bytes | roughly.server.DropAction]:
        batch_sizes.append(len(requests))
        return real_handle_batch(requests)

    replies: asyncio.Queue[bytes | roughly.server.DropAction] = asyncio.Queue()
    for raw in raws:
        srv.queue.put_nowait(roughly.server.WireRequest(raw, "udp", replies.put))

    with patch.object(srv, "handle_batch", side_effect=spy_handle_batch):
        task = asyncio.create_task(srv._batch_processor(window_ms=50.0))
        try:
            got = [await asyncio.wait_for(replies.get(), timeout=1.0) for _ in raws]
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    assert batch_sizes == [3, 3, 1]
    verify_batch(srv, raws, got)


def test_build_merkle_tree_enforces_max_height() -> None:
    profile = ProtocolProfile.from_version(VERS_15[-1])
    with pytest.raises(ValueError, match="empty"):
        roughly.server.build_merkle_tree(profile, ())

    reqs = [
        req
        for _ in range(5)
        if (req := roughly.server.Request.from_bytes(wire_udp(make_request(VERS_15)))) is not None
    ]
    assert len(reqs) == 5
    with pytest.raises(ValueError, match="Merkle tree height 3 exceeds maximum 2"):
        roughly.server.build_merkle_tree(profile, reqs, max_height=2)
    root, levels = roughly.server.build_merkle_tree(profile, reqs[:4], max_height=2)
    assert root
    assert len(levels) == 3


@pytest.mark.asyncio
async def test_batch_processor_survives_complete_exception() -> None:
    srv = roughly.server.Server.create()
    replies: asyncio.Queue[bytes | roughly.server.DropAction] = asyncio.Queue()
    raw1, raw2 = make_request(VERS_15), make_request(VERS_15)
    task = asyncio.create_task(srv._batch_processor(window_ms=0))
    try:
        await srv.queue.put(
            roughly.server.WireRequest(raw1, "udp", AsyncMock(side_effect=RuntimeError("boom")))
        )
        await srv.queue.put(roughly.server.WireRequest(raw2, "udp", replies.put))
        verify_batch(srv, [raw2], [await asyncio.wait_for(replies.get(), timeout=1.0)])
        assert not task.done()
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_server_serve_propagates_batch_processor_crash() -> None:
    srv = roughly.server.Server.create()
    udp = MagicMock()
    with (
        patch.object(roughly.server, "_start_udp_server", AsyncMock(return_value=udp)),
        patch.object(srv, "_batch_processor", AsyncMock(side_effect=RuntimeError("fatal"))),
        pytest.raises(RuntimeError, match="fatal"),
    ):
        await srv.serve("127.0.0.1", [5319], tcp=False)
    udp.close.assert_called_once()
