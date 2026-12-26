"""Tests for multi-request batching: Merkle trees, cross-group routing, BatchUDPHandler."""

from __future__ import annotations

import asyncio
import os
from contextlib import suppress

import pytest

import roughly.client
import roughly.server
from roughly.shared import DRAFT_VERSION_ZERO, ProtocolProfile

VERS_11 = (DRAFT_VERSION_ZERO | 10, DRAFT_VERSION_ZERO | 11)
VERS_15 = tuple(roughly.server.build_supported_versions(12, 15))


def make_request(versions: tuple[int, ...]) -> bytes:
    return roughly.client.build_request(versions=versions).dump()


async def _noop(result: bytes | roughly.server.DropAction) -> None:
    del result


def wire_udp(data: bytes) -> roughly.server.WireRequest:
    return roughly.server.WireRequest(data=data, protocol="udp", complete=_noop)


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
async def test_batch_refreshes_expired_delegation() -> None:
    now = 1_800_000_000

    class ClockedServer(roughly.server.Server):
        @staticmethod
        def get_time() -> int:
            return now

    server = ClockedServer.create(validity_seconds=10)
    original_key = roughly.server.public_key_bytes(server.certificates.delegated_key)
    replies: asyncio.Queue[bytes | roughly.server.DropAction] = asyncio.Queue()
    task = asyncio.create_task(server._batch_processor(window_ms=0))

    async def request() -> roughly.client.VerifiableResponse:
        raw = make_request(VERS_15)
        await server.queue.put(
            roughly.server.WireRequest(data=raw, protocol="udp", complete=replies.put)
        )
        reply = await asyncio.wait_for(replies.get(), timeout=1)
        return verify_batch(server, [raw], [reply])[0]

    try:
        now = server.certificates.expiry
        assert (await request()).certificate.delegation.public_key == original_key

        now += 1
        refreshed = (await request()).certificate.delegation
        assert refreshed.public_key != original_key
        assert (refreshed.min_time, refreshed.max_time) == (now, now + 10)
        assert (await request()).certificate.delegation == refreshed
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
@pytest.mark.parametrize(("size", "window_ms"), [(1, 2.0), (4, 20.0)])
async def test_udp_batch(size: int, window_ms: float) -> None:
    server = roughly.server.Server.create()
    raws = [make_request(VERS_15) for _ in range(size)]

    transport = await roughly.server._start_udp_server(
        lambda: roughly.server.UDPHandler(server),
        host="127.0.0.1",
        port=0,
    )
    batch_task = asyncio.create_task(server._batch_processor(window_ms=window_ms))
    try:
        loop = asyncio.get_running_loop()
        recv_transport, protocol = await loop.create_datagram_endpoint(
            roughly.client.QueueDatagramProtocol,
            remote_addr=transport.get_extra_info("sockname"),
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
    finally:
        batch_task.cancel()
        with suppress(asyncio.CancelledError):
            await batch_task
        transport.close()
