from __future__ import annotations

import base64
import contextlib
import hashlib
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
import pytest_asyncio

from roughly import client, ecosystem, server
from roughly.errors import RoughtimeError
from roughly.shared import DRAFT_VERSION_ZERO, MICROSECONDS_PER_SECOND, RFC_VERSION
from tests.helpers import run_tcp_server, run_udp_server

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, AsyncIterator


@contextlib.asynccontextmanager
async def run_server(
    versions: tuple[int, ...] | None = None,
) -> AsyncIterator[ecosystem.Server]:
    config = server.Server.create(versions=versions)
    async with run_udp_server(config) as (host, port):
        yield ecosystem.Server(
            name=f"localhost-{port}",
            version=versions[0] if versions else RFC_VERSION,
            public_key_type="ed25519",
            public_key=server.public_key_bytes(config.long_term_key),
            addresses=[ecosystem.Address("udp", f"{host}:{port}")],
        )


@pytest_asyncio.fixture
async def measurement_servers() -> AsyncGenerator[list[ecosystem.Server]]:
    async with contextlib.AsyncExitStack() as stack:
        yield [await stack.enter_async_context(run_server()) for _ in range(3)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("version", "use_generator"),
    [(None, False), (RFC_VERSION, True), (DRAFT_VERSION_ZERO | 7, False)],
)
async def test_server_and_client(version: int | None, *, use_generator: bool) -> None:
    now = 1_800_000_000
    draft_7, draft_12 = DRAFT_VERSION_ZERO | 7, DRAFT_VERSION_ZERO | 12
    server_versions = (draft_7, draft_12) if version == draft_7 else None
    with patch.object(server.Server, "get_time", return_value=now):
        async with run_server(versions=server_versions) as target:
            host, port = target.addresses[0].address.split(":")
            versions = (
                (v for v in (version,))
                if use_generator and version is not None
                else ((version,) if version is not None else None)
            )
            resp = await client.send_request(host, int(port), target.public_key, versions=versions)
            if version == draft_7:
                r12 = await client.send_request(
                    host, int(port), target.public_key, versions=(draft_12,)
                )
                assert r12.signed_response.midpoint == now
    assert (len(resp.nonce), resp.signed_response.midpoint, resp.signed_response.radius) == (
        32,
        now,
        3,
    )
    assert (resp.certificate.delegation.min_time, resp.certificate.delegation.max_time) == (
        now,
        now + server.CERT_VALIDITY,
    )
    if version == draft_7:
        assert resp.version == draft_7
        assert resp.time_bounds_us() == (
            (now - 3) * MICROSECONDS_PER_SECOND,
            (now + 3) * MICROSECONDS_PER_SECOND,
        )


@pytest.mark.asyncio
async def test_ecosystem() -> None:
    async with contextlib.AsyncExitStack() as stack:
        candidates = [await stack.enter_async_context(run_server()) for _ in range(4)]
        for target in candidates[:2]:
            target.name = f"shared#{target.name}"
        selected = await ecosystem.pick_servers(candidates)
        assert len(selected) == len({s.public_key for s in selected}) == 3
        assert candidates[2] in selected
        assert candidates[3] in selected
        responses = await ecosystem.query_servers(selected)
        assert len(responses) == 6
        assert [target for target, _, _ in responses] == selected * 2
        assert len({rand for _, _, rand in responses}) == 6
        previous = None
        for target, response, rand in responses:
            assert response.verify(target.public_key)
            assert len(rand) == 32
            expected = (
                rand if previous is None else hashlib.sha512(previous.raw + rand).digest()[:32]
            )
            assert response.nonce == expected
            previous = response
        report = ecosystem.malfeasance_report(responses)
        assert not ecosystem.confirm_malfeasance(report)


@pytest.mark.asyncio
async def test_measurement_requires_three_distinct_keys() -> None:
    async with run_server() as target:
        with pytest.raises(RoughtimeError, match="three reachable servers"):
            await ecosystem.pick_servers([target])
        with pytest.raises(RoughtimeError, match="Duplicate public key"):
            await ecosystem.pick_servers([target] * 2)
        with pytest.raises(RoughtimeError, match="three servers"):
            await ecosystem.query_servers([target] * 3)


@pytest.mark.asyncio
async def test_measurement_groups_by_operator_and_rejects_duplicate_keys(
    measurement_servers: list[ecosystem.Server],
) -> None:
    first, second, third = measurement_servers
    first.name = f"shared#{first.name}"
    second.name = f"shared#{second.name}"
    with pytest.raises(RoughtimeError, match="three distinct operator or key groups"):
        await ecosystem.pick_servers([first, second, third])

    duplicate = replace(first, name="other#alternate", addresses=[])
    with pytest.raises(RoughtimeError, match="Duplicate public key"):
        await ecosystem.pick_servers([duplicate, first, second, third])


@pytest.mark.asyncio
async def test_addresses_are_alternatives_and_failed_measurements_abort(
    measurement_servers: list[ecosystem.Server],
) -> None:
    target = measurement_servers[0]
    address = target.addresses[0]
    target.addresses = [ecosystem.Address("udp", "invalid"), address, address]
    with patch.object(ecosystem, "send_request", wraps=client.send_request) as send:
        responses = await ecosystem.query_servers(measurement_servers)
    assert send.await_count == len(responses) == 6

    with (
        patch.object(ecosystem, "send_request", side_effect=TimeoutError),
        pytest.raises(RoughtimeError, match="Failed to query"),
    ):
        await ecosystem.query_servers(measurement_servers)


@pytest.mark.asyncio
async def test_malfeasance_report_format_and_optional_first_rand(
    measurement_servers: list[ecosystem.Server],
) -> None:
    responses = await ecosystem.query_servers(measurement_servers)
    report = ecosystem.malfeasance_report(iter(responses))

    assert set(report) == {"responses"}
    assert len(report["responses"]) == 6
    for entry, (target, response, rand) in zip(report["responses"], responses, strict=True):
        assert set(entry) == {"rand", "publicKey", "request", "response"}
        assert base64.b64decode(entry["rand"]) == rand
        assert base64.b64decode(entry["publicKey"]) == target.public_key
        assert base64.b64decode(entry["request"]) == response.request
        assert base64.b64decode(entry["response"]) == response.raw

    del report["responses"][0]["rand"]
    assert not ecosystem.confirm_malfeasance(report)
    report["responses"][1]["rand"] = report["responses"][2]["rand"]
    with pytest.raises(ecosystem.BadReport, match="Invalid nonce chaining"):
        ecosystem.confirm_malfeasance(report)
    report["responses"][1]["rand"] = ""
    with pytest.raises(ecosystem.BadReport, match="Invalid rand length"):
        ecosystem.confirm_malfeasance(report)
    del report["responses"][1]["rand"]
    with pytest.raises(ecosystem.BadReport, match="Missing rand"):
        ecosystem.confirm_malfeasance(report)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("offsets", "detected"),
    [
        ((1, 3, 5, 7, 9, 11), False),  # Advancing time, disjoint first and last intervals.
        ((7, 4, 1, 4, 7, 10), False),  # Earlier lower bound equals later upper bound.
        ((8, 5, 2, 1, 4, 7), True),  # Only a non-adjacent pair across passes disagrees.
    ],
)
async def test_signed_causal_order(
    measurement_servers: list[ecosystem.Server], offsets: tuple[int, ...], *, detected: bool
) -> None:
    start = server.Server.get_time()
    readings = iter(offsets)

    async def query_at_time(*args: Any, **kwargs: Any) -> client.VerifiableResponse:
        with patch.object(server.Server, "get_time", return_value=start + next(readings)):
            return await client.send_request(*args, **kwargs)

    with patch.object(ecosystem, "send_request", query_at_time):
        responses = await ecosystem.query_servers(measurement_servers)
    assert ecosystem.responses_consistent(iter(responses)) is not detected
    report = ecosystem.malfeasance_report(responses)
    assert ecosystem.confirm_malfeasance(report) is detected


@pytest.mark.asyncio
async def test_ecosystem_prefers_udp_and_falls_back_to_tcp() -> None:
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)

    async with (
        run_udp_server(srv) as (udp_host, udp_port),
        run_tcp_server(srv) as (tcp_host, tcp_port),
    ):
        # Even when TCP is listed first, UDP is attempted first.
        target = ecosystem.Server(
            name="dual-stack",
            version=RFC_VERSION,
            public_key_type="ed25519",
            public_key=pubkey,
            addresses=[
                ecosystem.Address("tcp", f"{tcp_host}:{tcp_port}"),
                ecosystem.Address("udp", f"{udp_host}:{udp_port}"),
            ],
        )
        with patch.object(ecosystem, "send_request", wraps=client.send_request) as send:
            _, response = await ecosystem._query_server(target, timeout=1.0)
        assert response is not None
        send.assert_awaited_once()
        assert send.await_args is not None
        assert send.await_args.kwargs["protocol"] == "udp"

        # When UDP fails, it falls back to TCP.
        target.addresses = [
            ecosystem.Address("tcp", f"{tcp_host}:{tcp_port}"),
            ecosystem.Address("udp", "invalid"),
        ]
        with patch.object(ecosystem, "send_request", wraps=client.send_request) as send:
            _, response = await ecosystem._query_server(target, timeout=1.0)
        assert response is not None
        send.assert_awaited_once()
        assert send.await_args is not None
        assert send.await_args.kwargs["protocol"] == "tcp"


def test_ecosystem_from_dict_validates_address_protocol() -> None:
    def make_entry(protocol: object) -> dict[str, Any]:
        return {
            "name": "example",
            "version": 1,
            "publicKeyType": "ed25519",
            "publicKey": base64.b64encode(b"\x00" * 32).decode("ascii"),
            "addresses": [{"protocol": protocol, "address": "127.0.0.1:5319"}],
        }

    assert ecosystem.Server.from_dict(make_entry("udp")).addresses[0].protocol == "udp"
    assert ecosystem.Server.from_dict(make_entry("tcp")).addresses[0].protocol == "tcp"

    for bad_protocol in ("UDP", "TCP", "http", "", 123):
        with pytest.raises(ValueError, match="Unsupported address protocol"):
            ecosystem.Server.from_dict(make_entry(bad_protocol))


def test_load_default_ecosystem() -> None:
    servers = ecosystem.load_default_ecosystem()
    assert len(servers) >= ecosystem.MIN_SERVERS
    groups = ecosystem.resolve_groups(servers)
    assert len(set(groups.values())) >= ecosystem.MIN_SERVERS
    for srv in servers:
        assert len(srv.public_key) == ecosystem.ED25519_PUBLIC_KEY_SIZE
        assert srv.addresses


def test_ecosystem_from_dict_does_not_mutate_and_validates_fields() -> None:
    valid_key = base64.b64encode(b"\x11" * 32).decode("ascii")
    entry: dict[str, Any] = {
        "name": "example",
        "version": "1",
        "publicKeyType": "ed25519",
        "publicKey": valid_key,
        "addresses": [{"protocol": "udp", "address": "127.0.0.1:5319"}],
    }
    parsed = ecosystem.Server.from_dict(entry)
    assert parsed.version == RFC_VERSION
    assert entry["version"] == "1"  # Input dict not mutated.

    with pytest.raises(ValueError, match="Unknown Roughtime version"):
        ecosystem.Server.from_dict({**entry, "version": "Unknown-Version"})
    with pytest.raises(ValueError, match="Unsupported Roughtime version"):
        ecosystem.Server.from_dict({**entry, "version": 2})
    with pytest.raises(ValueError, match="Unsupported public key type"):
        ecosystem.Server.from_dict({**entry, "publicKeyType": "rsa"})
    with pytest.raises(ValueError, match="Invalid server name"):
        ecosystem.Server.from_dict({**entry, "name": "#missing-operator"})
    with pytest.raises(ValueError, match="base64"):
        ecosystem.Server.from_dict({**entry, "publicKey": "not!base64!"})
    with pytest.raises(ValueError, match="length"):
        ecosystem.Server.from_dict(
            {**entry, "publicKey": base64.b64encode(b"\x11" * 16).decode("ascii")}
        )


@pytest.mark.asyncio
async def test_query_server_parses_ipv6_and_skips_malformed_addresses() -> None:
    target = ecosystem.Server(
        name="ipv6-test",
        version=RFC_VERSION,
        public_key_type="ed25519",
        public_key=b"\x11" * 32,
        addresses=[
            ecosystem.Address("udp", "2001:db8::1"),
            ecosystem.Address("udp", "[::1]"),
            ecosystem.Address("udp", "[2001:db8::1]:2002"),
        ],
    )
    with patch.object(ecosystem, "send_request", return_value="ok") as send:
        _, result = await ecosystem._query_server(target, timeout=1.0)
    assert result == "ok"
    send.assert_awaited_once_with(
        "2001:db8::1",
        2002,
        target.public_key,
        nonce=None,
        versions=(RFC_VERSION,),
        protocol="udp",
    )
