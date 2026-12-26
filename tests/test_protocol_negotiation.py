import pytest

from roughly import client, server
from roughly.shared import DRAFT_VERSION_ZERO, RFC_VERSION

DRAFT_12 = DRAFT_VERSION_ZERO | 12
DRAFT_14 = DRAFT_VERSION_ZERO | 14
DRAFT_15 = DRAFT_VERSION_ZERO | 15


@pytest.mark.parametrize(
    ("client_versions", "server_versions", "expected"),
    [
        # RFC preference is independent of the order of offered versions.
        ((1, 0x8000000C), (1, 0x8000000C), 1),
        ((0x8000000C, 1), (1, 0x8000000C), 1),
        # RFC must be supported by both parties.
        ((0x8000000C,), (1, 0x8000000C), 0x8000000C),
        ((1, 0x8000000C), (0x8000000C,), 0x8000000C),
        ((1,), (0x8000000C,), None),
        # Preserve highest-common-draft fallback.
        ((0x8000000A, 0x8000000C, 0x8000000F), (0x8000000A, 0x8000000C), 0x8000000C),
    ],
)
def test_version_preference(
    client_versions: tuple[int, ...], server_versions: tuple[int, ...], expected: int | None
) -> None:
    assert server.select_version(client_versions, frozenset(server_versions)) == expected


@pytest.mark.parametrize(
    ("client_versions", "server_versions", "expected"),
    [
        pytest.param(None, None, RFC_VERSION, id="defaults-negotiate-rfc"),
        pytest.param(None, (DRAFT_12,), DRAFT_12, id="draft-only-server"),
        pytest.param((DRAFT_14, DRAFT_15), None, DRAFT_15, id="client-offers-two-drafts"),
        *(
            pytest.param(
                (DRAFT_VERSION_ZERO | draft,), None, DRAFT_VERSION_ZERO | draft, id=f"draft-{draft}"
            )
            for draft in (10, 11, 12, 13, 14, 15)
        ),
    ],
)
def test_negotiated_version_roundtrip(
    client_versions: tuple[int, ...] | None,
    server_versions: tuple[int, ...] | None,
    expected: int,
) -> None:
    async def noop(result: bytes | server.DropAction) -> None:
        del result

    srv = server.Server.create(versions=server_versions)
    raw = client.build_request(versions=client_versions).dump()
    response = srv.handle_batch((server.WireRequest(data=raw, protocol="udp", complete=noop),))[0]
    assert isinstance(response, bytes)
    verified = client.VerifiableResponse.from_packet(raw=response, request=raw)
    assert verified.version == expected
    assert verified.verify(server.public_key_bytes(srv.long_term_key))
