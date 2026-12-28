import os
import struct

import pytest

from roughly import client, server, tags
from roughly.models import Message, Packet, Tag
from roughly.shared import (
    DRAFT_VERSION_ZERO,
    GOOGLE_ROUGHTIME_VERSION,
    PACKET_SIZE,
    RFC_VERSION,
)
from tests.helpers import wire_udp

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
        # Google Roughtime requires explicit presence in server_versions.
        ((GOOGLE_ROUGHTIME_VERSION,), (RFC_VERSION,), None),
        (
            (GOOGLE_ROUGHTIME_VERSION,),
            (RFC_VERSION, GOOGLE_ROUGHTIME_VERSION),
            GOOGLE_ROUGHTIME_VERSION,
        ),
    ],
)
def test_version_preference(
    client_versions: tuple[int, ...], server_versions: tuple[int, ...], expected: int | None
) -> None:
    assert server.select_version(client_versions, frozenset(server_versions)) == expected


def test_server_gates_google_roughtime_on_versions() -> None:
    google_req = Message(
        [Tag(tags.NONC, os.urandom(64)), Tag(tags.ZZZZ, bytes(PACKET_SIZE - 80))]
    ).to_bytes()

    rfc_only = server.Server.create(versions=(RFC_VERSION,))
    assert rfc_only.handle_batch((wire_udp(google_req),)) == [server.DropAction.IGNORE]

    dual = server.Server.create(versions=(RFC_VERSION, GOOGLE_ROUGHTIME_VERSION))
    (google_resp,) = dual.handle_batch((wire_udp(google_req),))
    assert isinstance(google_resp, bytes)
    assert client.VerifiableResponse.from_packet(raw=google_resp, request=google_req).verify(
        server.public_key_bytes(dual.long_term_key)
    )

    rfc_req = client.build_request(versions=(RFC_VERSION,)).dump()
    (rfc_resp,) = dual.handle_batch((wire_udp(rfc_req),))
    assert isinstance(rfc_resp, bytes)
    parsed_rfc = client.VerifiableResponse.from_packet(raw=rfc_resp, request=rfc_req)
    assert parsed_rfc.signed_response.versions == (RFC_VERSION, GOOGLE_ROUGHTIME_VERSION)
    assert parsed_rfc.verify(server.public_key_bytes(dual.long_term_key))

    # A framed request offering GOOGLE_ROUGHTIME_VERSION must not cross the framing boundary.
    framed_google = Message(
        [
            Tag(tags.VER, struct.pack("<I", GOOGLE_ROUGHTIME_VERSION)),
            Tag(tags.NONC, os.urandom(64)),
        ]
    )
    framed_google.prepare()
    assert dual.handle_batch((wire_udp(Packet(framed_google).dump()),)) == [
        server.DropAction.IGNORE
    ]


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
    srv = server.Server.create(versions=server_versions)
    raw = client.build_request(versions=client_versions).dump()
    response = srv.handle_batch((wire_udp(raw),))[0]
    assert isinstance(response, bytes)
    verified = client.VerifiableResponse.from_packet(raw=response, request=raw)
    assert verified.version == expected
    assert verified.verify(server.public_key_bytes(srv.long_term_key))
