from dataclasses import replace

import pytest

from roughly import client, server, tags
from roughly.errors import FormatError, PacketError, VerificationError
from roughly.models import Packet
from roughly.shared import (
    DRAFT_VERSION_ZERO,
    GOOGLE_ROUGHTIME_VERSION,
    MICROSECONDS_PER_SECOND,
    MJD_UNIX_EPOCH,
    SECONDS_IN_A_DAY,
    ProtocolProfile,
    get_by_tag,
    mjd_to_unix_microseconds,
    partial_sha512,
    unix_microseconds_to_mjd,
    unix_seconds_to_mjd,
)
from tests.helpers import wire_udp


def test_rfc_profile_preserves_wire_version_and_uses_rfc_contexts() -> None:
    profile = ProtocolProfile.from_version(1)
    assert profile.version == 1
    assert profile.response_context == b"Roughtime v1 response signature\x00"
    assert profile.delegation_context == b"Roughtime v1 delegation signature\x00"

    # The remaining protocol parameters match the latest supported draft profile.
    draft = ProtocolProfile.from_version(DRAFT_VERSION_ZERO | 15)
    assert profile == replace(
        draft,
        version=1,
        response_context=profile.response_context,
        delegation_context=profile.delegation_context,
    )
    assert profile.hasher is partial_sha512


@pytest.mark.parametrize(
    ("version", "delegation_context"),
    [
        (DRAFT_VERSION_ZERO | 7, b"RoughTime v1 delegation signature\x00"),
        (DRAFT_VERSION_ZERO | 11, b"RoughTime v1 delegation signature--\x00"),
        (DRAFT_VERSION_ZERO | 12, b"RoughTime v1 delegation signature\x00"),
        (DRAFT_VERSION_ZERO | 15, b"RoughTime v1 delegation signature\x00"),
        (GOOGLE_ROUGHTIME_VERSION, b"RoughTime v1 delegation signature--\x00"),
    ],
)
def test_legacy_profiles_keep_signature_contexts(version: int, delegation_context: bytes) -> None:
    profile = ProtocolProfile.from_version(version)
    assert profile.version == version
    assert profile.response_context == b"RoughTime v1 response signature\x00"
    assert profile.delegation_context == delegation_context


def rfc_response() -> tuple[server.Server, bytes, bytes]:
    srv = server.Server.create(versions=(1,))
    raw = client.build_request(
        versions=(1,), public_key=server.public_key_bytes(srv.long_term_key)
    ).dump()
    (response,) = srv.handle_batch((wire_udp(raw),))
    assert isinstance(response, bytes)
    return srv, raw, response


@pytest.mark.parametrize("signature", ["response", "delegation"])
def test_rfc_rejects_draft_signature_context(signature: str) -> None:
    srv, raw, response = rfc_response()
    packet = Packet.from_bytes(response)
    if signature == "response":
        get_by_tag(packet.message.tags, tags.SIG).value = srv.certificates.delegated_key.sign(
            b"RoughTime v1 response signature\x00"
            + get_by_tag(packet.message.tags, tags.SREP).value
        )
    else:
        get_by_tag(packet.message.tags, tags.CERT).value = srv.certificates.certs[
            b"RoughTime v1 delegation signature\x00"
        ].to_bytes()
    verified = client.VerifiableResponse.from_packet(raw=packet.dump(), request=raw)
    with pytest.raises(VerificationError, match="signature invalid"):
        verified.verify(server.public_key_bytes(srv.long_term_key))


@pytest.mark.parametrize(
    "version", [0, 2, -1, DRAFT_VERSION_ZERO | 6, 0xC0000000, DRAFT_VERSION_ZERO | 0xABCD]
)
def test_from_version_rejects_unsupported_versions(version: int) -> None:
    with pytest.raises(PacketError, match="Unsupported Roughtime version"):
        ProtocolProfile.from_version(version)


def test_mjd_conversion() -> None:
    unix_us = 1_700_000_000 * MICROSECONDS_PER_SECOND + 750_000
    assert mjd_to_unix_microseconds(unix_microseconds_to_mjd(unix_us)) == unix_us
    assert unix_seconds_to_mjd(0) == MJD_UNIX_EPOCH << 40
    with pytest.raises(FormatError, match="out of uint24 range"):
        unix_seconds_to_mjd(-(MJD_UNIX_EPOCH + 1) * SECONDS_IN_A_DAY)
