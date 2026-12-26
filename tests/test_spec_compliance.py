from __future__ import annotations

import os
import struct

import pytest

from roughly import client, server, tags
from roughly.errors import FormatError, PacketError, VerificationError
from roughly.models import Message, Packet, Tag
from roughly.shared import (
    DRAFT_VERSION_ZERO,
    PACKET_SIZE,
    RFC_VERSION,
    UINT32_MAX,
    VERSIONS_SUPPORTED,
    ProtocolProfile,
    get_by_tag,
    partial_sha512,
)

DRAFT_15 = DRAFT_VERSION_ZERO | 15
DRAFT_14 = DRAFT_VERSION_ZERO | 14
DRAFT_13 = DRAFT_VERSION_ZERO | 13
DRAFT_12 = DRAFT_VERSION_ZERO | 12
DRAFT_11 = DRAFT_VERSION_ZERO | 11
DRAFT_8 = DRAFT_VERSION_ZERO | 8
DRAFT_7 = DRAFT_VERSION_ZERO | 7
PROFILE_15 = ProtocolProfile.from_version(DRAFT_15)


def make_request(
    *,
    versions: tuple[int, ...] = (DRAFT_15,),
    nonce: bytes | None = None,
    public_key: bytes | None = None,
) -> bytes:
    return client.build_request(versions=versions, nonce=nonce, public_key=public_key).dump()


async def _noop(result: bytes | server.DropAction) -> None:
    del result


def wire_udp(data: bytes) -> server.WireRequest:
    return server.WireRequest(data=data, protocol="udp", complete=_noop)


def roundtrip(srv: server.Server, raw: bytes) -> bytes:
    responses = srv.handle_batch((wire_udp(raw),))
    assert len(responses) == 1
    assert isinstance(responses[0], bytes), (
        f"Server unexpectedly dropped a valid request: {responses[0]}"
    )
    return responses[0]


def resign_srep(message: Message, srv: server.Server, profile: ProtocolProfile) -> None:
    """Re-sign the SREP after modification."""
    srep = get_by_tag(message.tags, tags.SREP)
    sig = get_by_tag(message.tags, tags.SIG)
    sig.value = srv.certificates.delegated_key.sign(profile.response_context + srep.value)


def assert_verification_error(
    srv: server.Server, request: bytes, response: bytes, reason: str, *, match: str | None = None
) -> None:
    parsed = client.VerifiableResponse.from_packet(raw=response, request=request)
    with pytest.raises(VerificationError, match=match) as exc_info:
        parsed.verify(server.public_key_bytes(srv.long_term_key))
    assert exc_info.value.reason == reason


def remake_packet(message: Message, profile: ProtocolProfile = PROFILE_15) -> bytes:
    message.tags.sort(key=lambda t: t.tag)
    return Packet(message=message).dump(profile=profile)


# §4 Message Format & Wire Encoding


def test_message_tags_sorted_and_offsets_aligned() -> None:
    """§4.2 requires sorted tags and four-byte-aligned value offsets."""
    srv = server.Server.create()
    request = make_request()
    for raw in (request, roundtrip(srv, request)):
        body = raw[Packet.header_size :]
        (count,) = struct.unpack_from("<I", body)
        offsets = struct.unpack_from(f"<{count - 1}I", body, offset=4)
        tag_ids = struct.unpack_from(f"<{count}I", body, offset=4 * count)
        assert all(offset % 4 == 0 for offset in offsets)
        assert list(tag_ids) == sorted(set(tag_ids))


def test_zero_length_values_are_allowed() -> None:
    """§4.2: values may have zero length."""
    msg = Message(
        tags=[
            Tag(tag=tags.NONC, value=os.urandom(32)),
            Tag(tag=tags.ZZZZ, value=b""),
        ]
    )
    encoded = msg.to_bytes()
    decoded = Message.from_bytes(encoded)
    zzzz = get_by_tag(decoded.tags, tags.ZZZZ)
    assert zzzz.value == b""


def test_packet_header() -> None:
    """§5 frames a message with the eight-byte magic and its uint32 length."""
    raw = make_request()
    magic, length = struct.unpack_from("<8sI", raw)
    assert magic == b"ROUGHTIM"
    assert length == len(raw) - Packet.header_size


def test_packet_rejects_trailing_data_past_declared_length() -> None:
    """§5 requires the declared message length to match the packet body."""
    raw = make_request()
    tampered = raw + b"trailing-junk"
    with pytest.raises(PacketError):
        Packet.from_bytes(tampered)


# §5.1 Requests


def test_request_fields() -> None:
    """§5.1 requires VER, NONC, and TYPE. UDP requests are padded with ZZZZ."""
    versions = (DRAFT_11, DRAFT_14, DRAFT_15)
    raw = make_request(versions=versions)
    values = {tag.tag: tag.value for tag in Packet.from_bytes(raw).message.tags}
    assert values[tags.VER] == struct.pack("<III", *versions)
    assert len(values[tags.NONC]) == 32
    assert values[tags.TYPE] == bytes(4)
    assert len(raw) >= PACKET_SIZE
    assert tags.ZZZZ in values
    assert tags.SRV not in values


def test_request_includes_srv_when_public_key_given() -> None:
    """§5.1 L482: client SHOULD include SRV."""
    srv = server.Server.create()
    pubkey = server.public_key_bytes(srv.long_term_key)
    raw = make_request(public_key=pubkey)
    msg = Packet.from_bytes(raw).message
    srv_tag = get_by_tag(msg.tags, tags.SRV)
    assert srv_tag.value == partial_sha512(b"\xff" + pubkey)


# §5.1 Server's handling of requests


@pytest.mark.parametrize(("size", "accepted"), [(512, False), (2048, True)])
def test_server_request_size_threshold(size: int, *, accepted: bool) -> None:
    """§5.1 allows servers to drop requests shorter than 1024 bytes."""
    srv = server.Server.create()
    raw = make_request()
    packet = Packet.from_bytes(raw)
    padding = get_by_tag(packet.message.tags, tags.ZZZZ)
    padding.value = bytes(len(padding.value) + size - len(raw))
    resized = packet.dump()
    assert len(resized) == size
    (response,) = srv.handle_batch((wire_udp(resized),))
    assert isinstance(response, bytes) is accepted


@pytest.mark.parametrize(
    ("version", "tag_id"),
    [
        pytest.param(DRAFT_15, tags.VER, id="framed-without-ver"),
        pytest.param(DRAFT_15, tags.NONC, id="without-nonc"),
        pytest.param(DRAFT_15, tags.TYPE, id="draft-without-type"),
        pytest.param(RFC_VERSION, tags.TYPE, id="rfc-without-type"),
    ],
)
def test_server_drops_request_missing_tag(version: int, tag_id: int) -> None:
    """§5.1 requires VER in framed requests and TYPE in RFC and draft 14+ requests."""
    srv = server.Server.create()
    packet = Packet.from_bytes(make_request(versions=(version,)))
    packet.message.tags = [tag for tag in packet.message.tags if tag.tag not in {tag_id, tags.ZZZZ}]
    packet.message.prepare()

    assert srv.handle_batch((wire_udp(packet.dump()),)) == [server.DropAction.IGNORE]


def test_server_drops_request_with_nonzero_type() -> None:
    """§5.1.3 L537: server MUST ignore requests with TYPE != 0."""
    srv = server.Server.create()
    packet = Packet.from_bytes(make_request())
    get_by_tag(packet.message.tags, tags.TYPE).value = struct.pack("<I", 99)
    assert srv.handle_batch((wire_udp(packet.dump()),)) == [server.DropAction.IGNORE]


def test_server_drops_request_with_unknown_srv() -> None:
    """§5.2 L573: if SRV present and key unknown -> MUST ignore."""
    srv = server.Server.create()
    raw = make_request(public_key=os.urandom(32))
    assert srv.handle_batch((wire_udp(raw),)) == [server.DropAction.IGNORE]


def test_server_drops_request_with_no_version_overlap() -> None:
    """§5.1.1 L522: if no overlap, server MAY respond or ignore.

    This implementation ignores.
    """
    srv = server.Server.create()
    bogus_version = DRAFT_VERSION_ZERO | 0xABCD
    raw = make_request(versions=(bogus_version,))
    assert srv.handle_batch((wire_udp(raw),)) == [server.DropAction.IGNORE]


def test_server_ignores_unknown_tags_in_request() -> None:
    """§5.1 L483: server MUST ignore unknown tags."""
    srv = server.Server.create()
    nonce = os.urandom(32)
    msg = Message(
        tags=[
            Tag(tag=tags.VER, value=struct.pack("<I", DRAFT_15)),
            Tag(tag=tags.NONC, value=nonce),
            Tag(tag=tags.TYPE, value=struct.pack("<I", 0)),
            # 'XXXX' is undefined
            Tag(tag=int.from_bytes(b"XXXX", "little"), value=b"\xde\xad\xbe\xef"),
        ]
    )
    msg.prepare()
    raw = Packet(message=msg).dump()
    response = roundtrip(srv, raw)
    resp = client.VerifiableResponse.from_packet(raw=response, request=raw)
    resp.verify(server.public_key_bytes(srv.long_term_key))


# §5.1.1 - server must reject malformed VER lists.


@pytest.mark.parametrize(
    "versions",
    [
        (),
        (2,),
        (RFC_VERSION, UINT32_MAX + 1),
        (DRAFT_15, RFC_VERSION),
        (RFC_VERSION, RFC_VERSION),
        tuple(range(RFC_VERSION, 34)),
    ],
)
def test_build_request_rejects_invalid_ver_list(versions: tuple[int, ...]) -> None:
    with pytest.raises(FormatError, match="VER"):
        client.build_request(versions=versions)


@pytest.mark.parametrize(
    "versions",
    [(DRAFT_15, RFC_VERSION), (RFC_VERSION, RFC_VERSION), tuple(range(RFC_VERSION, 34))],
)
def test_server_drops_request_with_invalid_ver_list(versions: tuple[int, ...]) -> None:
    srv = server.Server.create()
    message = Packet.from_bytes(make_request(versions=(RFC_VERSION,))).message
    get_by_tag(message.tags, tags.VER).value = struct.pack(f"<{len(versions)}I", *versions)
    assert srv.handle_batch((wire_udp(remake_packet(message)),)) == [server.DropAction.CLOSE]


@pytest.mark.parametrize(("version", "extra_count"), [(RFC_VERSION, 31), (DRAFT_12, 32)])
def test_server_ignores_unknown_versions_in_ver_list(version: int, extra_count: int) -> None:
    srv = server.Server.create()
    versions = tuple(sorted((version, *range(2, 2 + extra_count))))
    request = make_request(versions=versions)
    response = client.VerifiableResponse.from_packet(raw=roundtrip(srv, request), request=request)
    assert response.version == version
    assert response.verify(server.public_key_bytes(srv.long_term_key))


def test_server_drops_request_with_wrong_nonce_size_for_draft_15() -> None:
    """§5.1.2 requires a 32-byte nonce."""
    srv = server.Server.create()
    raw = make_request(nonce=os.urandom(16))
    assert srv.handle_batch((wire_udp(raw),)) == [server.DropAction.CLOSE]


# §5.2 Responses


def test_response_fields() -> None:
    """§5.2 defines the tags and signed fields of a valid response."""
    srv = server.Server.create()
    nonce = bytes(range(32))
    raw = make_request(nonce=nonce)
    response = roundtrip(srv, raw)
    assert len(response) <= len(raw)
    values = {tag.tag: tag.value for tag in Packet.from_bytes(response).message.tags}
    assert {tags.SIG, tags.SREP, tags.CERT, tags.INDX} <= values.keys()
    assert values[tags.NONC] == nonce
    assert values[tags.TYPE] == struct.pack("<I", 1)
    assert values[tags.PATH] == b""

    resp = client.VerifiableResponse.from_packet(raw=response, request=raw)
    assert resp.verify(server.public_key_bytes(srv.long_term_key))
    srep = resp.signed_response
    assert srep.radius >= 3
    assert srep.versions == tuple(sorted(set(srep.versions)))
    assert len(srep.versions) <= 32
    assert srep.version in srep.versions
    assert (
        resp.certificate.delegation.min_time
        <= srep.midpoint
        <= resp.certificate.delegation.max_time
    )


# §5.4 Response validation by client (verify())


@pytest.mark.parametrize(
    ("in_certificate", "reason"),
    [
        pytest.param(True, "signature-certificate", id="certificate"),
        pytest.param(False, "signature-response", id="response"),
    ],
)
def test_verify_rejects_invalid_signature(reason: str, *, in_certificate: bool) -> None:
    srv = server.Server.create()
    raw = make_request()
    packet = Packet.from_bytes(roundtrip(srv, raw))
    if in_certificate:
        certificate = get_by_tag(packet.message.tags, tags.CERT)
        cert_message = Message.from_bytes(certificate.value)
        get_by_tag(cert_message.tags, tags.SIG).value = bytes(64)
        certificate.value = cert_message.to_bytes()
    else:
        get_by_tag(packet.message.tags, tags.SIG).value = bytes(64)

    assert_verification_error(srv, raw, packet.dump(), reason)


@pytest.mark.parametrize(
    ("tag_id", "value", "reason"),
    [
        pytest.param(tags.MIDP, struct.pack("<Q", 2**40), "key-age", id="midpoint-past-maxt"),
        pytest.param(tags.ROOT, bytes(32), "merkle", id="wrong-root"),
        pytest.param(tags.RADI, bytes(4), "radius", id="zero-radius"),
    ],
)
def test_verify_rejects_invalid_signed_field(tag_id: int, value: bytes, reason: str) -> None:
    srv = server.Server.create()
    raw = make_request()
    packet = Packet.from_bytes(roundtrip(srv, raw))
    srep_tag = get_by_tag(packet.message.tags, tags.SREP)
    srep = Message.from_bytes(srep_tag.value)
    get_by_tag(srep.tags, tag_id).value = value
    srep_tag.value = srep.to_bytes()
    resign_srep(packet.message, srv, PROFILE_15)

    assert_verification_error(srv, raw, packet.dump(), reason)


def test_verify_rejects_tampered_merkle_path() -> None:
    """§5.4: INDX+PATH must prove request leaf is under ROOT."""
    srv = server.Server.create()
    # Use a batch >1 so PATH is non-empty.
    raws = [make_request(nonce=os.urandom(32)) for _ in range(2)]
    responses = srv.handle_batch([wire_udp(r) for r in raws])
    assert all(isinstance(r, bytes) for r in responses)

    raw, response = raws[0], responses[0]
    assert isinstance(response, bytes)
    packet = Packet.from_bytes(response)
    path_tag = get_by_tag(packet.message.tags, tags.PATH)
    # Flip a byte in the sibling hash.
    path_tag.value = bytes([path_tag.value[0] ^ 0xFF]) + path_tag.value[1:]
    tampered = remake_packet(packet.message)

    assert_verification_error(srv, raw, tampered, "merkle")


def test_from_packet_rejects_nonce_mismatch() -> None:
    """The nonce in a response must echo the request's nonce."""
    srv = server.Server.create()
    raw = make_request()
    response = roundtrip(srv, raw)

    packet = Packet.from_bytes(response)
    nonc_tag = get_by_tag(packet.message.tags, tags.NONC)
    nonc_tag.value = os.urandom(32)
    tampered = remake_packet(packet.message)

    with pytest.raises(PacketError):
        client.VerifiableResponse.from_packet(raw=tampered, request=raw)


def test_from_packet_rejects_unrequested_response_version() -> None:
    """A response with a version not in the request VER list must be rejected."""
    srv = server.Server.create()
    raw = make_request(versions=(DRAFT_15,))
    response = roundtrip(srv, raw)

    # Mutate request's VER list to omit DRAFT_15 entirely.
    req_packet = Packet.from_bytes(raw)
    ver_tag = get_by_tag(req_packet.message.tags, tags.VER)
    ver_tag.value = struct.pack("<I", DRAFT_14)
    req_packet.message.tags.sort(key=lambda t: t.tag)
    bogus_request = Packet(message=req_packet.message).dump()

    with pytest.raises(PacketError):
        client.VerifiableResponse.from_packet(raw=response, request=bogus_request)


# Version determination (#9)


def drop_srep_version(message: Message) -> None:
    srep = get_by_tag(message.tags, tags.SREP)
    srep_message = Message.from_bytes(srep.value)
    srep_message.tags.remove(get_by_tag(srep_message.tags, tags.VER))
    srep.value = srep_message.to_bytes()


def set_top_level_version(message: Message, value: bytes | None) -> None:
    message.tags = [t for t in message.tags if t.tag != tags.VER]
    if value is not None:
        message.tags.append(Tag(tag=tags.VER, value=value))


def test_signed_srep_version_is_the_authority() -> None:
    """A draft-12+ response carries its version in SREP, where it is signed."""
    srv = server.Server.create()
    raw = make_request(versions=(DRAFT_15,))
    resp = client.VerifiableResponse.from_packet(raw=roundtrip(srv, raw), request=raw)
    assert resp.version == DRAFT_15


def test_from_packet_rejects_top_level_ver_contradicting_srep() -> None:
    """The unsigned top-level VER must not disagree with the signed SREP VER."""
    srv = server.Server.create()
    raw = make_request(versions=(DRAFT_11,))
    packet = Packet.from_bytes(roundtrip(srv, raw))
    # draft-11 responses carry VER in both places; only the signed one is trustworthy.
    set_top_level_version(packet.message, struct.pack("<I", DRAFT_14))

    with pytest.raises(PacketError):
        client.VerifiableResponse.from_packet(raw=remake_packet(packet.message), request=raw)


def test_from_packet_falls_back_to_top_level_ver() -> None:
    """Pre-draft-12 responses signal their version at the top level only."""
    srv = server.Server.create()
    raw = make_request(versions=(DRAFT_11,))
    packet = Packet.from_bytes(roundtrip(srv, raw))
    drop_srep_version(packet.message)

    resp = client.VerifiableResponse.from_packet(raw=remake_packet(packet.message), request=raw)
    assert resp.version == DRAFT_11


@pytest.mark.parametrize(
    ("versions", "ver_value", "error"),
    [
        pytest.param(
            (RFC_VERSION, DRAFT_13),
            struct.pack("<I", DRAFT_13),
            "must not be signalled by a top-level VER",
            id="draft-13-top-level",
        ),
        pytest.param(
            (RFC_VERSION, DRAFT_13),
            struct.pack("<I", RFC_VERSION),
            "must not be signalled by a top-level VER",
            id="rfc-top-level",
        ),
        pytest.param((DRAFT_15,), None, "declares no version", id="missing-ver"),
        pytest.param(
            (DRAFT_11,),
            struct.pack("<II", DRAFT_11, DRAFT_14),
            "VER must be .* bytes",
            id="multi-entry-top-level",
        ),
    ],
)
def test_from_packet_rejects_invalid_top_level_version(
    versions: tuple[int, ...], ver_value: bytes | None, error: str
) -> None:
    srv = server.Server.create()
    raw = make_request(versions=versions)
    packet = Packet.from_bytes(roundtrip(srv, raw))
    drop_srep_version(packet.message)
    set_top_level_version(packet.message, ver_value)

    with pytest.raises(PacketError, match=error):
        client.VerifiableResponse.from_packet(raw=remake_packet(packet.message), request=raw)


def test_from_packet_rejects_unframed_response() -> None:
    """An unframed response is Google Roughtime, which a framed request never offered."""
    srv = server.Server.create()
    raw = make_request(versions=(DRAFT_15,))
    response = roundtrip(srv, raw)

    unframed = response[Packet.header_size :]
    assert Packet.from_bytes(unframed).framed is False

    with pytest.raises(PacketError, match="Google Roughtime"):
        client.VerifiableResponse.from_packet(raw=unframed, request=raw)


# §5.3 Merkle Tree


def test_merkle_internal_node_format() -> None:
    """§5.3.1: internal node = H(0x01 || left || right)."""
    raws = [make_request(nonce=os.urandom(32)) for _ in range(2)]
    reqs = [server.Request.from_bytes(wire_udp(r)) for r in raws]
    assert all(r is not None for r in reqs)
    root, levels = server.build_merkle_tree(PROFILE_15, [r for r in reqs if r is not None])

    left = partial_sha512(b"\x00" + raws[0])
    right = partial_sha512(b"\x00" + raws[1])
    expected_root = partial_sha512(b"\x01" + left + right)
    assert root == expected_root
    assert levels[0] == [left, right]


@pytest.mark.parametrize("batch_size", [1, 2])
@pytest.mark.parametrize("version", VERSIONS_SUPPORTED)
def test_verify_rejects_index_bits_beyond_path(batch_size: int, version: int) -> None:
    srv = server.Server.create(versions=(version,))
    profile = ProtocolProfile.from_version(version)
    requests = [
        make_request(versions=(version,), nonce=os.urandom(profile.nonce_size))
        for _ in range(batch_size)
    ]
    response = srv.handle_batch([wire_udp(r) for r in requests])[-1]
    assert isinstance(response, bytes)
    resp = client.VerifiableResponse.from_packet(raw=response, request=requests[-1])
    public_key = server.public_key_bytes(srv.long_term_key)
    assert resp.verify(public_key)

    resp.index |= 1 << len(resp.path)
    with pytest.raises(VerificationError) as exc_info:
        resp.verify(public_key)
    assert exc_info.value.reason == "merkle"


# §7 Grease


def test_client_ignores_undefined_tags_in_response() -> None:
    """§7 L878: clients MUST ignore undefined tags."""
    srv = server.Server.create()
    raw = make_request()
    response = roundtrip(srv, raw)

    packet = Packet.from_bytes(response)
    packet.message.tags.append(
        Tag(tag=int.from_bytes(b"XXXX", "little"), value=b"\xde\xad\xbe\xef"),
    )
    tampered = remake_packet(packet.message)

    resp = client.VerifiableResponse.from_packet(raw=tampered, request=raw)
    resp.verify(server.public_key_bytes(srv.long_term_key))


# §5.2.4 / §5.2.5 - client-side structural validation.


def response_with_path_size(version: int, path_size: int) -> tuple[bytes, bytes]:
    srv = server.Server.create(versions=(version,))
    profile = ProtocolProfile.from_version(version)
    raw = make_request(versions=(version,), nonce=bytes(profile.nonce_size))
    packet = Packet.from_bytes(roundtrip(srv, raw))
    get_by_tag(packet.message.tags, tags.PATH).value = bytes(path_size)
    return raw, remake_packet(packet.message, profile=profile)


@pytest.mark.parametrize("version", VERSIONS_SUPPORTED)
def test_parse_rejects_partial_path_hash(version: int) -> None:
    request, response = response_with_path_size(version, 36)

    with pytest.raises(PacketError, match="PATH length must be a multiple of 32 bytes"):
        client.VerifiableResponse.from_packet(raw=response, request=request)


@pytest.mark.parametrize("hash_count", [32, 33])
@pytest.mark.parametrize(
    ("version", "capped"),
    [(DRAFT_7, True), (DRAFT_8, False), (DRAFT_11, False), (DRAFT_12, True), (RFC_VERSION, True)],
)
def test_parse_applies_profile_path_hash_limit(
    hash_count: int, version: int, *, capped: bool
) -> None:
    request, response = response_with_path_size(version, hash_count * 32)

    if capped and hash_count > 32:
        with pytest.raises(PacketError, match=r"PATH contains 33 hashes \(max 32\)"):
            client.VerifiableResponse.from_packet(raw=response, request=request)
    else:
        parsed = client.VerifiableResponse.from_packet(raw=response, request=request)
        assert len(parsed.path) == hash_count


@pytest.mark.parametrize("radius", [-1, 0, UINT32_MAX + 1])
def test_server_rejects_invalid_radius_configuration(radius: int) -> None:
    with pytest.raises(FormatError, match="RADI"):
        server.Server.create(radius=radius)


@pytest.mark.parametrize(
    "versions", [(), (UINT32_MAX + 1,), (RFC_VERSION, *range(DRAFT_15, DRAFT_15 + 32))]
)
def test_server_rejects_invalid_vers_configuration(versions: tuple[int, ...]) -> None:
    with pytest.raises(FormatError, match="VERS"):
        server.Server.create(versions=versions)


def test_server_emits_canonical_vers_list() -> None:
    srv = server.Server.create(versions=(DRAFT_15, RFC_VERSION, DRAFT_15))
    request = make_request(versions=(RFC_VERSION,))
    response = client.VerifiableResponse.from_packet(raw=roundtrip(srv, request), request=request)
    assert response.signed_response.versions == (RFC_VERSION, DRAFT_15)
    assert response.verify(server.public_key_bytes(srv.long_term_key))


@pytest.mark.parametrize(
    ("version", "vers", "error"),
    [
        pytest.param(RFC_VERSION, None, "does not contain", id="rfc-missing"),
        pytest.param(RFC_VERSION, (), "does not contain", id="rfc-empty"),
        pytest.param(DRAFT_12, None, "does not contain", id="draft-12-missing"),
        pytest.param(DRAFT_12, (), "does not contain", id="draft-12-empty"),
        pytest.param(DRAFT_15, (DRAFT_11,), "does not contain", id="missing-response-version"),
        pytest.param(
            DRAFT_15,
            (DRAFT_15, DRAFT_14, DRAFT_11),
            "strictly ascending",
            id="unsorted",
        ),
        pytest.param(
            DRAFT_15,
            (DRAFT_15, *range(DRAFT_VERSION_ZERO | 100, DRAFT_VERSION_ZERO | 132)),
            r"contains 33 entries \(max 32\)",
            id="too-many-versions",
        ),
    ],
)
def test_verify_rejects_invalid_vers(
    version: int, vers: tuple[int, ...] | None, error: str
) -> None:
    srv = server.Server.create()
    raw = make_request(versions=(version,))
    packet = Packet.from_bytes(roundtrip(srv, raw))
    srep_tag = get_by_tag(packet.message.tags, tags.SREP)
    srep = Message.from_bytes(srep_tag.value)
    versions_tag = get_by_tag(srep.tags, tags.VERS)
    if vers is None:
        srep.tags.remove(versions_tag)
    else:
        versions_tag.value = struct.pack(f"<{len(vers)}I", *vers)
    srep_tag.value = srep.to_bytes()
    resign_srep(packet.message, srv, ProtocolProfile.from_version(version))

    assert_verification_error(srv, raw, packet.dump(), "versions", match=error)
