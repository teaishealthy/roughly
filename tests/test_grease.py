from __future__ import annotations

import base64
import logging
from unittest.mock import patch

import pytest
from cryptography.exceptions import InvalidSignature

from roughly import client, server, tags
from roughly.models import Message, Packet, SignedResponse, Tag
from roughly.shared import DRAFT_VERSION_ZERO, RFC_VERSION, ProtocolProfile, get_by_tag

PRIVATE_KEY = base64.b64decode("BuXi3Chpe7Nj3gCXavLUIoGbxngyrWVa3pYIHswbzbU=")
DRAFT_14 = DRAFT_VERSION_ZERO | 14
PROFILE_14 = ProtocolProfile.from_version(DRAFT_14)


def _make_server(**kwargs: object) -> server.Server:
    return server.Server.create(private_key=PRIVATE_KEY, **kwargs)  # pyright: ignore[reportArgumentType]


async def _noop(result: bytes | server.DropAction) -> None:
    del result


def _wire_udp(data: bytes) -> server.WireRequest:
    return server.WireRequest(data=data, protocol="udp", complete=_noop)


def _make_response_message(srv: server.Server, profile: ProtocolProfile = PROFILE_14) -> Message:
    request = client.build_request((profile.version,), nonce=b"\x00" * profile.nonce_size)
    (raw,) = srv.handle_batch([_wire_udp(request.dump(profile=profile))])
    assert isinstance(raw, bytes)
    return Packet.from_bytes(raw).message


def _verify_srep_signature(srv: server.Server, profile: ProtocolProfile, message: Message) -> None:
    srep = get_by_tag(message.tags, tags.SREP)
    sig = get_by_tag(message.tags, tags.SIG)
    srv.certificates.delegated_key.public_key().verify(sig.value, profile.response_context + srep.value)


def test_grease_add_undefined_tag_adds_one_tag() -> None:
    srv = _make_server()
    msg = _make_response_message(srv)
    original_tag_ids = {t.tag for t in msg.tags}

    server.grease_add_undefined_tag(srv, PROFILE_14, msg)

    new_tag_ids = {t.tag for t in msg.tags}
    added = new_tag_ids - original_tag_ids
    assert len(added) == 1, "Expected exactly one new tag to be added"
    assert msg.tags == sorted(msg.tags, key=lambda t: t.tag)


def test_grease_remove_random_tag_removes_one_tag() -> None:
    srv = _make_server()
    msg = _make_response_message(srv)
    before = len(msg.tags)

    server.grease_remove_random_tag(srv, PROFILE_14, msg)

    assert len(msg.tags) == before - 1


def test_grease_change_time_invalidates_signature() -> None:
    # draft-16 §7 requires that incorrect times are paired with invalid signatures.
    srv = _make_server()
    msg = _make_response_message(srv)
    _verify_srep_signature(srv, PROFILE_14, msg)

    server.grease_change_time(srv, PROFILE_14, msg)

    with pytest.raises(InvalidSignature):
        _verify_srep_signature(srv, PROFILE_14, msg)


@pytest.mark.parametrize("version", [DRAFT_14, RFC_VERSION], ids=["draft-14", "rfc"])
def test_grease_change_version_resigns_with_unsupported_version(version: int) -> None:
    srv = _make_server(versions=(version,))
    profile = ProtocolProfile.from_version(version)
    msg = _make_response_message(srv, profile)

    server.grease_change_version(srv, profile, msg)

    srep = SignedResponse.from_bytes(get_by_tag(msg.tags, tags.SREP).value, profile=profile)
    assert srep.version not in srv.versions
    _verify_srep_signature(srv, profile, msg)


def test_grease_message_applies_at_least_one_greaser(caplog: pytest.LogCaptureFixture) -> None:
    srv = _make_server()
    msg = _make_response_message(srv)
    before = Message(tags=[Tag(tag=t.tag, value=t.value) for t in msg.tags])

    caplog.set_level(logging.DEBUG, logger="roughly.server")
    greased = server.grease_message(srv, PROFILE_14, msg)

    assert any("Applied greaser" in r.message for r in caplog.records)
    assert greased.tags != before.tags


def test_grease_message_falls_back_when_greaser_raises(
    caplog: pytest.LogCaptureFixture,
) -> None:
    srv = _make_server()
    msg = _make_response_message(srv)

    def broken(srv: server.Server, profile: ProtocolProfile, message: Message) -> Message:
        message.tags.append(Tag(tag=0xDEADBEEF, value=b"\x00\x00\x00\x00"))
        raise RuntimeError("intentional grease failure")

    with patch.object(server, "GREASERS", [broken]):
        caplog.set_level(logging.DEBUG, logger="roughly.server")
        greased = server.grease_message(srv, PROFILE_14, msg)

    assert 0xDEADBEEF not in {t.tag for t in greased.tags}, (
        "broken greaser's mutation must be reverted"
    )
    assert any("failed, reverting" in r.message for r in caplog.records)
    assert any(
        r.levelno == logging.WARNING and "No greasers managed to apply" in r.message
        for r in caplog.records
    ), "expected WARN when no greaser succeeded"


def test_grease_message_continues_after_one_greaser_fails() -> None:
    srv = _make_server()
    msg = _make_response_message(srv)

    calls: list[str] = []

    def broken(srv: server.Server, profile: ProtocolProfile, message: Message) -> Message:
        calls.append("broken")
        raise RuntimeError("boom")

    def ok(srv: server.Server, profile: ProtocolProfile, message: Message) -> Message:
        calls.append("ok")
        message.tags.append(Tag(tag=0xCAFEBABE, value=b"\x00\x00\x00\x00"))
        message.tags.sort(key=lambda t: t.tag)
        return message

    with (
        patch.object(server, "GREASERS", [broken, ok]),
        patch.object(server.random, "randint", return_value=2),
        patch.object(server.random, "sample", side_effect=lambda pop, k: list(pop)),
    ):
        greased = server.grease_message(srv, PROFILE_14, msg)

    assert calls == ["broken", "ok"]
    assert 0xCAFEBABE in {t.tag for t in greased.tags}


def test_handle_batch_uses_greased_message() -> None:
    # grease_probability=1.0 forces every response to be greased.
    srv = _make_server(grease=True, grease_probability=1.0)
    req_packet = client.build_request(
        public_key=server.public_key_bytes(srv.long_term_key),
        versions=[DRAFT_14],
    )

    sentinel_tag = 0xFEEDFACE

    def sentinel_greaser(srv: server.Server, profile: ProtocolProfile, message: Message) -> Message:
        message.tags.append(Tag(tag=sentinel_tag, value=b"\x00\x00\x00\x00"))
        message.tags.sort(key=lambda t: t.tag)
        return message

    with (
        patch.object(server, "GREASERS", [sentinel_greaser]),
        patch.object(server.random, "randint", return_value=1),
        patch.object(server.random, "sample", side_effect=lambda pop, k: list(pop)),
        # Force the unconditional grease branch (random.random() < 1.0 is always True,
        # but patch to be explicit).
        patch.object(server.random, "random", return_value=0.0),
        # Defeat the response-size ceiling that drops oversized responses.
        patch.object(server, "PACKET_SIZE", 1),
    ):
        (response,) = srv.handle_batch((_wire_udp(req_packet.dump()),))

    assert isinstance(response, bytes)
    out = Packet.from_bytes(response)
    assert sentinel_tag in {t.tag for t in out.message.tags}


def test_grease_disabled_by_default_in_handle_batch() -> None:
    srv = _make_server()  # grease defaults to False
    req_packet = client.build_request(
        public_key=server.public_key_bytes(srv.long_term_key),
        versions=[DRAFT_14],
    )

    def explode(srv: server.Server, profile: ProtocolProfile, message: Message) -> Message:
        raise AssertionError("grease_message should not be called when grease=False")

    with patch.object(server, "grease_message", explode):
        (response,) = srv.handle_batch((_wire_udp(req_packet.dump()),))

    assert isinstance(response, bytes)


@pytest.mark.parametrize("time_first", [True, False])
def test_rfc_combined_grease_never_signs_incorrect_time(*, time_first: bool) -> None:
    srv = _make_server(versions=(RFC_VERSION,))
    profile = ProtocolProfile.from_version(RFC_VERSION)
    message = _make_response_message(srv, profile)
    chosen = [server.grease_change_time, server.grease_change_version]
    if not time_first:
        chosen.reverse()

    with (
        patch.object(server.random, "sample", return_value=chosen),
        # Both 42 and 43 are valid draws for either the version or the timestamp.
        patch.object(server.random, "randint", side_effect=[2, 42, 43]),
    ):
        greased = server.grease_message(srv, profile, message)

    raw_srep = get_by_tag(greased.tags, tags.SREP).value
    srep = SignedResponse.from_bytes(raw_srep, profile=profile)
    assert srep.midpoint in (42, 43)
    assert srep.version not in srv.versions
    # Check the signature directly, since the client also rejects the unsupported version.
    with pytest.raises(InvalidSignature):
        _verify_srep_signature(srv, profile, greased)


def test_rfc_tag_grease_cannot_remove_the_new_tag() -> None:
    srv = _make_server(versions=(RFC_VERSION,))
    profile = ProtocolProfile.from_version(RFC_VERSION)
    message = _make_response_message(srv, profile)
    chosen = [server.grease_add_undefined_tag, server.grease_remove_random_tag]
    with (
        patch.object(server.random, "sample", return_value=chosen),
        patch.object(server.random, "choices", return_value=list(b"YYYY")),
        patch.object(server.random, "choice", side_effect=lambda items: items[-1]),
    ):
        greased = server.grease_message(srv, profile, message)

    tag_ids = {tag.tag for tag in greased.tags}
    assert tags.INDX not in tag_ids
    assert tags.name_to_tag("YYYY") in tag_ids
