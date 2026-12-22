from __future__ import annotations

import functools
import struct
from collections.abc import Callable
from dataclasses import dataclass
from itertools import pairwise
from typing import TYPE_CHECKING, TypeAlias, TypeVar

from cryptography.hazmat.primitives import hashes

from roughly.errors import PacketError, RoughtimeError

if TYPE_CHECKING:
    from collections.abc import Iterable, MutableSequence, Sequence

    from roughly.models import Tag

MJD_UNIX_EPOCH = 40587
SECONDS_IN_A_DAY = 86400
MICROSECONDS_PER_SECOND = 1_000_000


PACKET_SIZE = 1024
DEFAULT_PORT = 5319

UINT32_SIZE = 4
UINT64_SIZE = 8
UINT32_MAX = (1 << (8 * UINT32_SIZE)) - 1
MAX_VERSION_COUNT = 32


ROUGHTIM = 0x4D49544847554F52
RESPONSE_CONTEXT_STRING = b"RoughTime v1 response signature\x00"
DELEGATION_CONTEXT_STRING = b"RoughTime v1 delegation signature\x00"
DELEGATION_CONTEXT_STRING_OLD = b"RoughTime v1 delegation signature--\x00"
RFC_RESPONSE_CONTEXT_STRING = b"Roughtime v1 response signature\x00"
RFC_DELEGATION_CONTEXT_STRING = b"Roughtime v1 delegation signature\x00"

RFC_VERSION = 1

DRAFT_VERSION_ZERO = 0x80000000

# draft-12 moved VER into SREP, so a top-level VER in a response
# can only have come from draft-11 or earlier.
LAST_TOP_LEVEL_VER_VERSION = DRAFT_VERSION_ZERO | 11

# The actual value is not important, we just need a unique sentinel
# that doesn't make sense semantically
GOOGLE_ROUGHTIME_SENTINEL = int.from_bytes(b"Google Roughtime")


T = TypeVar("T")


def format_versions(versions: Iterable[int]) -> str:
    return ", ".join(f"{v:#x}" for v in versions)


def is_draft_version(version: int) -> bool:
    return version & DRAFT_VERSION_ZERO == DRAFT_VERSION_ZERO


def versions_strictly_increasing(versions: Sequence[int]) -> bool:
    return all(previous < current for previous, current in pairwise(versions))


def partial_sha512(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA512())
    digest.update(data)
    full_hash = digest.finalize()
    return full_hash[:32]


def sha512_256(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA512_256())
    digest.update(data)
    return digest.finalize()


def sha512(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA512())
    digest.update(data)
    return digest.finalize()


ProfileKey: TypeAlias = tuple[Callable[[bytes], bytes], bool]  # noqa: UP040


@dataclass(frozen=True)
class ProtocolProfile:
    """Collection of version-specific protocol parameters and behaviors."""

    version: int
    hasher: Callable[[bytes], bytes]
    leaf_from_request: bool
    """True for RFC 10049 and draft >=12: hash the full request packet, not just the nonce."""
    response_context: bytes
    """Context used to sign and verify SREP, including the terminating zero byte."""
    delegation_context: bytes
    nonce_size: int
    packet_framing: bool
    """True for RFC 10049 and drafts; False for Google (no magic/len header)."""
    type_tag_required: bool
    """True for RFC 10049 and draft >=14: TYPE is mandatory in requests and responses."""
    ver_tag_in_response: bool
    """True for draft <=11: include VER tag in outgoing responses."""
    midpoint_in_microseconds: bool
    """True for Google: MIDP/RADI on the wire are in microseconds."""
    use_mjd: bool
    """True for draft-7: midpoint is encoded as MJD rather than Unix seconds."""
    cert_times_in_microseconds: bool
    """True for Google: MINT/MAXT in the delegation certificate are in microseconds."""

    sorted_versions: bool
    """True for RFC 10049 and draft >=12: listed versions must be sorted ascending."""

    check_merkle_proof_format: bool = True
    """Require complete PATH hashes and zero unused INDX bits for IETF Roughtime."""

    max_path_hashes: int | None = None
    """Maximum number of PATH hashes."""

    vers_tag_required: bool = False
    """Whether SREP must list supported server versions in VERS."""

    max_versions: int | None = None
    """Maximum number of entries in VER requests and VERS responses."""

    @property
    def key(self) -> ProfileKey:
        return (self.hasher, self.leaf_from_request)

    @staticmethod
    @functools.cache
    def from_version(version: int) -> ProtocolProfile:
        """Return the ProtocolProfile for a given Roughtime version."""
        if version == RFC_VERSION:
            return ProtocolProfile(
                version=version,
                hasher=partial_sha512,
                leaf_from_request=True,
                response_context=RFC_RESPONSE_CONTEXT_STRING,
                delegation_context=RFC_DELEGATION_CONTEXT_STRING,
                nonce_size=32,
                packet_framing=True,
                type_tag_required=True,
                ver_tag_in_response=False,
                midpoint_in_microseconds=False,
                use_mjd=False,
                cert_times_in_microseconds=False,
                sorted_versions=True,
                max_path_hashes=32,
                vers_tag_required=True,
                max_versions=MAX_VERSION_COUNT,
            )

        if version == GOOGLE_ROUGHTIME_SENTINEL:
            return ProtocolProfile(
                version=version,
                hasher=sha512,
                leaf_from_request=False,
                response_context=RESPONSE_CONTEXT_STRING,
                delegation_context=DELEGATION_CONTEXT_STRING_OLD,
                nonce_size=64,
                packet_framing=False,
                type_tag_required=False,
                ver_tag_in_response=False,
                midpoint_in_microseconds=True,
                use_mjd=False,
                cert_times_in_microseconds=True,
                sorted_versions=False,
                check_merkle_proof_format=False,
            )

        if version <= DRAFT_VERSION_ZERO | 7:
            return ProtocolProfile(
                version=version,
                hasher=sha512_256,
                leaf_from_request=False,
                response_context=RESPONSE_CONTEXT_STRING,
                delegation_context=DELEGATION_CONTEXT_STRING,
                nonce_size=64,
                packet_framing=True,
                type_tag_required=False,
                ver_tag_in_response=True,
                midpoint_in_microseconds=False,
                use_mjd=version == DRAFT_VERSION_ZERO | 7,
                cert_times_in_microseconds=False,
                sorted_versions=False,
                max_path_hashes=32,
            )

        if version < DRAFT_VERSION_ZERO | 12:  # draft 8-11
            return ProtocolProfile(
                version=version,
                hasher=partial_sha512,
                leaf_from_request=False,
                response_context=RESPONSE_CONTEXT_STRING,
                delegation_context=DELEGATION_CONTEXT_STRING_OLD,
                nonce_size=32,
                packet_framing=True,
                type_tag_required=False,
                ver_tag_in_response=True,
                midpoint_in_microseconds=False,
                use_mjd=False,
                cert_times_in_microseconds=False,
                sorted_versions=False,
            )

        # draft 12+
        max_versions = None
        if version >= (DRAFT_VERSION_ZERO | 13):
            max_versions = MAX_VERSION_COUNT

        return ProtocolProfile(
            version=version,
            hasher=partial_sha512,
            leaf_from_request=True,
            response_context=RESPONSE_CONTEXT_STRING,
            delegation_context=DELEGATION_CONTEXT_STRING,
            nonce_size=32,
            packet_framing=True,
            type_tag_required=version >= DRAFT_VERSION_ZERO | 14,
            ver_tag_in_response=False,
            midpoint_in_microseconds=False,
            use_mjd=False,
            cert_times_in_microseconds=False,
            sorted_versions=True,
            max_path_hashes=32,
            vers_tag_required=True,
            max_versions=max_versions,
        )


def build_supported_versions(start: int, end: int) -> tuple[int, ...]:
    # Build a tuple of supported Roughtime versions (inclusive of start and end)
    return tuple(sorted(DRAFT_VERSION_ZERO | v for v in range(start, end + 1)))


VERSIONS_SUPPORTED = (RFC_VERSION, *build_supported_versions(7, 15))


def unpack_uint32(data: bytes, *, what: str) -> int:
    if len(data) != UINT32_SIZE:
        raise PacketError(f"{what} must be {UINT32_SIZE} bytes, got {len(data)}")
    return int(struct.unpack("<I", data)[0])


def unpack_uint64(data: bytes, *, what: str) -> int:
    if len(data) != UINT64_SIZE:
        raise PacketError(f"{what} must be {UINT64_SIZE} bytes, got {len(data)}")
    return int(struct.unpack("<Q", data)[0])


def unpack_uint32_list(data: bytes, *, what: str) -> tuple[int, ...]:
    if len(data) % UINT32_SIZE != 0:
        raise PacketError(f"{what} length {len(data)} is not a multiple of {UINT32_SIZE}")
    return struct.unpack(f"<{len(data) // UINT32_SIZE}I", data)


def split_into_chunks(data: bytes, chunk_size: int) -> list[bytes]:
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


def always(x: T | None) -> T:  # noqa: UP047
    if x is None:
        raise RuntimeError("Expected non-None value")
    return x


def pop_by_tag(tag_list: MutableSequence[Tag], tag_value: int) -> Tag:
    result = index_by_tag(tag_list, tag_value)
    if result is not None:
        return tag_list.pop(result)
    ascii_repr = tag_value.to_bytes(4, "little").decode("ascii", errors="replace")
    raise RoughtimeError(f"Tag {ascii_repr} not found")


def pop_by_tag_optional(tag_list: MutableSequence[Tag], tag_value: int) -> Tag | None:
    result = index_by_tag(tag_list, tag_value)
    if result is not None:
        return tag_list.pop(result)
    return None


def find_by_tag(tag_list: Iterable[Tag], tag_value: int) -> Tag | None:
    for tag in tag_list:
        if tag.tag == tag_value:
            return tag
    return None


def get_by_tag(tag_list: Iterable[Tag], tag_value: int) -> Tag:
    result = find_by_tag(tag_list, tag_value)
    if result is not None:
        return result
    ascii_repr = tag_value.to_bytes(4, "little").decode("ascii", errors="replace")
    raise RoughtimeError(f"Tag {ascii_repr} not found")


def index_by_tag(tag_list: Iterable[Tag], tag_value: int) -> int | None:
    for i, tag in enumerate(tag_list):
        if tag.tag == tag_value:
            return i
    return None


def mjd_to_unix_microseconds(mjd: int) -> int:
    mjd_days = mjd >> 40
    microseconds = mjd & 0xFFFFFFFFFF
    unix_days = mjd_days - MJD_UNIX_EPOCH
    return unix_days * SECONDS_IN_A_DAY * MICROSECONDS_PER_SECOND + microseconds


def convert_mjd_to_unix(mjd: int) -> int:
    return microseconds_to_seconds(mjd_to_unix_microseconds(mjd))


def microseconds_to_seconds(microseconds: int) -> int:
    return microseconds // MICROSECONDS_PER_SECOND
