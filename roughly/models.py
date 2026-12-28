from __future__ import annotations

import contextlib
import struct
from dataclasses import dataclass, field
from itertools import pairwise
from typing import TYPE_CHECKING, Literal

from roughly import tags
from roughly.errors import FormatError, PacketError
from roughly.shared import (
    ED25519_PUBLIC_KEY_SIZE,
    MICROSECONDS_PER_SECOND,
    PACKET_SIZE,
    ROUGHTIM,
    SUPPORTED_VERSIONS,
    UINT32_MAX,
    UINT32_SIZE,
    VERSIONS_SUPPORTED,
    ProtocolProfile,
    find_by_tag,
    get_by_tag,
    microseconds_to_seconds,
    mjd_to_unix_microseconds,
    split_into_chunks,
    unix_microseconds_to_mjd,
    unpack_uint32,
    unpack_uint32_list,
    unpack_uint64,
)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import ed25519


__all__ = (
    "Certificate",
    "Delegation",
    "Message",
    "Packet",
    "Response",
    "SignedResponse",
    "Tag",
)


@dataclass
class Tag:
    tag: int  # uint32
    value: bytes


def _validate_offsets(raw_offsets: tuple[int, ...], values_len: int) -> list[int]:
    offsets = [0, *raw_offsets]
    for previous, offset in pairwise(offsets):
        if offset % UINT32_SIZE != 0:
            raise PacketError(f"Tag value offset {offset} is not a multiple of {UINT32_SIZE}")
        if offset < previous:
            raise PacketError("Tag value offsets must be non-decreasing")
        if offset > values_len:
            raise PacketError(
                f"Tag value offset {offset} lies past the {values_len}-byte tag value section"
            )
    return offsets


@dataclass
class Message:
    tags: list[Tag]

    def size(self) -> int:
        # 4 bytes for the number of pairs,
        # 4 bytes for each offset (N-1 offsets),
        # and 4 bytes for each tag (N tags)
        header_size = 4 + (len(self.tags) - 1) * 4 + len(self.tags) * 4
        value_size = sum(len(tag.value) for tag in self.tags)
        return header_size + value_size

    def debug_print(self) -> None:
        for tag in self.tags:
            tag_ascii = tag.tag.to_bytes(4, "little").decode("ascii", errors="replace")
            print(f"Tag {tag_ascii}: {tag.value}")  # noqa: T201

    def to_bytes(self) -> bytes:
        num_pairs = len(self.tags)
        if num_pairs == 0:
            raise FormatError("Message must contain at least one tag")

        value_blobs: list[bytes] = []
        for tag in self.tags:
            val_data = tag.value

            if len(val_data) % 4 != 0:
                raise FormatError(
                    f"Value for tag {tag.tag:#x} is not 4-byte aligned (len={len(val_data)})"
                )

            value_blobs.append(val_data)

        # Compute offsets: first offset is implicit 0; encode offsets for entries 1..N-1
        offsets: list[int] = []
        running = 0
        for blob in value_blobs[:-1]:
            running += len(blob)
            offsets.append(running)

        header = struct.pack("<I", num_pairs)
        for offset in offsets:
            header += struct.pack("<I", offset)
        for tag in self.tags:
            header += struct.pack("<I", tag.tag)

        values_data = b"".join(value_blobs)
        return header + values_data

    def prepare(self) -> None:
        """Prepares a Roughtime message for sending."""
        self.tags.sort(key=lambda t: t.tag)
        self.zzzz()

    def zzzz(self) -> None:
        # fill the message with a ZZZZ tag to pad until 1024 bytes
        if not self.tags:
            raise FormatError("Message must contain at least one tag")
        if self.size() >= PACKET_SIZE:
            return  # already at or above 1024 bytes

        zzzz_tag = Tag(tag=tags.ZZZZ, value=b"")
        self.tags.append(zzzz_tag)

        zlen = PACKET_SIZE - self.size()
        zzzz_tag.value = b"\x00" * zlen

    @classmethod
    def from_bytes(cls, data: bytes) -> Message:
        if len(data) < UINT32_SIZE:
            raise PacketError(f"Message is too short to hold a tag count (len={len(data)})")

        (num_pairs,) = struct.unpack_from("<I", data, 0)
        if num_pairs == 0:
            raise PacketError("Message contains zero tag-value pairs")

        offsets_count = num_pairs - 1
        offsets_end = UINT32_SIZE + offsets_count * UINT32_SIZE
        tags_end = offsets_end + num_pairs * UINT32_SIZE

        if tags_end > len(data):
            raise PacketError(
                f"Message declares {num_pairs} tag-value pairs but is only {len(data)} bytes long"
            )

        raw_offsets: tuple[int, ...] = (
            struct.unpack_from(f"<{offsets_count}I", data, UINT32_SIZE) if offsets_count else ()
        )
        raw_tags: tuple[int, ...] = struct.unpack_from(f"<{num_pairs}I", data, offsets_end)

        values_data = data[tags_end:]
        offsets = _validate_offsets(raw_offsets, len(values_data))

        for i in range(1, num_pairs):
            if raw_tags[i] <= raw_tags[i - 1]:
                raise PacketError(
                    f"Tags must be strictly ascending; "
                    f"{raw_tags[i]:#x} follows {raw_tags[i - 1]:#x}"
                )

        tag_list: list[Tag] = []
        for i in range(num_pairs):
            start = offsets[i]
            end = offsets[i + 1] if i + 1 < num_pairs else len(values_data)
            tag_list.append(Tag(tag=raw_tags[i], value=values_data[start:end]))

        return cls(tags=tag_list)


_DEFAULT_PROFILE = ProtocolProfile.from_version(max(VERSIONS_SUPPORTED))


@dataclass
class Packet:
    message: Message
    magic: int = ROUGHTIM

    header_size: Literal[12] = 12

    framed: bool = True

    def dump(self, *, profile: ProtocolProfile = _DEFAULT_PROFILE) -> bytes:
        message_data = self.message.to_bytes()
        data = b""

        if profile.packet_framing:
            data += struct.pack("<Q", self.magic)
            data += struct.pack("<I", len(message_data))

        data += message_data
        return data

    @classmethod
    def parse_header(cls, header: bytes, *, max_msg_len: int | None = None) -> int:
        """Validate a 12-byte Roughtime framing header and return the declared message length."""
        magic, msg_len = struct.unpack("<QI", header)
        if magic != cls.magic:
            raise PacketError(f"Expected magic {cls.magic:#x}, got {magic:#x}")
        if max_msg_len is not None and msg_len > max_msg_len:
            raise PacketError(f"Declared message length {msg_len} exceeds maximum {max_msg_len}")
        return msg_len

    @classmethod
    def from_bytes(cls, data: bytes) -> Packet:
        if len(data) < cls.header_size:
            raise PacketError(f"Packet is too short to be a Roughtime packet (len={len(data)})")

        try:
            msg_len = cls.parse_header(data[: cls.header_size])
        except PacketError:
            # we might be interacting with Google Roughtime
            with contextlib.suppress(PacketError):
                return cls(message=Message.from_bytes(data), framed=False)
            raise

        if len(data) != cls.header_size + msg_len:
            raise PacketError(
                f"Packet length {len(data)} does not match declared message length {msg_len}"
            )

        return cls(message=Message.from_bytes(data[cls.header_size :]))


def _resolve_us(seconds: int, stored_us: int | None, *, nonzero_floor: bool = False) -> int:
    if stored_us is not None:
        expected = (
            (max(1, microseconds_to_seconds(stored_us)) if stored_us > 0 else 0)
            if nonzero_floor
            else microseconds_to_seconds(stored_us)
        )
        if expected == seconds:
            return stored_us
    return seconds * MICROSECONDS_PER_SECOND


def _from_wire_time(raw: int, *, use_mjd: bool, in_us: bool) -> tuple[int, int]:
    us = (
        mjd_to_unix_microseconds(raw)
        if use_mjd
        else (raw if in_us else raw * MICROSECONDS_PER_SECOND)
    )
    return microseconds_to_seconds(us), us


def _to_wire_time(
    seconds: int, stored_us: int | None, profile: ProtocolProfile | None, *, in_us: bool
) -> int:
    if profile is None:
        return seconds
    if profile.use_mjd:
        return unix_microseconds_to_mjd(_resolve_us(seconds, stored_us))
    return _resolve_us(seconds, stored_us) if in_us else seconds


@dataclass
class SignedResponse:
    radius: int
    midpoint: int
    version: int
    versions: tuple[int, ...]
    root: bytes
    _midpoint_us: int | None = field(default=None, repr=False, compare=False)
    _radius_us: int | None = field(default=None, repr=False, compare=False)

    @property
    def midpoint_us(self) -> int:
        return _resolve_us(self.midpoint, self._midpoint_us)

    @property
    def radius_us(self) -> int:
        return _resolve_us(self.radius, self._radius_us, nonzero_floor=True)

    @classmethod
    def from_message(cls, message: Message, *, profile: ProtocolProfile) -> SignedResponse:
        raw_radius = unpack_uint32(get_by_tag(message.tags, tags.RADI).value, what="RADI")
        raw_midpoint = unpack_uint64(get_by_tag(message.tags, tags.MIDP).value, what="MIDP")
        midpoint, midpoint_us = _from_wire_time(
            raw_midpoint, use_mjd=profile.use_mjd, in_us=profile.midpoint_in_microseconds
        )
        if profile.use_mjd or profile.midpoint_in_microseconds:
            radius_us = raw_radius
            radius = max(1, microseconds_to_seconds(radius_us)) if radius_us > 0 else 0
        else:
            radius, radius_us = raw_radius, raw_radius * MICROSECONDS_PER_SECOND

        versions_tag = find_by_tag(message.tags, tags.VERS)
        version_tag = find_by_tag(message.tags, tags.VER)
        return cls(
            radius=radius,
            midpoint=midpoint,
            versions=unpack_uint32_list(versions_tag.value, what="VERS") if versions_tag else (),
            version=unpack_uint32(version_tag.value, what="VER") if version_tag else 0,
            root=get_by_tag(message.tags, tags.ROOT).value,
            _midpoint_us=midpoint_us,
            _radius_us=radius_us,
        )

    @classmethod
    def from_bytes(cls, data: bytes, *, profile: ProtocolProfile) -> SignedResponse:
        return cls.from_message(Message.from_bytes(data), profile=profile)

    def to_bytes(self, *, profile: ProtocolProfile | None = None) -> bytes:
        midpoint = _to_wire_time(
            self.midpoint,
            self._midpoint_us,
            profile,
            in_us=bool(profile and profile.midpoint_in_microseconds),
        )
        radius = (
            self.radius_us
            if profile is not None and (profile.use_mjd or profile.midpoint_in_microseconds)
            else self.radius
        )
        if not 0 <= radius <= UINT32_MAX:
            raise FormatError(f"RADI {radius} does not fit uint32")

        message = Message(
            tags=[
                Tag(tag=tags.RADI, value=struct.pack("<I", radius)),
                Tag(tag=tags.MIDP, value=struct.pack("<Q", midpoint)),
                Tag(tag=tags.ROOT, value=self.root),
            ]
        )
        # VER/VERS inside SREP were added in draft-12; older drafts and Google Roughtime omit them.
        if profile is not None:
            include_versions = profile.vers_tag_required
        elif self.version == 0:
            include_versions = False
        elif self.version not in SUPPORTED_VERSIONS:
            raise FormatError(f"Unsupported Roughtime version: {self.version:#x}")
        else:
            include_versions = ProtocolProfile.from_version(self.version).vers_tag_required
        if include_versions:
            message.tags.append(Tag(tag=tags.VER, value=struct.pack("<I", self.version)))
            message.tags.append(
                Tag(tag=tags.VERS, value=b"".join(struct.pack("<I", v) for v in self.versions))
            )

        message.tags.sort(key=lambda t: t.tag)
        return message.to_bytes()


@dataclass
class Delegation:
    public_key: bytes
    min_time: int
    max_time: int
    _min_time_us: int | None = field(default=None, repr=False, compare=False)
    _max_time_us: int | None = field(default=None, repr=False, compare=False)

    @property
    def min_time_us(self) -> int:
        return _resolve_us(self.min_time, self._min_time_us)

    @property
    def max_time_us(self) -> int:
        return _resolve_us(self.max_time, self._max_time_us)

    @classmethod
    def from_bytes(cls, data: bytes, *, profile: ProtocolProfile) -> Delegation:
        dele_tags = Message.from_bytes(data).tags
        public_key = get_by_tag(dele_tags, tags.PUBK).value
        if len(public_key) != ED25519_PUBLIC_KEY_SIZE:
            raise PacketError(
                f"Invalid PUBK size {len(public_key)}, expected {ED25519_PUBLIC_KEY_SIZE}"
            )
        min_time, min_time_us = _from_wire_time(
            unpack_uint64(get_by_tag(dele_tags, tags.MINT).value, what="MINT"),
            use_mjd=profile.use_mjd,
            in_us=profile.cert_times_in_microseconds,
        )
        max_time, max_time_us = _from_wire_time(
            unpack_uint64(get_by_tag(dele_tags, tags.MAXT).value, what="MAXT"),
            use_mjd=profile.use_mjd,
            in_us=profile.cert_times_in_microseconds,
        )
        return cls(
            public_key=public_key,
            min_time=min_time,
            max_time=max_time,
            _min_time_us=min_time_us,
            _max_time_us=max_time_us,
        )

    def to_bytes(self, *, profile: ProtocolProfile | None = None) -> bytes:
        in_us = bool(profile and profile.cert_times_in_microseconds)
        min_time = _to_wire_time(self.min_time, self._min_time_us, profile, in_us=in_us)
        max_time = _to_wire_time(self.max_time, self._max_time_us, profile, in_us=in_us)

        message = Message(
            tags=[
                Tag(tag=tags.PUBK, value=self.public_key),
                Tag(tag=tags.MINT, value=struct.pack("<Q", min_time)),
                Tag(tag=tags.MAXT, value=struct.pack("<Q", max_time)),
            ]
        )
        message.tags.sort(key=lambda t: t.tag)
        return message.to_bytes()


@dataclass
class Certificate:
    delegation: Delegation
    signature: bytes

    @classmethod
    def _from_bytes_with_raw(
        cls, data: bytes, *, profile: ProtocolProfile
    ) -> tuple[Certificate, bytes]:
        msg_tags = Message.from_bytes(data).tags
        dele_raw = get_by_tag(msg_tags, tags.DELE).value
        return (
            cls(
                delegation=Delegation.from_bytes(dele_raw, profile=profile),
                signature=get_by_tag(msg_tags, tags.SIG).value,
            ),
            dele_raw,
        )

    @classmethod
    def from_bytes(cls, data: bytes, *, profile: ProtocolProfile) -> Certificate:
        return cls._from_bytes_with_raw(data, profile=profile)[0]

    @classmethod
    def signed(
        cls,
        delegation: Delegation,
        *,
        private_key: ed25519.Ed25519PrivateKey,
        context_string: bytes,
        profile: ProtocolProfile | None = None,
    ) -> Certificate:
        dele_bytes = delegation.to_bytes(profile=profile)
        signature = private_key.sign(context_string + dele_bytes)
        return cls(delegation=delegation, signature=signature)

    def to_bytes(self, *, profile: ProtocolProfile | None = None) -> bytes:
        message = Message(
            tags=[
                Tag(tag=tags.DELE, value=self.delegation.to_bytes(profile=profile)),
                Tag(tag=tags.SIG, value=self.signature),
            ]
        )
        message.tags.sort(key=lambda t: t.tag)
        return message.to_bytes()


@dataclass
class Response:
    """Shared response data model for both client and server."""

    signature: bytes
    """The signature over the signed response"""

    nonce: bytes
    """The nonce used in the request/response"""

    type: int | None
    """The type of the response (should be TYPE_RESPONSE). May be None for < draft-14."""

    path: list[bytes]
    """The PATH tag value from the response. Used for the Merkle tree."""

    signed_response: SignedResponse
    """The parsed signed response"""

    certificate: Certificate
    """The certificate used to derive the public key."""

    index: int
    """The index of the request leaf in the Merkle tree."""

    def to_message(self, *, profile: ProtocolProfile) -> Message:
        """Serialize to a Roughtime message for sending."""
        srep_raw = self.signed_response.to_bytes(profile=profile)

        resp = Message(
            tags=[
                Tag(tag=tags.SIG, value=self.signature),
                Tag(tag=tags.NONC, value=self.nonce),
                Tag(tag=tags.PATH, value=b"".join(self.path)),
                Tag(tag=tags.SREP, value=srep_raw),
                Tag(tag=tags.CERT, value=self.certificate.to_bytes(profile=profile)),
                Tag(tag=tags.INDX, value=struct.pack("<I", self.index)),
            ]
        )

        if profile.type_tag_required:
            if self.type is None:
                raise FormatError("Response TYPE is required for this version")
            resp.tags.append(Tag(tag=tags.TYPE, value=struct.pack("<I", self.type)))

        if profile.ver_tag_in_response:
            resp.tags.append(Tag(tag=tags.VER, value=struct.pack("<I", profile.version)))

        resp.tags.sort(key=lambda t: t.tag)
        return resp

    @classmethod
    def from_message(
        cls,
        message: Message,
        *,
        profile: ProtocolProfile,
        srep_message: Message | None = None,
    ) -> tuple[Response, bytes, bytes]:
        """Parse from a Roughtime message.

        Returns the Response and the raw bytes of DELE and SREP tags
        (needed for signature verification).
        """
        sig = get_by_tag(message.tags, tags.SIG)
        nonc = get_by_tag(message.tags, tags.NONC)

        type_tag = find_by_tag(message.tags, tags.TYPE)
        type = None
        if type_tag is not None:
            type = unpack_uint32(type_tag.value, what="TYPE")

            if type != tags.TYPE_RESPONSE:
                raise PacketError(f"Expected TYPE_RESPONSE, got {type}")
        elif profile.type_tag_required:
            raise PacketError("TYPE tag missing in response")

        path = get_by_tag(message.tags, tags.PATH).value
        hash_size = profile.hash_size
        hash_count, remainder = divmod(len(path), hash_size)
        if remainder:
            raise PacketError(f"PATH length must be a multiple of {hash_size} bytes")
        max_path_hashes = profile.max_path_hashes
        if max_path_hashes is not None and hash_count > max_path_hashes:
            raise PacketError(f"PATH contains {hash_count} hashes (max {max_path_hashes})")

        srep = get_by_tag(message.tags, tags.SREP)
        cert = get_by_tag(message.tags, tags.CERT)
        indx = get_by_tag(message.tags, tags.INDX)

        certificate, dele_raw = Certificate._from_bytes_with_raw(cert.value, profile=profile)
        signed_response = (
            SignedResponse.from_message(srep_message, profile=profile)
            if srep_message is not None
            else SignedResponse.from_bytes(srep.value, profile=profile)
        )

        response = cls(
            signature=sig.value,
            nonce=nonc.value,
            type=type,
            path=split_into_chunks(path, hash_size),
            signed_response=signed_response,
            certificate=certificate,
            index=unpack_uint32(indx.value, what="INDX"),
        )

        return response, dele_raw, srep.value
