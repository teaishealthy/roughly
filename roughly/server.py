from __future__ import annotations

import asyncio
import contextlib
import copy
import logging
import os
import string
import time
from collections import defaultdict
from random import SystemRandom
from typing import TYPE_CHECKING, NamedTuple

from cryptography.hazmat.primitives.asymmetric import ed25519

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

from roughly.errors import FormatError, RoughtimeError
from roughly.models import (
    Certificate,
    Delegation,
    Message,
    Packet,
    PacketError,
    Response,
    SignedResponse,
    Tag,
    tags,
)
from roughly.shared import (
    DEFAULT_PORT,
    DELEGATION_CONTEXT_STRING,
    DELEGATION_CONTEXT_STRING_OLD,
    DRAFT_VERSION_ZERO,
    GOOGLE_ROUGHTIME_VERSION,
    MAX_MERKLE_HEIGHT,
    MICROSECONDS_PER_SECOND,
    PACKET_SIZE,
    RFC_DELEGATION_CONTEXT_STRING,
    RFC_VERSION,
    SUPPORTED_VERSIONS,
    UINT32_MAX,
    ProfileKey,
    ProtocolProfile,
    build_supported_versions,
    find_by_tag,
    format_versions,
    partial_sha512,
    pop_by_tag,
    unpack_uint32,
    unpack_uint32_list,
    validate_ver_list,
)
from roughly.transports import (
    DropAction,
    UDPHandler,
    WireRequest,
    _start_tcp_server,
    _start_udp_server,
    _TCPServer,
    _UDPServer,
)

random = SystemRandom()

logger = logging.getLogger(__name__)


DEFAULT_RADIUS = 3
CLIENT_VERSIONS_SUPPORTED = (
    RFC_VERSION,
    *build_supported_versions(10, 15),
    GOOGLE_ROUGHTIME_VERSION,
)

CERT_VALIDITY = 60 * 60  # 1 hour

GREASE_PROBABILITY = 0.001

MAX_BATCH_SIZE = 1024
MAX_QUEUE_SIZE = 4096


def grease_add_undefined_tag(
    server: Server,  # noqa: ARG001
    profile: ProtocolProfile,  # noqa: ARG001
    message: Message,
) -> Message:
    tag_name = int.from_bytes(random.choices(string.ascii_uppercase.encode("ascii"), k=4))
    tag_value = os.urandom(random.randint(1, 16) * 4)

    message.tags.append(Tag(tag=tag_name, value=tag_value))
    message.tags.sort(key=lambda t: t.tag)
    return message


def grease_remove_random_tag(
    server: Server,  # noqa: ARG001
    profile: ProtocolProfile,  # noqa: ARG001
    message: Message,
) -> Message:
    if message.tags:
        message.tags.remove(random.choice(message.tags))
    return message


def grease_change_version(server: Server, profile: ProtocolProfile, message: Message) -> Message:
    srep_raw = pop_by_tag(message.tags, tags.SREP)
    srep = SignedResponse.from_bytes(srep_raw.value, profile=profile)

    forbidden = set(server.versions) | {srep.version}
    while True:
        candidate = DRAFT_VERSION_ZERO | random.randint(20, 0xFFFF)
        if candidate not in forbidden:
            break
    srep.version = candidate

    new_srep_raw = srep.to_bytes(profile=profile)
    new_sig = server.certificates.delegated_key.sign(profile.response_context + new_srep_raw)

    sig_tag = pop_by_tag(message.tags, tags.SIG)
    sig_tag.value = new_sig

    message.tags.append(Tag(tag=tags.SREP, value=new_srep_raw))
    message.tags.append(sig_tag)
    message.tags.sort(key=lambda t: t.tag)
    return message


def grease_change_time(
    server: Server,  # noqa: ARG001
    profile: ProtocolProfile,
    message: Message,
) -> Message:
    # Leave the original signature in place so the changed SREP fails verification.
    srep_raw = pop_by_tag(message.tags, tags.SREP)
    srep = SignedResponse.from_bytes(srep_raw.value, profile=profile)

    srep.midpoint = random.randint(0, 0x100000000)
    new_srep_raw = srep.to_bytes(profile=profile)
    message.tags.append(Tag(tag=tags.SREP, value=new_srep_raw))
    message.tags.sort(key=lambda t: t.tag)
    return message


GREASERS: list[Callable[[Server, ProtocolProfile, Message], Message]] = [
    grease_change_version,
    grease_change_time,
    grease_remove_random_tag,
    grease_add_undefined_tag,
]


def grease_message(server: Server, profile: ProtocolProfile, message: Message) -> Message:
    count = random.randint(1, len(GREASERS))
    chosen = random.sample(GREASERS, count)

    applied = 0
    for greaser in GREASERS:
        if greaser not in chosen:
            continue
        snapshot = copy.deepcopy(message)
        try:
            greaser(server, profile, message)
        except Exception:
            logger.debug("Greaser %s failed, reverting", greaser.__name__, exc_info=True)
            message = snapshot
            continue
        logger.debug("Applied greaser: %s", greaser.__name__)
        applied += 1

    if applied == 0:
        logger.warning("No greasers managed to apply.")

    return message


def generate_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def load_key(data: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(data)


def public_key_bytes(key: ed25519.Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def srv_hash(key: ed25519.Ed25519PrivateKey) -> bytes:
    return partial_sha512(b"\xff" + public_key_bytes(key))


def create_certificate(
    long_term_key: ed25519.Ed25519PrivateKey,
    delegated_key: ed25519.Ed25519PrivateKey,
    min_time: int,
    max_time: int,
    delegation_string: bytes,
    *,
    profile: ProtocolProfile | None = None,
) -> Certificate:
    """Create and sign a delegation certificate."""
    return Certificate.signed(
        Delegation(
            min_time=min_time,
            max_time=max_time,
            public_key=public_key_bytes(delegated_key),
        ),
        private_key=long_term_key,
        context_string=delegation_string,
        profile=profile,
    )


class CertificateStore(NamedTuple):
    """The delegated signing key and the certificates issued for it."""

    certs: dict[bytes, Certificate]
    """Keyed on delegation_context bytes."""
    google_cert: Certificate
    mjd_cert: Certificate
    min_time: int
    expiry: int
    delegated_key: ed25519.Ed25519PrivateKey

    @classmethod
    def create(
        cls,
        long_term_key: ed25519.Ed25519PrivateKey,
        *,
        now: int,
        validity_seconds: int | None = None,
    ) -> CertificateStore:
        effective_validity = CERT_VALIDITY if validity_seconds is None else validity_seconds
        if effective_validity <= 0:
            raise ValueError("validity_seconds must be positive")
        delegated_key = generate_key()
        expiry = now + effective_validity

        def make_cert(
            context: bytes,
            *,
            profile: ProtocolProfile | None = None,
        ) -> Certificate:
            return create_certificate(
                long_term_key,
                delegated_key,
                now,
                expiry,
                context,
                profile=profile,
            )

        google_profile = ProtocolProfile.from_version(GOOGLE_ROUGHTIME_VERSION)
        mjd_profile = ProtocolProfile.from_version(DRAFT_VERSION_ZERO | 7)
        return cls(
            certs={
                RFC_DELEGATION_CONTEXT_STRING: make_cert(RFC_DELEGATION_CONTEXT_STRING),
                DELEGATION_CONTEXT_STRING: make_cert(DELEGATION_CONTEXT_STRING),
                DELEGATION_CONTEXT_STRING_OLD: make_cert(DELEGATION_CONTEXT_STRING_OLD),
            },
            google_cert=make_cert(DELEGATION_CONTEXT_STRING_OLD, profile=google_profile),
            mjd_cert=make_cert(DELEGATION_CONTEXT_STRING, profile=mjd_profile),
            min_time=now,
            expiry=expiry,
            delegated_key=delegated_key,
        )

    def refresh(
        self,
        long_term_key: ed25519.Ed25519PrivateKey,
        *,
        now: int,
        validity_seconds: int | None = None,
    ) -> CertificateStore:
        return self.create(long_term_key, now=now, validity_seconds=validity_seconds)


class Server:
    def __init__(
        self,
        *,
        long_term_key: ed25519.Ed25519PrivateKey,
        certificates: CertificateStore,
        validity_seconds: int | None,
        radius: int,
        versions: tuple[int, ...],
        grease: bool,
        grease_probability: float,
        window_ms: float = 5.0,
        max_batch_size: int = MAX_BATCH_SIZE,
        max_queue_size: int = MAX_QUEUE_SIZE,
    ) -> None:
        if not versions or any(version not in SUPPORTED_VERSIONS for version in versions):
            raise FormatError("VERS must contain supported Roughtime version numbers")
        max_radius = (
            UINT32_MAX // MICROSECONDS_PER_SECOND
            if any(
                (p := ProtocolProfile.from_version(v)).midpoint_in_microseconds or p.use_mjd
                for v in versions
            )
            else UINT32_MAX
        )
        if not 0 < radius <= max_radius:
            raise FormatError(f"RADI must be in 1..{max_radius}")
        if max_batch_size <= 0:
            raise ValueError("max_batch_size must be positive")
        if max_batch_size > (1 << MAX_MERKLE_HEIGHT):
            raise ValueError(
                f"max_batch_size exceeds maximum Merkle tree capacity ({1 << MAX_MERKLE_HEIGHT})"
            )
        if max_queue_size <= 0:
            raise ValueError("max_queue_size must be positive")

        self.long_term_key: ed25519.Ed25519PrivateKey = long_term_key
        self.certificates: CertificateStore = certificates
        self.validity_seconds: int | None = validity_seconds
        self.radius: int = radius
        self.versions: tuple[int, ...] = versions
        self.grease: bool = grease
        self.grease_probability: float = grease_probability

        self.window_ms: float = window_ms
        self.max_batch_size: int = max_batch_size
        self.max_queue_size: int = max_queue_size

        self.queue: asyncio.Queue[WireRequest] = asyncio.Queue(maxsize=max_queue_size)

    def _parse_request(
        self,
        request: WireRequest,
        expected_srv: bytes,
        server_versions: frozenset[int],
    ) -> tuple[Request, ProtocolProfile] | DropAction:
        if request.protocol == "udp" and len(request.data) < PACKET_SIZE:
            logger.debug("Dropped UDP request that is too small")
            return DropAction.IGNORE

        try:
            req = Request.from_bytes(request)
            if req is None:
                logger.debug("Ignored request missing mandatory tag")
                return DropAction.IGNORE

            ver = select_version(req.versions, server_versions)
            if ver is None:
                logger.debug(
                    "Ignored request with no common version. Got %s, have %s",
                    format_versions(req.versions),
                    format_versions(self.versions),
                )
                return DropAction.IGNORE

            profile = ProtocolProfile.from_version(ver)
            if not req.validate(profile) or (req.srv is not None and req.srv != expected_srv):
                logger.debug("Ignored request failing request-level or SRV check")
                return DropAction.IGNORE
        except RoughtimeError:
            logger.debug("Rejected malformed request", exc_info=True)
            return DropAction.CLOSE

        return (req, profile)

    def handle_batch(self, requests: Sequence[WireRequest]) -> list[bytes | DropAction]:
        if not requests:
            return []

        expected = srv_hash(self.long_term_key)
        server_versions_set = frozenset(self.versions)
        responses: list[bytes | DropAction] = [DropAction.IGNORE] * len(requests)
        valid: list[tuple[int, Request, ProtocolProfile]] = []

        for i, request in enumerate(requests):
            result = self._parse_request(request, expected, server_versions_set)
            if isinstance(result, DropAction):
                responses[i] = result
            else:
                req, profile = result
                valid.append((i, req, profile))

        if not valid:
            return responses

        # Group by compatibility key: (hasher, leaf_from_request)
        groups: defaultdict[ProfileKey, list[tuple[int, Request, ProtocolProfile]]] = defaultdict(
            list
        )
        for req_id, req, profile in valid:
            groups[profile.key].append((req_id, req, profile))

        midpoint = self.get_time()
        if not (self.certificates.min_time <= midpoint <= self.certificates.expiry):
            logger.info("Server delegation certificate outside validity window, refreshing")
            self.refresh(now=midpoint)

        for group in groups.values():
            profile = group[0][2]
            max_height = profile.max_merkle_height
            max_group_size = min(self.max_batch_size, 1 << max_height)
            for offset in range(0, len(group), max_group_size):
                self._process_group(group[offset : offset + max_group_size], midpoint, responses)

        return responses

    def _process_group(
        self,
        group: list[tuple[int, Request, ProtocolProfile]],
        midpoint: int,
        output: list[bytes | DropAction],
    ) -> None:
        ((_, _, profile), *_) = group

        requests_only = [req for _, req, _ in group]
        root, levels = build_merkle_tree(profile, requests_only)

        signed_responses: dict[
            ProtocolProfile, tuple[SignedResponse, bytes, Certificate] | None
        ] = {}

        for merkle_idx, (req_id, req, req_profile) in enumerate(group):
            if req_profile not in signed_responses:
                srep = SignedResponse(
                    radius=self.radius,
                    midpoint=midpoint,
                    root=root,
                    version=req_profile.version,
                    versions=self.versions,
                )
                try:
                    srep_raw = srep.to_bytes(profile=req_profile)
                except FormatError:
                    logger.exception(
                        "Dropping requests with invalid response time for version %#x",
                        req_profile.version,
                    )
                    signed_responses[req_profile] = None
                else:
                    sig = self.certificates.delegated_key.sign(
                        req_profile.response_context + srep_raw
                    )
                    cert = pick_cert(certificates=self.certificates, profile=req_profile)
                    signed_responses[req_profile] = (srep, sig, cert)

            signed = signed_responses[req_profile]
            if signed is None:
                output[req_id] = DropAction.CLOSE
                continue

            srep, sig, cert = signed
            path = get_merkle_path(levels, merkle_idx)
            response = Response(
                signature=sig,
                nonce=req.nonce,
                type=tags.TYPE_RESPONSE if req_profile.type_tag_required else None,
                path=path,
                signed_response=srep,
                certificate=cert,
                index=merkle_idx,
            )
            message = response.to_message(profile=req_profile)

            if self.grease and random.random() < self.grease_probability:
                logger.debug("Greasing response for request %d", req_id)
                message = grease_message(self, req_profile, message)

            raw = Packet(message=message).dump(profile=req_profile)
            if req.wire.protocol == "udp" and len(raw) > len(req.wire.data):
                logger.debug(
                    "Dropping response larger than request (response: %d, request: %d)",
                    len(raw),
                    len(req.wire.data),
                )
                continue
            output[req_id] = raw

    async def _complete_request(self, req: WireRequest, result: bytes | DropAction) -> None:
        try:
            await req.complete(result)
        except Exception:
            logger.exception("Failed to deliver response for %s request", req.protocol)

    async def _batch_processor(self, *, window_ms: float) -> None:
        loop = asyncio.get_running_loop()
        while True:
            batch = [await self.queue.get()]
            deadline = loop.time() + window_ms / 1000
            while len(batch) < self.max_batch_size and (remaining := deadline - loop.time()) > 0:
                try:
                    batch.append(await asyncio.wait_for(self.queue.get(), timeout=remaining))
                except TimeoutError:
                    break

            try:
                responses = self.handle_batch(batch)
            except Exception:
                logger.exception("Batch processing failed, dropping %d request(s)", len(batch))
                for req in batch:
                    await self._complete_request(req, DropAction.CLOSE)
                continue

            for resp, req in zip(responses, batch, strict=True):
                await self._complete_request(req, resp)

    async def serve(
        self,
        host: str = "0.0.0.0",  # noqa: S104
        ports: Sequence[int] = (DEFAULT_PORT,),
        *,
        tcp: bool = True,
    ) -> None:
        """Start a Roughtime server.

        Args:
            host (str, optional): The host to bind to. Defaults to "0.0.0.0"
            ports (Sequence[int], optional): Ports to listen on. Defaults to (5319,).
            tcp (bool, optional): Also listen on TCP on the same host and ports. Defaults to True.
        """
        if not ports:
            raise ValueError("At least one port must be specified")

        udp_servers: list[_UDPServer] = []
        tcp_servers: list[_TCPServer] = []
        task: asyncio.Task[None] | None = None

        try:
            for p in ports:
                udp_server = await _start_udp_server(lambda: UDPHandler(self), host, p)
                udp_servers.append(udp_server)
                if tcp:
                    tcp_port = p or udp_server.get_extra_info("sockname")[1]
                    tcp_servers.append(await _start_tcp_server(self.queue, host, tcp_port))

            task = asyncio.get_running_loop().create_task(
                self._batch_processor(window_ms=self.window_ms)
            )
            await task
        finally:
            for udp_server in udp_servers:
                udp_server.close()
            for tcp_server in tcp_servers:
                tcp_server.close()
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            for tcp_server in tcp_servers:
                await tcp_server.wait_closed()

    @staticmethod
    def get_time() -> int:
        return round(time.time())

    @classmethod
    def create(
        cls,
        private_key: bytes | None = None,
        *,
        validity_seconds: int | None = None,
        radius: int = DEFAULT_RADIUS,
        versions: Sequence[int] | None = None,
        grease: bool = False,
        grease_probability: float | None = None,
        max_batch_size: int = MAX_BATCH_SIZE,
        max_queue_size: int = MAX_QUEUE_SIZE,
    ) -> Server:
        server_versions = (
            CLIENT_VERSIONS_SUPPORTED if versions is None else tuple(sorted(set(versions)))
        )

        if grease_probability is None:
            grease_probability = GREASE_PROBABILITY

        long_term = load_key(private_key) if private_key is not None else generate_key()
        certificates = CertificateStore.create(
            long_term, now=cls.get_time(), validity_seconds=validity_seconds
        )

        return cls(
            long_term_key=long_term,
            certificates=certificates,
            validity_seconds=validity_seconds,
            radius=radius,
            versions=server_versions,
            grease=grease,
            grease_probability=grease_probability,
            max_batch_size=max_batch_size,
            max_queue_size=max_queue_size,
        )

    def refresh(self, *, now: int | None = None) -> None:
        self.certificates = self.certificates.refresh(
            self.long_term_key,
            now=self.get_time() if now is None else now,
            validity_seconds=self.validity_seconds,
        )


class Request(NamedTuple):
    wire: WireRequest

    versions: tuple[int, ...]
    nonce: bytes

    type: int | None
    srv: bytes | None
    framed: bool

    @classmethod
    def from_bytes(cls, wire: WireRequest) -> Request | None:
        packet = Packet.from_bytes(wire.data)
        msg_tags = packet.message.tags

        if not packet.framed:
            versions = (GOOGLE_ROUGHTIME_VERSION,)
        else:
            ver = find_by_tag(msg_tags, tags.VER)
            if ver is None:
                return None
            versions = unpack_uint32_list(ver.value, what="VER")

        nonc = find_by_tag(msg_tags, tags.NONC)
        if nonc is None:
            return None

        typ = find_by_tag(msg_tags, tags.TYPE)
        type = unpack_uint32(typ.value, what="TYPE") if typ else None

        srv = find_by_tag(msg_tags, tags.SRV)
        # always an optional tag

        return Request(
            wire=wire,
            versions=versions,
            type=type,
            nonce=nonc.value,
            srv=srv.value if srv else None,
            framed=packet.framed,
        )

    def validate(self, profile: ProtocolProfile) -> bool:
        """Validate a parsed request for the negotiated profile.

        Returns False for requests that RFC 10049 says MUST be ignored, and raises
        PacketError for malformed tag values.
        """
        if self.framed != profile.packet_framing:
            return False

        if profile.type_tag_required and (self.type is None or self.type != tags.TYPE_REQUEST):
            return False

        if len(self.nonce) != profile.nonce_size:
            raise PacketError(f"Invalid NONC size {len(self.nonce)}, expected {profile.nonce_size}")

        validate_ver_list(self.versions, (profile,), error_cls=PacketError)

        return True


def select_version(client: Sequence[int], server_set: frozenset[int]) -> int | None:
    common = set(client) & server_set
    if RFC_VERSION in common:
        return RFC_VERSION
    return max(common) if common else None


def build_merkle_tree(
    profile: ProtocolProfile,
    requests: Sequence[Request],
    *,
    max_height: int | None = None,
) -> tuple[bytes, list[list[bytes]]]:
    if not requests:
        raise ValueError("Cannot build Merkle tree from empty requests")
    height_limit = profile.max_merkle_height if max_height is None else max_height
    height = (len(requests) - 1).bit_length()
    if height > height_limit:
        raise ValueError(f"Merkle tree height {height} exceeds maximum {height_limit}")

    leaves: list[bytes] = []

    for r in requests:
        raw = r.wire.data if profile.leaf_from_request else r.nonce
        leaves.append(profile.hasher(b"\x00" + raw))

    size = 1 << height
    while len(leaves) < size:
        leaves.append(leaves[-1])

    levels: list[list[bytes]] = [leaves]
    current = leaves

    while len(current) > 1:
        next_level = [
            profile.hasher(b"\x01" + current[i] + current[i + 1]) for i in range(0, len(current), 2)
        ]
        levels.append(next_level)
        current = next_level

    return levels[-1][0], levels


def get_merkle_path(levels: list[list[bytes]], index: int) -> list[bytes]:
    path: list[bytes] = []
    idx = index
    for level in levels[:-1]:
        sibling = idx ^ 1
        if sibling < len(level):
            path.append(level[sibling])
        idx //= 2
    return path


def pick_cert(*, certificates: CertificateStore, profile: ProtocolProfile) -> Certificate:
    if not profile.packet_framing:  # Google
        return certificates.google_cert
    if profile.use_mjd:
        return certificates.mjd_cert
    return certificates.certs[profile.delegation_context]
