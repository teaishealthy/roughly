from __future__ import annotations

import asyncio
import contextlib
import copy
import enum
import logging
import os
import string
import struct
import time
from collections import defaultdict
from random import SystemRandom
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from cryptography.hazmat.primitives.asymmetric import ed25519

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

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
    GOOGLE_ROUGHTIME_SENTINEL,
    PACKET_SIZE,
    RFC_DELEGATION_CONTEXT_STRING,
    RFC_VERSION,
    UINT32_MAX,
    ProfileKey,
    ProtocolProfile,
    build_supported_versions,
    find_by_tag,
    format_versions,
    is_draft_version,
    partial_sha512,
    pop_by_tag,
    unpack_uint32,
    unpack_uint32_list,
    versions_strictly_increasing,
)

random = SystemRandom()

logger = logging.getLogger(__name__)


DEFAULT_RADIUS = 3
CLIENT_VERSIONS_SUPPORTED = (RFC_VERSION, *build_supported_versions(10, 15))

CERT_VALIDITY = 60 * 60  # 1 hour

GREASE_PROBABILITY = 0.001

TCP_MAX_MSG_LEN = 4096
TCP_READ_TIMEOUT = 5.0
TCP_CONNECTION_TIMEOUT = 60.0
TCP_MAX_IN_FLIGHT = 16
TCP_MAX_CONNECTIONS = 1024


class DropAction(enum.Enum):
    """Action a transport takes when a request produces no response."""

    IGNORE = enum.auto()
    CLOSE = enum.auto()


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

    new_srep_raw = srep.to_bytes()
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
    new_srep_raw = srep.to_bytes()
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
    cert_times_in_microseconds: bool = False,
) -> Certificate:
    """Create and sign a delegation certificate."""
    if cert_times_in_microseconds:
        min_time *= 1_000_000
        max_time *= 1_000_000

    return Certificate.signed(
        Delegation(
            min_time=min_time,
            max_time=max_time,
            public_key=public_key_bytes(delegated_key),
        ),
        private_key=long_term_key,
        context_string=delegation_string,
    )


class CertificateStore(NamedTuple):
    """The delegated signing key and the certificates issued for it."""

    certs: dict[bytes, Certificate]
    """Keyed on delegation_context bytes."""
    google_cert: Certificate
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
        delegated_key = generate_key()
        expiry = now + (CERT_VALIDITY if validity_seconds is None else validity_seconds)

        def make_cert(context: bytes, *, cert_times_in_microseconds: bool = False) -> Certificate:
            return create_certificate(
                long_term_key,
                delegated_key,
                now,
                expiry,
                context,
                cert_times_in_microseconds=cert_times_in_microseconds,
            )

        return cls(
            certs={
                RFC_DELEGATION_CONTEXT_STRING: make_cert(RFC_DELEGATION_CONTEXT_STRING),
                DELEGATION_CONTEXT_STRING: make_cert(DELEGATION_CONTEXT_STRING),
                DELEGATION_CONTEXT_STRING_OLD: make_cert(DELEGATION_CONTEXT_STRING_OLD),
            },
            google_cert=make_cert(DELEGATION_CONTEXT_STRING_OLD, cert_times_in_microseconds=True),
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


class WireRequest(NamedTuple):
    data: bytes
    protocol: Literal["udp", "tcp"]
    complete: Callable[[bytes | DropAction], Awaitable[None]]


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
    ) -> None:
        self.long_term_key: ed25519.Ed25519PrivateKey = long_term_key
        self.certificates: CertificateStore = certificates
        self.validity_seconds: int | None = validity_seconds
        self.radius: int = radius
        self.versions: tuple[int, ...] = versions
        self.grease: bool = grease
        self.grease_probability: float = grease_probability

        self.window_ms: float = window_ms

        self.queue: asyncio.Queue[WireRequest] = asyncio.Queue()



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

        for group in groups.values():
            self._process_group(group, midpoint, responses)

        return responses

    def _process_group(
        self,
        group: list[tuple[int, Request, ProtocolProfile]],
        midpoint: int,
        output: list[bytes | DropAction],
    ) -> None:
        ((_, _, profile), *_) = group

        try:
            radius_wire = _radius_on_wire(self.radius, profile)
        except FormatError:
            logger.exception("Dropping requests with an invalid response radius")
            for req_id, _, _ in group:
                output[req_id] = DropAction.CLOSE
            return

        requests_only = [req for _, req, _ in group]
        root, levels = build_merkle_tree(profile, requests_only)

        signed_responses: dict[ProtocolProfile, tuple[SignedResponse, bytes, Certificate]] = {}

        for merkle_idx, (req_id, req, req_profile) in enumerate(group):
            if req_profile not in signed_responses:
                midpoint_wire = (
                    midpoint * 1_000_000 if req_profile.midpoint_in_microseconds else midpoint
                )
                srep = SignedResponse(
                    radius=radius_wire,
                    midpoint=midpoint_wire,
                    root=root,
                    version=req_profile.version,
                    versions=self.versions,
                )
                sig = self.certificates.delegated_key.sign(
                    req_profile.response_context + srep.to_bytes()
                )
                cert = pick_cert(certificates=self.certificates, profile=req_profile)
                signed_responses[req_profile] = (srep, sig, cert)

            srep, sig, cert = signed_responses[req_profile]
            path = get_merkle_path(levels, merkle_idx)
            response = Response(
                signature=sig,
                nonce=req.nonce,
                type=tags.TYPE_RESPONSE if req_profile.packet_framing else None,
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

    async def _batch_processor(self, *, window_ms: float) -> None:
        loop = asyncio.get_running_loop()
        while True:
            batch = [await self.queue.get()]
            deadline = loop.time() + window_ms / 1000
            while (remaining := deadline - loop.time()) > 0:
                try:
                    batch.append(await asyncio.wait_for(self.queue.get(), timeout=remaining))
                except TimeoutError:
                    break

            if self.certificates.expiry < self.get_time():
                logger.info("Server key expired, refreshing")
                self.refresh()

            try:
                responses = self.handle_batch(batch)
            except Exception:
                logger.exception("Batch processing failed, dropping %d request(s)", len(batch))
                for req in batch:
                    await req.complete(DropAction.CLOSE)
                continue

            for resp, req in zip(responses, batch, strict=True):
                await req.complete(resp)

    async def serve(
        self,
        host: str = "0.0.0.0",  # noqa: S104
        port: int = DEFAULT_PORT,
        *,
        tcp: bool = True,
    ) -> None:
        """Start a Roughtime server.

        Args:
            host (str, optional): The host to bind to. Defaults to "0.0.0.0"
            port (int, optional): The port to listen on. Defaults to 5319.
            tcp (bool, optional): Also listen on TCP on the same host and port. Defaults to True.
        """
        udp_transport = await _start_udp_server(lambda: UDPHandler(self), host, port)
        tcp_server: asyncio.AbstractServer | None = None
        if tcp:
            tcp_port = port or udp_transport.get_extra_info("sockname")[1]
            tcp_server = await _start_tcp_server(self.queue, host, tcp_port)
        task = asyncio.get_running_loop().create_task(
            self._batch_processor(window_ms=self.window_ms)
        )

        try:
            await asyncio.Event().wait()
        finally:
            udp_transport.close()
            if tcp_server is not None:
                tcp_server.close()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            if tcp_server is not None:
                await tcp_server.wait_closed()

    @staticmethod
    def get_time() -> int:
        return int(time.time())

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
    ) -> Server:
        if not 0 < radius <= UINT32_MAX:
            raise FormatError("RADI must be a nonzero uint32 value")
        server_versions = (
            CLIENT_VERSIONS_SUPPORTED if versions is None else tuple(sorted(set(versions)))
        )
        if not server_versions or any(
            not 0 <= version <= UINT32_MAX
            or (version != RFC_VERSION and not is_draft_version(version))
            for version in server_versions
        ):
            raise FormatError("VERS must contain supported IETF Roughtime version numbers")
        for version in server_versions:
            max_versions = ProtocolProfile.from_version(version).max_versions
            if max_versions is not None and len(server_versions) > max_versions:
                raise FormatError(
                    f"VERS contains {len(server_versions)} entries (max {max_versions})"
                )

        if grease_probability is None:
            grease_probability = GREASE_PROBABILITY

        long_term = load_key(private_key) if private_key else generate_key()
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
        )

    def refresh(self) -> None:
        self.certificates = self.certificates.refresh(
            self.long_term_key, now=self.get_time(), validity_seconds=self.validity_seconds
        )


class Request(NamedTuple):
    wire: WireRequest

    versions: tuple[int, ...]
    nonce: bytes

    type: int | None
    srv: bytes | None

    @classmethod
    def from_bytes(cls, wire: WireRequest) -> Request | None:
        packet = Packet.from_bytes(wire.data)
        msg_tags = packet.message.tags

        if not packet.framed:
            versions = (GOOGLE_ROUGHTIME_SENTINEL,)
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
        )

    def validate(self, profile: ProtocolProfile) -> bool:
        """Validate a parsed request for the negotiated profile.

        Returns False for requests that RFC 10049 says MUST be ignored, and raises
        PacketError for malformed tag values.
        """
        if profile.type_tag_required and (self.type is None or self.type != tags.TYPE_REQUEST):
            return False

        if len(self.nonce) != profile.nonce_size:
            raise PacketError(f"Invalid NONC size {len(self.nonce)}, expected {profile.nonce_size}")

        max_versions = profile.max_versions
        if max_versions is not None and len(self.versions) > max_versions:
            raise PacketError(f"VER contains {len(self.versions)} entries (max {max_versions})")
        if profile.sorted_versions and not versions_strictly_increasing(self.versions):
            raise PacketError("VER list must be strictly ascending and unique")

        return True


def select_version(client: Sequence[int], server_set: frozenset[int]) -> int | None:
    if GOOGLE_ROUGHTIME_SENTINEL in client:
        return GOOGLE_ROUGHTIME_SENTINEL
    common = set(client) & server_set
    if RFC_VERSION in common:
        return RFC_VERSION
    return max(common) if common else None


def build_merkle_tree(
    profile: ProtocolProfile, requests: Sequence[Request]
) -> tuple[bytes, list[list[bytes]]]:
    leaves: list[bytes] = []

    for r in requests:
        raw = r.wire.data if profile.leaf_from_request else r.nonce
        leaves.append(profile.hasher(b"\x00" + raw))

    size = 1
    while size < len(leaves):
        size *= 2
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


def _radius_on_wire(radius: int, profile: ProtocolProfile) -> int:
    radius_wire = radius * 1_000_000 if profile.midpoint_in_microseconds else radius
    if not 0 < radius_wire <= UINT32_MAX:
        raise FormatError("RADI must fit a nonzero uint32 in the negotiated version's units")
    return radius_wire


def pick_cert(*, certificates: CertificateStore, profile: ProtocolProfile) -> Certificate:
    if not profile.packet_framing:  # Google
        return certificates.google_cert
    return certificates.certs[profile.delegation_context]



class UDPHandler(asyncio.DatagramProtocol):
    def __init__(self, server: Server) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        async def complete(result: bytes | DropAction) -> None:
            if self.transport and isinstance(result, bytes):
                self.transport.sendto(result, (addr[0], addr[1]))

        self.server.queue.put_nowait(WireRequest(data=data, protocol="udp", complete=complete))


async def _start_udp_server(
    factory: Callable[[], asyncio.DatagramProtocol],
    host: str,
    port: int,
) -> asyncio.DatagramTransport:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(factory, local_addr=(host, port))
    bound_host, bound_port = transport.get_extra_info("sockname")[:2]
    logger.info("Listening on UDP %s:%d", bound_host, bound_port)
    return transport


class _TCPConnection:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        addr: Any,
        queue: asyncio.Queue[WireRequest],
        *,
        max_msg_len: int,
        read_timeout: float,
        connection_timeout: float,
        max_in_flight: int,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.addr = addr
        self.queue = queue
        self.max_msg_len = max_msg_len
        self.read_timeout = read_timeout
        self.connection_timeout = connection_timeout
        self.max_in_flight = max_in_flight

        self.resp_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.closed = False
        self.read_done = False
        self.in_flight = 0
        self._writer_task: asyncio.Task[None] | None = None

    def request_close(self) -> None:
        if not self.closed:
            self.closed = True
            if self._writer_task is not None and self._writer_task is not asyncio.current_task():
                self._writer_task.cancel()
            self.writer.close()

    def _maybe_finish_writer(self) -> None:
        if self.read_done and self.in_flight == 0 and not self.closed:
            self.resp_queue.put_nowait(None)

    async def complete(self, result: bytes | DropAction) -> None:
        if self.closed:
            return
        if result is DropAction.CLOSE:
            self.request_close()
            return
        if result is DropAction.IGNORE:
            self.in_flight -= 1
            self._maybe_finish_writer()
            return
        self.resp_queue.put_nowait(result)

    async def _read_packet(self) -> bytes | None:
        async with asyncio.timeout(self.read_timeout):
            header = await self.reader.readexactly(Packet.header_size)
            if self.in_flight >= self.max_in_flight:
                logger.debug(
                    "TCP %s exceeded max_in_flight (%d), closing", self.addr, self.max_in_flight
                )
                return None
            magic, msg_len = struct.unpack("<QI", header)
            if magic != Packet.magic:
                logger.debug("TCP %s sent invalid magic, closing", self.addr)
                return None
            if msg_len > self.max_msg_len:
                logger.debug(
                    "TCP %s declared oversized message (%d > %d), closing",
                    self.addr,
                    msg_len,
                    self.max_msg_len,
                )
                return None
            data = await self.reader.readexactly(msg_len)
        return header + data

    async def _writer_loop(self) -> None:
        try:
            while (item := await self.resp_queue.get()) is not None:
                self.writer.write(item)
                await self.writer.drain()
                self.in_flight -= 1
                self._maybe_finish_writer()
        except (ConnectionError, OSError):
            logger.debug("TCP %s write failed, closing", self.addr)
            self.request_close()

    async def _reader_loop(self) -> None:
        while not self.closed:
            try:
                packet = await self._read_packet()
            except asyncio.IncompleteReadError as exc:
                if self.closed:
                    return
                if exc.partial:
                    logger.debug("TCP %s sent truncated packet, closing", self.addr)
                    self.request_close()
                else:
                    self.read_done = True
                    self._maybe_finish_writer()
                return
            except (TimeoutError, ConnectionError, OSError):
                logger.debug("TCP %s read failed, closing", self.addr)
                self.request_close()
                return

            if packet is None:
                self.request_close()
                return
            if self.closed:
                return

            self.in_flight += 1
            self.queue.put_nowait(
                WireRequest(data=packet, protocol="tcp", complete=self.complete)
            )

    async def run(self) -> None:
        self._writer_task = asyncio.create_task(self._writer_loop())
        try:
            async with asyncio.timeout(self.connection_timeout):
                await self._reader_loop()
                if not self.closed:
                    with contextlib.suppress(asyncio.CancelledError):
                        await self._writer_task
        except TimeoutError:
            logger.debug("TCP %s connection timed out, closing", self.addr)
        finally:
            self.closed = True
            self._writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._writer_task
            await _close_stream(self.writer)


async def _close_stream(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()


async def _start_tcp_server(
    queue: asyncio.Queue[WireRequest],
    host: str,
    port: int,
    *,
    max_msg_len: int = TCP_MAX_MSG_LEN,
    read_timeout: float = TCP_READ_TIMEOUT,
    connection_timeout: float = TCP_CONNECTION_TIMEOUT,
    max_in_flight: int = TCP_MAX_IN_FLIGHT,
    max_connections: int = TCP_MAX_CONNECTIONS,
) -> asyncio.AbstractServer:
    active_connections = 0

    async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal active_connections
        addr = writer.get_extra_info("peername")
        if addr is None:
            logger.warning("TCP connection with no peername, closing")
            await _close_stream(writer)
            return

        if active_connections >= max_connections:
            logger.warning("TCP connection limit reached (%d), closing %s", max_connections, addr)
            await _close_stream(writer)
            return

        active_connections += 1
        try:
            conn = _TCPConnection(
                reader,
                writer,
                addr,
                queue,
                max_msg_len=max_msg_len,
                read_timeout=read_timeout,
                connection_timeout=connection_timeout,
                max_in_flight=max_in_flight,
            )
            await conn.run()
        finally:
            active_connections -= 1

    server = await asyncio.start_server(handle_tcp, host, port)
    if server.sockets:
        bound_host, bound_port = server.sockets[0].getsockname()[:2]
        logger.info("Listening on TCP %s:%d", bound_host, bound_port)
    return server
