from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
from collections import Counter, defaultdict
from dataclasses import dataclass
from importlib import resources
from random import SystemRandom
from typing import TYPE_CHECKING, Any, Literal, NotRequired, TypedDict, cast
from urllib.parse import urlsplit

from roughly.client import VerifiableResponse, send_request
from roughly.errors import RoughtimeError, VerificationError
from roughly.shared import (
    DRAFT_VERSION_ZERO,
    ED25519_PUBLIC_KEY_SIZE,
    GOOGLE_ROUGHTIME_VERSION,
    RFC_VERSION,
    SUPPORTED_VERSIONS,
    decode_ed25519_key,
    partial_sha512,
)
from roughly.transports import validate_protocol

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Mapping, Sequence
    from pathlib import Path

    from roughly.transports import Protocol

# Because Cloudflare's ecosystem file uses version strings instead of integers
VERSION_LOOKUP: dict[str, int] = {
    "IETF-Roughtime": DRAFT_VERSION_ZERO | 7,
    "Google-Roughtime": GOOGLE_ROUGHTIME_VERSION,
    "1": RFC_VERSION,
}

logger = logging.getLogger(__name__)

MIN_SERVERS = 3
RAND_SIZE = 32


class BadReport(RoughtimeError):  # noqa: N818
    """Raised when a malfeasance report is invalid."""


class MalfeasanceResponse(TypedDict):
    rand: NotRequired[str]
    request: str
    response: str
    publicKey: str


class MalfeasanceReport(TypedDict):
    responses: list[MalfeasanceResponse]


@dataclass
class Address:
    protocol: Protocol
    address: str


@dataclass
class Server:
    name: str
    version: int
    public_key_type: Literal["ed25519"]
    public_key: bytes
    addresses: list[Address]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Server:
        name = data["name"]
        operator_name(name)

        version = data["version"]
        if isinstance(version, str):
            if version not in VERSION_LOOKUP:
                raise ValueError(f"Unknown Roughtime version {version!r} for {name!r}")
            version = VERSION_LOOKUP[version]
        elif isinstance(version, bool) or version not in SUPPORTED_VERSIONS:
            raise ValueError(f"Unsupported Roughtime version {version!r} for {name!r}")

        public_key_type = data["publicKeyType"]
        if public_key_type != "ed25519":
            raise ValueError(f"Unsupported public key type {public_key_type!r} for {name!r}")

        return cls(
            name=name,
            version=version,
            public_key_type=public_key_type,
            public_key=decode_ed25519_key(data["publicKey"], what=f"public key for {name!r}"),
            addresses=[
                Address(
                    protocol=validate_protocol(addr["protocol"], what="address protocol"),
                    address=addr["address"],
                )
                for addr in data["addresses"]
            ],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "publicKeyType": self.public_key_type,
            "publicKey": base64.b64encode(self.public_key).decode("utf-8"),
            "addresses": [
                {
                    "protocol": addr.protocol,
                    "address": addr.address,
                }
                for addr in self.addresses
            ],
        }


type QueryResult = tuple[Server, VerifiableResponse, bytes]
type VerifiedResponse = tuple[bytes, VerifiableResponse]


def load_ecosystem(path: Path) -> list[Server]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    return [Server.from_dict(item) for item in data["servers"]]


def load_default_ecosystem() -> list[Server]:
    """Load the bundled ecosystem JSON."""
    with resources.as_file(resources.files("roughly").joinpath("ecosystem.json")) as path:
        return load_ecosystem(path)


def encode_public_key(public_key: bytes) -> str:
    """Encode raw public key bytes as canonical ASCII base64."""
    return base64.b64encode(public_key).decode("ascii")


def operator_name(name: object) -> str | None:
    """Read the optional operator prefix in a server's ecosystem entry."""
    if not isinstance(name, str):
        raise TypeError("Server name must be a string")
    operator, separator, server = name.partition("#")
    if not operator or (separator and not server):
        raise ValueError(f"Invalid server name {name!r}, expected [operator#]server")
    return operator if separator else None


def resolve_groups(servers: Iterable[Server], *, by_operator: bool = True) -> dict[bytes, str]:
    """Map each unique server key to its group name (operator label or unique server name)."""
    seen_keys: set[bytes] = set()
    parsed: list[tuple[Server, str | None]] = []
    for server in servers:
        if server.public_key in seen_keys:
            raise ValueError(f"Duplicate public key {encode_public_key(server.public_key)}")
        seen_keys.add(server.public_key)
        parsed.append((server, operator_name(server.name) if by_operator else None))

    name_counts = Counter(server.name for server, _ in parsed)
    operator_names = {operator for _, operator in parsed if operator is not None}

    groups: dict[bytes, str] = {}
    for server, operator in parsed:
        if operator is not None:
            groups[server.public_key] = operator
        elif name_counts[server.name] == 1 and server.name not in operator_names:
            groups[server.public_key] = server.name
        else:
            groups[server.public_key] = encode_public_key(server.public_key)
    return groups


async def _query_server(
    server: Server, *, timeout: float, nonce: bytes | None = None
) -> tuple[Server, VerifiableResponse | None]:
    ordered_addresses = [
        *(addr for addr in server.addresses if addr.protocol == "udp"),
        *(addr for addr in server.addresses if addr.protocol == "tcp"),
    ]
    logger.debug(
        "Querying server %s at addresses: %s",
        server.name,
        ", ".join(f"{addr.protocol}://{addr.address}" for addr in ordered_addresses),
    )

    for addr in ordered_addresses:
        try:
            parsed = urlsplit(f"//{addr.address}")
            if not parsed.hostname or not parsed.port:
                logger.debug("Skipping invalid address %r for server %s", addr.address, server.name)
                continue
            async with asyncio.timeout(timeout):
                response = await send_request(
                    parsed.hostname,
                    parsed.port,
                    server.public_key,
                    nonce=nonce,
                    versions=(server.version,),
                    protocol=addr.protocol,
                )
                return server, response
        except (OSError, RoughtimeError, ValueError):
            logger.exception("Failed to query server %s at address %s", server.name, addr.address)

    return server, None


async def reachable_servers(servers: Collection[Server], *, timeout: float = 1.0) -> list[Server]:
    """Return all servers that answered a verified reachability probe."""
    results = await asyncio.gather(*(_query_server(s, timeout=timeout) for s in servers))
    return [server for server, response in results if response is not None]


async def pick_servers(servers: Collection[Server], *, timeout: float = 1.0) -> list[Server]:
    """Randomly select three reachable servers from distinct operator or key groups."""
    try:
        groups_by_key = resolve_groups(servers)
    except (TypeError, ValueError) as exc:
        raise RoughtimeError(str(exc)) from exc

    reachable = await reachable_servers(servers, timeout=timeout)
    if len(reachable) < MIN_SERVERS:
        raise RoughtimeError(
            "A measurement requires at least three reachable servers with distinct keys"
        )

    groups: dict[str, list[Server]] = defaultdict(list)
    for server in reachable:
        groups[groups_by_key[server.public_key]].append(server)
    if len(groups) < MIN_SERVERS:
        raise RoughtimeError(
            "A measurement requires three distinct operator or key groups among reachable servers"
        )

    rng = SystemRandom()
    return [rng.choice(group) for group in rng.sample(list(groups.values()), MIN_SERVERS)]


async def query_servers(servers: Collection[Server]) -> list[QueryResult]:
    """Query the selected servers twice in order, chaining nonces across both passes.

    Args:
        servers (Collection[Server]): The servers to query.

    Raises:
        RoughtimeError: If fewer than three distinct keys are supplied or a query fails.

    Returns:
        list[QueryResult]: A list of (server, response, rand) tuples in query order.
            rand is the 32-byte value used to generate the request nonce.
    """
    sequence = tuple(servers)
    if len({s.public_key for s in sequence}) < MIN_SERVERS:
        raise RoughtimeError("A measurement requires at least three servers with distinct keys")

    responses: list[QueryResult] = []
    previous: VerifiableResponse | None = None
    for server in sequence * 2:
        rand = os.urandom(RAND_SIZE)
        nonce = partial_sha512(previous.raw + rand) if previous is not None else rand
        _, response = await _query_server(server, timeout=5.0, nonce=nonce)
        if response is None:
            raise RoughtimeError(f"Failed to query {server.name}")
        responses.append((server, response, rand))
        previous = response
    return responses


def responses_consistent(responses: Iterable[QueryResult]) -> bool:
    """Check the causal ordering of results returned by query_servers."""
    return _causally_ordered(response for _, response, _ in responses)


def _causally_ordered(responses: Iterable[VerifiableResponse]) -> bool:
    latest_lower_bound: int | None = None
    for response in responses:
        lower_bound, upper_bound = response.time_bounds_us()
        # Comparing against the greatest earlier lower bound covers all earlier responses.
        if latest_lower_bound is not None and latest_lower_bound > upper_bound:
            return False
        if latest_lower_bound is None or lower_bound > latest_lower_bound:
            latest_lower_bound = lower_bound

    return True


def malfeasance_report(responses: Iterable[QueryResult]) -> MalfeasanceReport:
    """Serialize query results in receipt order without checking for malfeasance."""
    entries: list[MalfeasanceResponse] = []
    for server, response, rand in responses:
        entries.append(
            {
                "rand": base64.b64encode(rand).decode("utf-8"),
                "request": base64.b64encode(response.request).decode("utf-8"),
                "response": base64.b64encode(response.raw).decode("utf-8"),
                "publicKey": base64.b64encode(server.public_key).decode("utf-8"),
            }
        )
    return {"responses": entries}


def confirm_malfeasance(
    report: MalfeasanceReport,
) -> bool:
    """Confirm whether a malfeasance report indicates inconsistent responses.

    Args:
        report (MalfeasanceReport): The malfeasance report to check.

    Raises:
        BadReport: If the malfeasance report is invalid.

    Returns:
        bool: Whether the malfeasance report indicates inconsistent responses.
    """
    return not _causally_ordered(response for _, response in verify_malfeasance_report(report))


def _decode_report_field(
    entry: Mapping[object, object], field: str, *, expected_len: int | None = None
) -> bytes:
    if field not in entry:
        raise BadReport(f"Missing {field} in malfeasance report")
    value = entry[field]
    if not isinstance(value, str):
        raise BadReport(f"Invalid {field} in malfeasance report")
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise BadReport(f"Invalid base64 for {field} in malfeasance report") from exc
    if expected_len is not None and len(decoded) != expected_len:
        raise BadReport(f"Invalid {field} length in malfeasance report")
    return decoded


def _verify_report_entry(entry: object, previous: VerifiableResponse | None) -> VerifiedResponse:
    if not isinstance(entry, dict):
        raise BadReport("Expected a response object in malfeasance report")
    fields = cast("Mapping[object, object]", entry)
    rand = b""
    if previous is not None or "rand" in fields:
        rand = _decode_report_field(fields, "rand", expected_len=RAND_SIZE)
    public_key = _decode_report_field(fields, "publicKey", expected_len=ED25519_PUBLIC_KEY_SIZE)
    response = VerifiableResponse.from_packet(
        raw=_decode_report_field(fields, "response"),
        request=_decode_report_field(fields, "request"),
    )
    response.verify(public_key)

    if previous is not None and response.nonce != partial_sha512(previous.raw + rand):
        raise BadReport("Invalid nonce chaining in malfeasance report")
    return public_key, response


def verify_malfeasance_report(report: object) -> list[VerifiedResponse]:
    """Validate a report and return its verified key and response pairs in receipt order."""
    entries = None
    if isinstance(report, dict):
        entries = cast("Mapping[object, object]", report).get("responses")
    if not isinstance(entries, list):
        raise BadReport("Expected a malfeasance report with a responses array")

    responses: list[VerifiedResponse] = []
    previous: VerifiableResponse | None = None
    for index, entry in enumerate(cast("Sequence[object]", entries), start=1):
        try:
            public_key, response = _verify_report_entry(entry, previous)
        except VerificationError as exc:
            raise BadReport(
                f"Response {index}: Verification failed in malfeasance report: {exc}"
            ) from exc
        except RoughtimeError as exc:
            raise BadReport(f"Response {index}: {exc}") from exc
        responses.append((public_key, response))
        previous = response
    return responses
