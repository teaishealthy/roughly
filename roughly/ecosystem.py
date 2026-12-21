from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
from dataclasses import dataclass
from random import SystemRandom
from typing import TYPE_CHECKING, Any, Literal, NotRequired, TypedDict

from roughly.client import VerifiableResponse, send_request
from roughly.errors import VerificationError
from roughly.shared import (
    DRAFT_VERSION_ZERO,
    RFC_VERSION,
    RoughtimeError,
    partial_sha512,
)

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable
    from pathlib import Path

# Because Cloudflare's ecosystem file uses version strings instead of integers
VERSION_LOOKUP: dict[str, int] = {
    "IETF-Roughtime": DRAFT_VERSION_ZERO | 7,
    "Google-Roughtime": 3000600613,
    "1": RFC_VERSION,
}

logger = logging.getLogger(__name__)

MIN_SERVERS = 3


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
    protocol: Literal["udp"]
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
        if isinstance(data["version"], str):
            data["version"] = VERSION_LOOKUP.get(data["version"], 0)

        return cls(
            name=data["name"],
            version=data["version"],
            public_key_type=data["publicKeyType"],
            public_key=base64.b64decode(data["publicKey"]),
            addresses=[
                Address(
                    protocol=addr["protocol"],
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
            "publicKey": self.public_key.hex(),
            "addresses": [
                {
                    "protocol": addr.protocol,
                    "address": addr.address,
                }
                for addr in self.addresses
            ],
        }


type QueryResult = tuple[Server, VerifiableResponse, bytes]


def load_ecosystem(path: Path) -> list[Server]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    return [Server.from_dict(item) for item in data["servers"]]


async def _query_server(
    server: Server, *, timeout: float, nonce: bytes | None = None
) -> tuple[Server, VerifiableResponse | None]:
    logger.debug(
        "Querying server %s at addresses: %s",
        server.name,
        ", ".join(addr.address for addr in server.addresses),
    )

    for addr in server.addresses:
        if addr.protocol != "udp":
            continue
        try:
            host, port_str = addr.address.rsplit(":", 1)
            async with asyncio.timeout(timeout):
                response = await send_request(
                    host.removeprefix("[").removesuffix("]"),
                    int(port_str),
                    server.public_key,
                    nonce=nonce,
                    versions=(server.version,),
                )
                return server, response
        except (OSError, RoughtimeError, ValueError, OverflowError):
            logger.exception("Failed to query server %s at address %s", server.name, addr.address)

    return server, None


async def reachable_servers(servers: Collection[Server], *, timeout: float = 1.0) -> list[Server]:
    """Return all servers that answered a verified reachability probe."""
    results = await asyncio.gather(*(_query_server(s, timeout=timeout) for s in servers))
    return [server for server, response in results if response is not None]


async def pick_servers(servers: Collection[Server], *, timeout: float = 1.0) -> list[Server]:
    """Randomly select three reachable servers with distinct long-term keys."""
    reachable = await reachable_servers(servers, timeout=timeout)
    candidates = {server.public_key: server for server in reachable}
    if len(candidates) < MIN_SERVERS:
        raise RoughtimeError(
            "A measurement requires at least three reachable servers with distinct keys"
        )
    return SystemRandom().sample(list(candidates.values()), MIN_SERVERS)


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
        rand = os.urandom(32)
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
        srep = response.signed_response
        # Comparing against the greatest earlier lower bound covers all earlier responses.
        if latest_lower_bound is not None and latest_lower_bound > srep.midpoint + srep.radius:
            return False
        lower_bound = srep.midpoint - srep.radius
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
    responses: list[VerifiableResponse] = []

    for index, entry in enumerate(report["responses"]):
        if index and "rand" not in entry:
            raise BadReport("Missing rand in malfeasance report")
        rand = base64.b64decode(entry.get("rand", ""))
        if "rand" in entry and len(rand) != 32:  # noqa: PLR2004
            raise BadReport("Invalid rand length in malfeasance report")
        request = base64.b64decode(entry["request"])
        response_bytes = base64.b64decode(entry["response"])
        public_key = base64.b64decode(entry["publicKey"])

        response = VerifiableResponse.from_packet(
            raw=response_bytes,
            request=request,
        )

        try:
            response.verify(public_key)
        except VerificationError as e:
            raise BadReport("Invalid signature in malfeasance report") from e

        if responses and response.nonce != partial_sha512(responses[-1].raw + rand):
            raise BadReport("Invalid nonce chaining in malfeasance report")
        responses.append(response)

    return not _causally_ordered(responses)
