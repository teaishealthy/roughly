import asyncio
import base64
import json
import logging
import os
import time
import traceback
from collections import defaultdict
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any, cast

import click

import roughly.client
import roughly.ecosystem
import roughly.errors
import roughly.impeachment
import roughly.server
import roughly.transports
from roughly.shared import DEFAULT_PORT, decode_ed25519_key

# ruff: noqa: FBT001, FBT002

_DEFAULT_REPORT = Path("malfeasance_report.json")

REASON_EXPLANATIONS: dict[roughly.errors.RoughtimeErrorReason, str] = {
    "key-age": "The delegated signing key isn't valid at the current time.",
    "merkle": (
        "The server signed timestamps for multiple requests at once."
        " This response could not be proven to be part of the signed batch."
    ),
    "radius": "The server returned an invalid uncertainty radius.",
    "signature-response": "The server's response signature could not be verified.",
    "signature-certificate": "The server's delegation certificate signature could not be verified.",
    "versions": "The server returned an invalid supported-versions list.",
}


@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable logging",
)
@click.group()
def cli(verbose: bool) -> None:
    """Ask a Roughtime server for the time, or run your own."""
    if verbose:
        logging.basicConfig(level=logging.DEBUG)


async def _query(
    host: str,
    port: int,
    public_key: bytes,
    *,
    timeout: float,
    protocol: roughly.transports.Protocol = "udp",
) -> roughly.client.VerifiableResponse:
    async with asyncio.timeout(timeout):
        return await roughly.client.send_request(host, port, public_key, protocol=protocol)


async def _very_dangerously_query(
    host: str,
    port: int,
    public_key: bytes | None,
    *,
    timeout: float,
    protocol: roughly.transports.Protocol = "udp",
) -> roughly.client.VerifiableResponse:
    async with asyncio.timeout(timeout):
        return await roughly.client.very_dangerously_send_request_and_do_not_verify(
            host,
            port,
            public_key,
            protocol=protocol,
        )


@cli.command()
@click.argument("host")
@click.argument("port", type=int, default=DEFAULT_PORT)
@click.argument("public-key", required=False)
@click.option("--time-only", is_flag=True, help="Print only the Unix timestamp in seconds")
@click.option("--timeout", type=float, default=5.0, help="Request timeout in seconds")
@click.option("--tcp", is_flag=True, help="Query the server over TCP instead of UDP")
@click.option(
    "--very-dangerously-disable-verification",
    is_flag=True,
    help="Disable response verification. Only use this if you ABSOLUTELY know what you're doing!",
)
@click.pass_context
def query(
    ctx: click.Context,
    host: str,
    port: int,
    public_key: str | None,
    time_only: bool,
    timeout: float,
    tcp: bool,
    very_dangerously_disable_verification: bool,
) -> None:
    """Query a Roughtime server for the current time."""
    query_function = _query
    if very_dangerously_disable_verification:
        query_function = _very_dangerously_query
    elif public_key is None:
        raise click.UsageError(
            "Public key is required unless --very-dangerously-disable-verification is set"
        )

    key_bytes = None
    if public_key is not None:
        try:
            key_bytes = decode_ed25519_key(public_key, what="public key")
        except ValueError as exc:
            raise click.UsageError(str(exc)) from exc

    protocol: roughly.transports.Protocol = "tcp" if tcp else "udp"

    try:
        # The cast here is needed, but safe, because of the check above.
        response = asyncio.run(
            query_function(host, port, cast(Any, key_bytes), timeout=timeout, protocol=protocol)
        )
    except TimeoutError:
        click.echo("Request timed out", err=True)
        ctx.exit(1)
    except roughly.errors.VerificationError as e:
        traceback.print_exc()
        click.echo("Response received but rejected during verification", err=True)
        explanation = REASON_EXPLANATIONS.get(e.reason)
        if explanation:
            click.echo(f"{e.reason}: {explanation}", err=True)
        else:
            click.echo(f"Reason: {e.reason}", err=True)
        ctx.exit(1)
    except roughly.errors.RoughtimeError:
        traceback.print_exc()
        click.echo("A Roughtime protocol error occured while querying the server", err=True)
        click.echo("If you believe this is a bug, please file an issue", err=True)
        ctx.exit(1)

    unix_time = response.signed_response.midpoint
    radius = response.signed_response.radius
    if time_only:
        click.echo(unix_time)
    else:
        click.echo(f"Current time: {unix_time} ± {radius} seconds")


_servers_option = click.option(
    "--servers",
    "servers_path",
    metavar="FILE",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to the ecosystem JSON file (defaults to the bundled list)",
)


def _load_servers(servers_path: Path | None) -> list[roughly.ecosystem.Server]:
    source = str(servers_path) if servers_path is not None else "bundled ecosystem"
    try:
        if servers_path is None:
            return roughly.ecosystem.load_default_ecosystem()
        return roughly.ecosystem.load_ecosystem(servers_path)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise click.UsageError(f"{source}: {exc}") from exc


async def _show_status(ecosystem: list[roughly.ecosystem.Server]) -> None:
    selected_servers = await roughly.ecosystem.reachable_servers(ecosystem)

    click.echo(
        f"Out of {len(ecosystem)} servers, {len(selected_servers)} yielded proper responses."
    )
    selected_keys = {server.public_key for server in selected_servers}
    failed_to_select = [server for server in ecosystem if server.public_key not in selected_keys]

    if failed_to_select:
        click.echo("Failed to select the following servers:")
        for server in failed_to_select:
            click.echo(f"- {server.name}")

    click.echo("\nAvailable servers:")
    for server in selected_servers:
        click.echo(f"- {server.name} ({server.version:#x})")

    tasks: list[
        asyncio.Task[tuple[roughly.ecosystem.Server, roughly.client.VerifiableResponse | None]]
    ] = []

    for server in selected_servers:
        task = asyncio.create_task(
            roughly.ecosystem._query_server(  # pyright: ignore[reportPrivateUsage]
                server,
                timeout=1.0,
            )
        )
        tasks.append(task)

    results = await asyncio.gather(*tasks)

    current_time = time.time()
    click.echo(f"\nAt {current_time:.0f} (machine time) received responses from:")
    for server, response in results:
        if response is not None:
            server_time = response.signed_response.midpoint
            radius = response.signed_response.radius
            click.echo(f"- {server.name}: time={server_time} ± {radius} seconds")


@cli.command()
@_servers_option
def status(servers_path: Path | None) -> None:
    """Show which configured servers respond and what times they return."""
    ecosystem = _load_servers(servers_path)
    try:
        asyncio.run(_show_status(ecosystem))
    except (OSError, roughly.errors.RoughtimeError) as exc:
        raise click.ClickException(str(exc)) from exc


async def _measure(
    ecosystem: list[roughly.ecosystem.Server],
) -> list[roughly.ecosystem.QueryResult]:
    selected_servers = await roughly.ecosystem.pick_servers(ecosystem)
    click.echo("Selected servers for malfeasance testing:")
    for server in selected_servers:
        click.echo(f"- {server.name}")
    return await roughly.ecosystem.query_servers(selected_servers)


async def _run_measurement(
    ecosystem: list[roughly.ecosystem.Server],
    always_write: bool = False,
    report_location: Path | None = None,
) -> None:
    report_location = report_location or _DEFAULT_REPORT
    responses = await _measure(ecosystem)
    detected = not roughly.ecosystem.responses_consistent(responses)
    click.echo("Malfeasance detected." if detected else "No malfeasance detected.")
    if detected or always_write:
        report = roughly.ecosystem.malfeasance_report(responses)
        with report_location.open("w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        click.echo(f"Report saved to '{report_location}'.")

    if detected:
        click.echo("Repeating the measurement.")
        await asyncio.sleep(1)
        follow_up = await _measure(ecosystem)
        if not roughly.ecosystem.responses_consistent(follow_up):
            click.echo("The second measurement also detected malfeasance.")
        else:
            click.echo("The second measurement was consistent.")


@cli.command()
@click.option(
    "--always-write",
    is_flag=True,
    help="Always write a malfeasance report, even if no malfeasance is detected",
)
@click.option(
    "--report-location",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Location to save the malfeasance report",
)
@_servers_option
def measure(always_write: bool, report_location: Path | None, servers_path: Path | None) -> None:
    """Check signed timestamps across servers for contradictions."""
    ecosystem = _load_servers(servers_path)
    try:
        asyncio.run(
            _run_measurement(
                ecosystem,
                always_write=always_write,
                report_location=report_location,
            )
        )
    except (OSError, roughly.errors.RoughtimeError) as exc:
        raise click.ClickException(str(exc)) from exc


def _report_contradictions(
    path: Path,
    known_keys: AbstractSet[bytes],
    *,
    allow_unlisted: bool,
) -> set[roughly.impeachment.Pair[bytes]]:
    try:
        with path.open(encoding="utf-8") as report_file:
            responses = roughly.ecosystem.verify_malfeasance_report(json.load(report_file))
    except (OSError, ValueError, roughly.ecosystem.BadReport) as exc:
        raise click.UsageError(f"{path}: {exc}") from exc

    if not allow_unlisted:
        for index, (key, _) in enumerate(responses, start=1):
            if key not in known_keys:
                encoded = roughly.ecosystem.encode_public_key(key)
                raise click.UsageError(f"{path}: Response {index}: Unlisted public key {encoded}")
    return roughly.impeachment.contradictions(responses)


def _group_pairs(
    groups_by_key: dict[bytes, str],
    pairs: set[roughly.impeachment.Pair[bytes]],
) -> set[roughly.impeachment.Pair[str]]:
    result: set[roughly.impeachment.Pair[str]] = set()
    for left, right in pairs:
        a = groups_by_key.get(left) or roughly.ecosystem.encode_public_key(left)
        b = groups_by_key.get(right) or roughly.ecosystem.encode_public_key(right)
        result.add((a, b) if a <= b else (b, a))
    return result


def _format_group(name: str, keys_by_group: dict[str, list[str]]) -> str:
    keys = keys_by_group.get(name)
    if not keys or keys == [name]:
        return name
    return f"{name} ({', '.join(sorted(keys))})"


def _print_impeachment_verdict(
    verdict: roughly.impeachment.Verdict,
    groups_by_key: dict[bytes, str],
    *,
    has_contradictions: bool,
    show_candidates: bool,
) -> None:
    if verdict.targets:
        click.echo("IMPEACH " + json.dumps(sorted(verdict.targets), separators=(",", ":")))
    elif has_contradictions:
        click.echo("UNDECIDED")
    else:
        click.echo("CONSISTENT")

    if show_candidates:
        if verdict.unresolved:
            click.echo(f"Unresolved contradictory pairs: {verdict.unresolved}")
        keys_by_group: dict[str, list[str]] = defaultdict(list)
        for key, group in groups_by_key.items():
            keys_by_group[group].append(roughly.ecosystem.encode_public_key(key))
        click.echo("Candidates:")
        for candidate in verdict.candidates:
            labels = (_format_group(name, keys_by_group) for name in sorted(candidate))
            click.echo("  {" + ", ".join(labels) + "}")


@cli.command()
@click.argument(
    "report",
    nargs=-1,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=(_DEFAULT_REPORT,),
)
@click.option(
    "--policy",
    type=click.Choice(("direct-only", "least-keys", "least-operators")),
    default="direct-only",
    show_default=True,
    help="Rule for deciding which keys or operators to impeach",
)
@click.option("--show-candidates", is_flag=True, help="List all minimal explanations")
@_servers_option
@click.option("--allow-unlisted", is_flag=True, help="Accept verified keys outside the ecosystem")
@click.pass_context
def impeach(
    ctx: click.Context,
    report: tuple[Path, ...],
    policy: roughly.impeachment.Policy,
    show_candidates: bool,
    servers_path: Path | None,
    allow_unlisted: bool,
) -> None:
    """Decide whom to impeach from signed reports (default: malfeasance_report.json)."""
    servers = _load_servers(servers_path)
    known_keys = {server.public_key for server in servers}

    key_pairs: set[roughly.impeachment.Pair[bytes]] = set()
    for path in report:
        key_pairs.update(_report_contradictions(path, known_keys, allow_unlisted=allow_unlisted))

    try:
        groups_by_key = roughly.ecosystem.resolve_groups(
            servers, by_operator=policy == "least-operators"
        )
    except (TypeError, ValueError) as exc:
        source = str(servers_path) if servers_path is not None else "bundled ecosystem"
        raise click.UsageError(f"{source}: {exc}") from exc

    pairs = _group_pairs(groups_by_key, key_pairs)
    verdict = roughly.impeachment.decide(policy, pairs, show_candidates=show_candidates)
    _print_impeachment_verdict(
        verdict,
        groups_by_key,
        has_contradictions=bool(pairs),
        show_candidates=show_candidates,
    )
    if not verdict.targets:
        ctx.exit(1)


@cli.command()
@click.option(
    "--host",
    default="0.0.0.0",  # noqa: S104
    help="Host to bind to",
    envvar="ROUGHLY_HOST",
    show_default=True,
    show_envvar=True,
)
@click.option(
    "--port",
    "-p",
    default=(DEFAULT_PORT,),
    type=int,
    multiple=True,
    help="Port to bind to (repeat for multiple ports; space-separated in ROUGHLY_PORT)",
    envvar="ROUGHLY_PORT",
    show_default=True,
    show_envvar=True,
)
@click.option(
    "--private-key",
    type=str,
    help="Base64-encoded 32-byte Ed25519 private key. If not provided, generates a new key.",
    envvar="ROUGHLY_PRIVATE_KEY",
    show_envvar=True,
)
@click.option(
    "--radius",
    default=roughly.server.DEFAULT_RADIUS,
    type=int,
    help="Uncertainty radius in seconds",
    envvar="ROUGHLY_RADIUS",
    show_default=True,
    show_envvar=True,
)
@click.option(
    "--validity-seconds",
    default=None,
    type=int,
    help="Validity period for the delegated key in seconds. "
    f"If not set, defaults to {roughly.server.CERT_VALIDITY} seconds.",
    envvar="ROUGHLY_VALIDITY_SECONDS",
    show_envvar=True,
)
@click.option(
    "--no-grease",
    is_flag=True,
    help="Disable response greasing",
    envvar="ROUGHLY_NO_GREASE",
    show_envvar=True,
)
@click.option(
    "--grease-probability",
    default=None,
    type=float,
    help="Probability of greasing responses (between 0.0 and 1.0). "
    f"If not set, defaults to {roughly.server.GREASE_PROBABILITY} "
    f"({roughly.server.GREASE_PROBABILITY * 100:.2f}%).",
    envvar="ROUGHLY_GREASE_PROBABILITY",
    show_envvar=True,
)
@click.option(
    "--no-tcp",
    is_flag=True,
    help="Disable TCP listener (UDP only)",
    envvar="ROUGHLY_NO_TCP",
    show_envvar=True,
)
def serve(
    host: str,
    port: tuple[int, ...],
    private_key: str | None,
    radius: int,
    validity_seconds: int | None,
    no_grease: bool,
    grease_probability: float | None,
    no_tcp: bool,
) -> None:
    """Run a Roughtime server."""
    try:
        key_bytes = decode_ed25519_key(private_key, what="private key") if private_key else None
        config = roughly.server.Server.create(
            key_bytes,
            validity_seconds=validity_seconds,
            radius=radius,
            grease=not no_grease,
            grease_probability=grease_probability,
        )
    except (ValueError, roughly.errors.FormatError) as exc:
        raise click.UsageError(str(exc)) from exc

    pub_bytes = roughly.server.public_key_bytes(config.long_term_key)
    public_key_b64 = base64.b64encode(pub_bytes).decode()
    click.echo(f"Server public key (base64): {public_key_b64}")
    endpoints = ", ".join(f"{host}:{p}" for p in port)
    click.echo(f"Starting Roughtime server on {endpoints}")

    try:
        asyncio.run(config.serve(host, port, tcp=not no_tcp))
    except KeyboardInterrupt:
        click.echo("\nServer stopped.")


@cli.command()
def keygen() -> None:
    """Generate a new Ed25519 key pair for the server."""
    key = roughly.server.generate_key()
    private_key_bytes = key.private_bytes_raw()
    pub_key_bytes = roughly.server.public_key_bytes(key)
    output_data = f"ROUGHLY_PRIVATE_KEY={base64.b64encode(private_key_bytes).decode()}"

    path = Path(".env")
    if path.is_symlink():
        raise click.ClickException(f"Refusing to write private key to symlink '{path}'.")
    if path.exists() and not click.confirm(
        "'.env' file already exists. Overwrite?", default=False, show_default=True
    ):
        click.echo("Aborting key generation.")
        return

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise click.ClickException(f"Failed to open '{path}': {exc}") from exc

    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        file_obj = os.fdopen(fd, "w", encoding="utf-8")
    except OSError as exc:
        os.close(fd)
        raise click.ClickException(f"Failed to write '{path}': {exc}") from exc

    with file_obj as f:
        f.write(output_data + "\n")

    click.echo(f"Public key (base64): {base64.b64encode(pub_key_bytes).decode()}")
    click.echo(f"Private key saved to '{path}'. Keep it secret!")


if __name__ == "__main__":
    cli()
