from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import socket
import stat
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

import roughly.cli
import roughly.client
import roughly.ecosystem
import roughly.errors
import roughly.server
from tests.helpers import run_tcp_server, run_udp_server

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator

ROUGHLY_PRIVATE_KEY = base64.b64decode("Yhy96f0LvaDI9KSSYs5RMSs1+gPw3EkQeXPU/UBV5es=")
ROUGHLY_PUBLIC_KEY_B64 = "eEBQPwhCxHJ2nJNra33/dGOuUx4VxUFwwROiw4RQ67Q="


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def background_server(
    port: int, private_key: bytes = ROUGHLY_PRIVATE_KEY, *, tcp: bool = False
) -> Iterator[None]:
    ready = threading.Event()
    loop = asyncio.new_event_loop()
    stop = asyncio.Event()

    async def main() -> None:
        server = roughly.server.Server.create(private_key=private_key)
        runner = run_tcp_server if tcp else run_udp_server
        async with runner(server, port=port):
            ready.set()
            await stop.wait()

    def run() -> None:
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(main())
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        finally:
            loop.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    assert ready.wait(timeout=0.1), "Server never started"
    try:
        yield
    finally:
        loop.call_soon_threadsafe(stop.set)
        thread.join(timeout=0.1)


@pytest.fixture(autouse=True)
def _silence_logging() -> Iterator[None]:  # pyright: ignore[reportUnusedFunction]
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(logging.NOTSET)


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def server_port() -> Generator[int, None, None]:
    port = _find_free_udp_port()
    with background_server(port):
        yield port


@pytest.fixture
def tcp_server_port() -> Generator[int, None, None]:
    port = _find_free_tcp_port()
    with background_server(port, tcp=True):
        yield port


def test_query_success(runner: CliRunner, server_port: int) -> None:
    result = runner.invoke(
        roughly.cli.cli,
        ["query", "127.0.0.1", str(server_port), ROUGHLY_PUBLIC_KEY_B64],
    )
    assert result.exit_code == 0, result.output
    assert "Current time:" in result.output
    assert "seconds" in result.output


def test_query_tcp_success(runner: CliRunner, tcp_server_port: int) -> None:
    result = runner.invoke(
        roughly.cli.cli,
        ["query", "--tcp", "127.0.0.1", str(tcp_server_port), ROUGHLY_PUBLIC_KEY_B64],
    )
    assert result.exit_code == 0, result.output
    assert "Current time:" in result.output
    assert "seconds" in result.output


def test_query_tcp_disable_verification(runner: CliRunner, tcp_server_port: int) -> None:
    result = runner.invoke(
        roughly.cli.cli,
        [
            "query",
            "--tcp",
            "--very-dangerously-disable-verification",
            "127.0.0.1",
            str(tcp_server_port),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Current time:" in result.output


def test_query_time_only(runner: CliRunner, server_port: int) -> None:
    result = runner.invoke(
        roughly.cli.cli,
        ["query", "--time-only", "127.0.0.1", str(server_port), ROUGHLY_PUBLIC_KEY_B64],
    )
    assert result.exit_code == 0, result.output
    line = result.output.strip()
    assert line.isdigit()


def test_query_missing_key_errors(runner: CliRunner) -> None:
    result = runner.invoke(roughly.cli.cli, ["query", "127.0.0.1", "2002"])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Public key is required" in result.stderr


def test_query_disable_verification(runner: CliRunner, server_port: int) -> None:
    result = runner.invoke(
        roughly.cli.cli,
        [
            "query",
            "--very-dangerously-disable-verification",
            "127.0.0.1",
            str(server_port),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Current time:" in result.output


def test_query_timeout(runner: CliRunner) -> None:
    async def hang(*_args: Any, **_kwargs: Any) -> Any:
        await asyncio.sleep(10)

    with patch.object(roughly.client, "send_request", hang):
        result = runner.invoke(
            roughly.cli.cli,
            [
                "query",
                "--timeout",
                "0.05",
                "127.0.0.1",
                "2002",
                ROUGHLY_PUBLIC_KEY_B64,
            ],
        )

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "timed out" in result.stderr


def test_query_verification_error_explained(runner: CliRunner) -> None:
    err = roughly.errors.VerificationError("bad sig", reason="signature-response")

    async def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise err

    with patch.object(roughly.cli, "_query", boom):
        result = runner.invoke(
            roughly.cli.cli,
            ["query", "127.0.0.1", "2002", ROUGHLY_PUBLIC_KEY_B64],
        )

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "rejected during verification" in result.stderr
    assert "signature-response" in result.stderr
    assert roughly.cli.REASON_EXPLANATIONS["signature-response"] in result.stderr


def test_query_roughtime_error(runner: CliRunner) -> None:
    async def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise roughly.errors.RoughtimeError("bad packet")

    with patch.object(roughly.cli, "_query", boom):
        result = runner.invoke(
            roughly.cli.cli,
            ["query", "127.0.0.1", "2002", ROUGHLY_PUBLIC_KEY_B64],
        )

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Roughtime protocol error" in result.stderr


def test_keygen_writes_env(runner: CliRunner) -> None:
    with runner.isolated_filesystem():
        result = runner.invoke(roughly.cli.cli, ["keygen"])
        assert result.exit_code == 0, result.output
        assert "Public key" in result.output

        env_path = Path(".env")
        if os.name == "posix":
            assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
        env = env_path.read_text(encoding="utf-8")
        assert env.startswith("ROUGHLY_PRIVATE_KEY=")
        private_b64 = env.split("=", 1)[1].strip()
        assert len(base64.b64decode(private_b64)) == 32


def test_keygen_refuses_symlink(runner: CliRunner) -> None:
    with runner.isolated_filesystem():
        target = Path("other.txt")
        target.write_text("keep\n", encoding="utf-8")
        Path(".env").symlink_to(target)
        result = runner.invoke(roughly.cli.cli, ["keygen"], input="y\n")
        assert result.exit_code != 0
        assert "symlink" in result.output
        assert target.read_text(encoding="utf-8") == "keep\n"


def test_keygen_refuses_overwrite(runner: CliRunner) -> None:
    with runner.isolated_filesystem():
        Path(".env").write_text("ROUGHLY_PRIVATE_KEY=existing\n", encoding="utf-8")
        result = runner.invoke(roughly.cli.cli, ["keygen"], input="n\n")
        assert result.exit_code == 0
        assert "Aborting" in result.output
        assert Path(".env").read_text(encoding="utf-8") == "ROUGHLY_PRIVATE_KEY=existing\n"


def test_keygen_accepts_overwrite(runner: CliRunner) -> None:
    with runner.isolated_filesystem():
        env_path = Path(".env")
        env_path.write_text("ROUGHLY_PRIVATE_KEY=existing\n", encoding="utf-8")
        if os.name == "posix":
            env_path.chmod(0o644)
        result = runner.invoke(roughly.cli.cli, ["keygen"], input="y\n")
        assert result.exit_code == 0, result.output
        if os.name == "posix":
            assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
        new_contents = env_path.read_text(encoding="utf-8")
        assert "existing" not in new_contents
        assert new_contents.startswith("ROUGHLY_PRIVATE_KEY=")


def _write_ecosystem(path: Path, endpoints: list[tuple[int, str]]) -> None:
    servers = [
        {
            "name": f"localhost-{port}",
            "version": 1,
            "publicKeyType": "ed25519",
            "publicKey": key,
            "addresses": [{"protocol": "udp", "address": f"127.0.0.1:{port}"}],
        }
        for port, key in endpoints
    ]
    path.write_text(json.dumps({"servers": servers}), encoding="utf-8")


@pytest.fixture
def endpoints() -> Iterator[list[tuple[int, str]]]:
    servers = []
    with contextlib.ExitStack() as stack:
        for _ in range(3):
            key = roughly.server.generate_key()
            port = _find_free_udp_port()
            stack.enter_context(background_server(port, key.private_bytes_raw()))
            servers.append((port, base64.b64encode(roughly.server.public_key_bytes(key)).decode()))
        yield servers


def test_status(runner: CliRunner, server_port: int) -> None:
    with runner.isolated_filesystem():
        _write_ecosystem(Path("servers.json"), [(server_port, ROUGHLY_PUBLIC_KEY_B64)])
        result = runner.invoke(roughly.cli.cli, ["status", "--servers", "servers.json"])
        assert result.exit_code == 0, result.output
        assert "Available servers:" in result.output
        assert "localhost" in result.output


def test_measure_insufficient_servers(runner: CliRunner, server_port: int) -> None:
    with runner.isolated_filesystem():
        _write_ecosystem(Path("servers.json"), [(server_port, ROUGHLY_PUBLIC_KEY_B64)])
        result = runner.invoke(
            roughly.cli.cli, ["measure", "--servers", "servers.json", "--always-write"]
        )
        assert result.exit_code == 1
        assert "at least three reachable servers" in result.output
        assert "No malfeasance detected" not in result.output
        assert not Path("malfeasance_report.json").exists()


@pytest.mark.parametrize("always_write", [False, True], ids=["default", "always-write"])
def test_measure_clean(
    runner: CliRunner, endpoints: list[tuple[int, str]], *, always_write: bool
) -> None:
    with runner.isolated_filesystem():
        _write_ecosystem(Path("ecosystem.json"), endpoints)
        command = ["measure", "--servers", "ecosystem.json"]
        if always_write:
            command.append("--always-write")
        result = runner.invoke(roughly.cli.cli, command)

        assert result.exit_code == 0, result.output
        report_path = Path("malfeasance_report.json")
        assert report_path.exists() is always_write
        if always_write:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            assert len(report["responses"]) == 6
            assert not roughly.ecosystem.confirm_malfeasance(report)
        else:
            assert "No malfeasance detected." in result.output


def test_measure_repeats_once_and_preserves_first_report(runner: CliRunner) -> None:
    first_report = {"responses": [{"request": "first"}]}
    second_report = {"responses": [{"request": "second"}]}
    first_results = [("first",)]
    second_results = [("second",)]
    with (
        runner.isolated_filesystem(),
        patch.object(
            roughly.cli, "_measure", side_effect=[first_results, second_results]
        ) as measure,
        patch.object(
            roughly.ecosystem, "responses_consistent", side_effect=[False, True]
        ) as consistent,
        patch.object(
            roughly.ecosystem,
            "malfeasance_report",
            side_effect=[first_report, second_report],
        ) as make_report,
        patch.object(
            roughly.ecosystem,
            "confirm_malfeasance",
            side_effect=AssertionError("should not re-verify freshly verified responses"),
        ),
        patch.object(asyncio, "sleep"),
    ):
        result = runner.invoke(roughly.cli.cli, ["measure"])
        assert result.exit_code == 0, result.output
        assert "Malfeasance detected." in result.output
        assert "second measurement was consistent" in result.output
        assert measure.await_count == 2
        assert consistent.call_count == 2
        make_report.assert_called_once_with(first_results)
        assert json.loads(Path("malfeasance_report.json").read_text(encoding="utf-8")) == (
            first_report
        )


def test_cli_reason_explanations_and_error_handling(runner: CliRunner, tmp_path: Path) -> None:
    assert {"radius", "versions"} <= roughly.cli.REASON_EXPLANATIONS.keys()

    bad_servers = tmp_path / "bad.json"
    bad_servers.write_text("{not valid json", encoding="utf-8")
    for subcmd in ("status", "measure"):
        res = runner.invoke(roughly.cli.cli, [subcmd, "--servers", str(bad_servers)])
        assert res.exit_code == 2
        assert "Error:" in res.output

    dir_res = runner.invoke(roughly.cli.cli, ["measure", "--report-location", str(tmp_path)])
    assert dir_res.exit_code == 2
    assert "directory" in dir_res.output.lower()
