import base64
import contextlib
from collections.abc import AsyncGenerator

import pytest

import roughly.client
import roughly.ecosystem
import roughly.server

ROUGHLY_PRIVATE_KEY = base64.b64decode("Yhy96f0LvaDI9KSSYs5RMSs1+gPw3EkQeXPU/UBV5es=")
SERVER = roughly.ecosystem.Server.from_dict(
    {
        "name": "localhost",
        "version": max(roughly.server.CLIENT_VERSIONS_SUPPORTED),
        "publicKeyType": "ed25519",
        "publicKey": "eEBQPwhCxHJ2nJNra33/dGOuUx4VxUFwwROiw4RQ67Q=",
        "addresses": [{"protocol": "udp", "address": "127.0.0.1:2002"}],
    }
)


@contextlib.asynccontextmanager
async def run_server() -> AsyncGenerator[None, None]:
    server = roughly.server.Server.create(private_key=ROUGHLY_PRIVATE_KEY)

    transport = await roughly.server._start_server(  # pyright: ignore[reportPrivateUsage]
        lambda: roughly.server.UDPHandler(server), host="127.0.0.1", port=2002
    )

    try:
        yield
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_server_and_client() -> None:
    async with run_server():
        await roughly.client.send_request("127.0.0.1", 2002, SERVER.public_key)


@pytest.mark.asyncio
async def test_ecosystem() -> None:
    async with run_server():
        selected_servers = await roughly.ecosystem.pick_servers([SERVER])
        responses = await roughly.ecosystem.query_servers(selected_servers)
        report = roughly.ecosystem.malfeasance_report(responses, selected_servers)

        if roughly.ecosystem.confirm_malfeasance(report):
            raise RuntimeError("Malfeasance confirmed in test_ecosystem")


@pytest.mark.asyncio
async def test_malfeasance_report_format_and_optional_first_rand() -> None:
    async with run_server():
        servers = [SERVER, SERVER]
        responses = await roughly.ecosystem.query_servers(servers)
        report = roughly.ecosystem.malfeasance_report(responses, servers)

        assert set(report) == {"responses"}
        assert len(report["responses"]) == 2
        for entry, (response, rand) in zip(report["responses"], responses, strict=True):
            assert set(entry) == {"rand", "publicKey", "request", "response"}
            assert base64.b64decode(entry["rand"]) == rand
            assert base64.b64decode(entry["publicKey"]) == SERVER.public_key
            assert base64.b64decode(entry["request"]) == response.request
            assert base64.b64decode(entry["response"]) == response.raw

        del report["responses"][0]["rand"]
        assert not roughly.ecosystem.confirm_malfeasance(report)
        del report["responses"][1]["rand"]
        with pytest.raises(roughly.ecosystem.BadReport, match="Missing rand"):
            roughly.ecosystem.confirm_malfeasance(report)
