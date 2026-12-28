from __future__ import annotations

import base64
import json
import os
from itertools import combinations, combinations_with_replacement
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from roughly import cli, client, ecosystem, impeachment, server, tags
from roughly.models import Packet, Response, SignedResponse
from roughly.shared import (
    DRAFT_VERSION_ZERO,
    MICROSECONDS_PER_SECOND,
    RFC_VERSION,
    SECONDS_IN_A_DAY,
    ProtocolProfile,
    partial_sha512,
)


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> CliRunner:
    monkeypatch.chdir(tmp_path)
    return CliRunner()


@pytest.fixture
def signers() -> dict[str, server.Server]:
    return {name: server.Server.create(radius=1, versions=(RFC_VERSION,)) for name in "ABC"}


def _key(signer: server.Server) -> str:
    return base64.b64encode(server.public_key_bytes(signer.long_term_key)).decode("ascii")


def _write(path: str, data: object) -> None:
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def _write_ecosystem(
    signers: dict[str, server.Server],
    names: dict[str, str] | None = None,
    *,
    path: str = "ecosystem.json",
) -> None:
    keys_by_name = signers if names is None else {name: signers[key] for name, key in names.items()}
    servers: list[dict[str, object]] = [
        {
            "name": name,
            "version": RFC_VERSION,
            "publicKeyType": "ed25519",
            "publicKey": _key(signer),
            "addresses": [],
        }
        for name, signer in keys_by_name.items()
    ]
    _write(path, {"servers": servers})


def _report(
    signers: dict[str, server.Server], *readings: tuple[str, int]
) -> ecosystem.MalfeasanceReport:
    start = server.Server.get_time()
    results: list[ecosystem.QueryResult] = []
    previous = None
    for name, offset in readings:
        signer = signers[name]
        key = server.public_key_bytes(signer.long_term_key)
        rand = os.urandom(ecosystem.RAND_SIZE)
        nonce = partial_sha512(previous + rand) if previous is not None else rand
        request = client.build_request((RFC_VERSION,), key, nonce).dump()
        with patch.object(server.Server, "get_time", return_value=start + offset):

            async def noop(result: bytes | server.DropAction) -> None:
                del result

            (raw,) = signer.handle_batch(
                [server.WireRequest(data=request, protocol="udp", complete=noop)]
            )
        assert isinstance(raw, bytes)
        response = client.VerifiableResponse.from_packet(raw=raw, request=request)
        results.append((ecosystem.Server(name, RFC_VERSION, "ed25519", key, []), response, rand))
        previous = raw
    return ecosystem.malfeasance_report(results)


def test_impeach_combines_reports_and_lists_minimal_candidates(
    runner: CliRunner, signers: dict[str, server.Server]
) -> None:
    _write_ecosystem(signers, path="custom-ecosystem.json")
    # A and B disagree across a non-adjacent pair. Both adjacent intervals touch or overlap.
    _write("first.json", _report(signers, ("A", 12), ("C", 11), ("B", 9)))
    _write("second.json", _report(signers, ("A", 12), ("C", 9)))
    command = ["impeach", "--servers", "custom-ecosystem.json", "--policy", "least-keys"]

    tie = runner.invoke(cli.cli, [*command, "first.json"])
    assert tie.exit_code == 1, tie.output
    assert tie.stdout == "UNDECIDED\n"

    result = runner.invoke(cli.cli, [*command, "--show-candidates", "first.json", "second.json"])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith('IMPEACH ["A"]\nCandidates:\n')
    candidates = result.stdout.split("Candidates:\n", 1)[1].splitlines()
    assert candidates[0] == f"  {{A ({_key(signers['A'])})}}"
    assert len(candidates) == 2
    assert all(f"{name} ({_key(signers[name])})" in candidates[1] for name in "BC")

    repeated = runner.invoke(
        cli.cli, [*command, "--show-candidates", "second.json", "first.json", "second.json"]
    )
    assert repeated.exit_code == result.exit_code
    assert repeated.stdout == result.stdout


def test_impeach_default_policy_and_paths(
    runner: CliRunner, signers: dict[str, server.Server]
) -> None:
    _write_ecosystem(signers)
    _write("malfeasance_report.json", _report(signers, ("A", 12), ("A", 9)))
    result = runner.invoke(cli.cli, ["impeach", "--servers", "ecosystem.json"])
    assert result.exit_code == 0, result.output
    assert result.stdout == 'IMPEACH ["A"]\n'

    _write("unresolved.json", _report(signers, ("B", 12), ("C", 9)))
    args = ["impeach", "--servers", "ecosystem.json", "malfeasance_report.json", "unresolved.json"]
    result = runner.invoke(cli.cli, args)
    assert result.exit_code == 0, result.output
    assert result.stdout == 'IMPEACH ["A"]\n'
    detailed = runner.invoke(cli.cli, [*args, "--show-candidates"])
    assert detailed.exit_code == 0, detailed.output
    assert detailed.stdout.startswith('IMPEACH ["A"]\nUnresolved contradictory pairs: 1\n')


def test_impeach_prints_json_targets(runner: CliRunner, signers: dict[str, server.Server]) -> None:
    _write_ecosystem(signers, {"alder#east": "A", "birch#west wing": "B"})
    _write("a.json", _report(signers, ("A", 12), ("A", 9)))
    _write("b.json", _report(signers, ("B", 12), ("B", 9)))
    result = runner.invoke(cli.cli, ["impeach", "--servers", "ecosystem.json", "b.json", "a.json"])
    assert result.exit_code == 0, result.output
    assert result.stdout == 'IMPEACH ["alder#east","birch#west wing"]\n'

    # A shared name cannot identify which public key was impeached.
    data = json.loads(Path("ecosystem.json").read_text(encoding="utf-8"))
    data["servers"][1]["name"] = "alder#east"
    _write("ecosystem.json", data)
    result = runner.invoke(cli.cli, ["impeach", "--servers", "ecosystem.json", "b.json", "a.json"])
    assert result.exit_code == 0, result.output
    verdict, payload = result.stdout.split(" ", maxsplit=1)
    assert verdict == "IMPEACH"
    assert json.loads(payload) == sorted([_key(signers["A"]), _key(signers["B"])])


def test_impeach_checks_order_within_each_report(
    runner: CliRunner, signers: dict[str, server.Server]
) -> None:
    _write_ecosystem(signers)
    first = _report(signers, ("A", 12))
    del first["responses"][0]["rand"]
    second = _report(signers, ("B", 9))
    touching = _report(signers, ("A", 12), ("B", 10))
    assert not ecosystem.confirm_malfeasance(touching)
    _write("first.json", first)
    _write("second.json", second)
    _write("touching.json", touching)
    result = runner.invoke(
        cli.cli,
        ["impeach", "--servers", "ecosystem.json", "first.json", "second.json", "touching.json"],
    )
    assert result.exit_code == 1, result.output
    assert result.stdout == "CONSISTENT\n"


def test_impeach_groups_operators_and_rejects_duplicate_keys(
    runner: CliRunner, signers: dict[str, server.Server]
) -> None:
    _write_ecosystem(signers, {"org#a": "A", "org#b": "B", "c": "C"})
    _write("report.json", _report(signers, ("A", 12), ("B", 9)))
    command = [
        "impeach",
        "--servers",
        "ecosystem.json",
        "--policy",
        "least-operators",
        "report.json",
    ]
    result = runner.invoke(cli.cli, command)
    assert result.exit_code == 0, result.output
    assert result.stdout == 'IMPEACH ["org"]\n'
    detailed = runner.invoke(cli.cli, [*command, "--show-candidates"])
    assert detailed.exit_code == 0, detailed.output
    org_keys = ", ".join(sorted((_key(signers["A"]), _key(signers["B"]))))
    assert detailed.stdout == f'IMPEACH ["org"]\nCandidates:\n  {{org ({org_keys})}}\n'

    _write_ecosystem(signers, {"org#a": "A", "Org#alias": "A", "org#b": "B"})
    result = runner.invoke(cli.cli, command)
    assert result.exit_code == 2, result.output
    assert "Duplicate public key" in result.stderr

    _write_ecosystem(signers, {"org#a": "A", "b": "B"})
    result = runner.invoke(cli.cli, command)
    assert result.exit_code == 1, result.output
    assert result.stdout == "UNDECIDED\n"


def test_impeach_least_operators_can_select_an_unlabeled_key(
    runner: CliRunner, signers: dict[str, server.Server]
) -> None:
    _write("first.json", _report(signers, ("A", 12), ("B", 9)))
    _write("second.json", _report(signers, ("A", 12), ("C", 9)))
    command = [
        "impeach",
        "--servers",
        "ecosystem.json",
        "--policy",
        "least-operators",
        "first.json",
        "second.json",
    ]

    _write_ecosystem(signers, {"a": "A", "org#b": "B", "c": "C"})
    result = runner.invoke(cli.cli, command)
    assert result.exit_code == 0, result.output
    assert result.stdout == 'IMPEACH ["a"]\n'

    detailed = runner.invoke(cli.cli, [*command, "--show-candidates"])
    assert detailed.exit_code == 0, detailed.output
    assert detailed.stdout == (
        f'IMPEACH ["a"]\nCandidates:\n  {{a ({_key(signers["A"])})}}\n'
        f"  {{c ({_key(signers['C'])}), org ({_key(signers['B'])})}}\n"
    )

    _write_ecosystem(signers, {"org": "A", "org#b": "B", "c": "C"})
    result = runner.invoke(cli.cli, command)
    assert result.exit_code == 0, result.output
    assert result.stdout == f'IMPEACH ["{_key(signers["A"])}"]\n'


def test_impeach_ecosystem_requirement_and_override(
    runner: CliRunner, signers: dict[str, server.Server]
) -> None:
    _write("report.json", _report(signers, ("A", 12), ("A", 9)))
    result = runner.invoke(cli.cli, ["impeach", "report.json"])
    assert result.exit_code == 2, result.output
    assert "report.json: Response 1: Unlisted public key" in result.stderr

    command = ["impeach", "--allow-unlisted", "report.json"]
    result = runner.invoke(cli.cli, command)
    assert result.exit_code == 0, result.output
    assert result.stdout == f'IMPEACH ["{_key(signers["A"])}"]\n'

    result = runner.invoke(cli.cli, [*command, "--policy", "least-operators"])
    assert result.exit_code == 0, result.output
    assert result.stdout == f'IMPEACH ["{_key(signers["A"])}"]\n'

    result = runner.invoke(cli.cli, [*command, "--servers", "missing.json"])
    assert result.exit_code == 2, result.output
    assert "missing.json" in result.stderr


@pytest.mark.parametrize(
    ("field", "error"),
    [
        ("request", "Invalid base64 for request"),
        ("publicKey", "Verification failed"),
        ("rand", "Invalid nonce chaining"),
    ],
)
def test_impeach_rejects_bad_report_before_returning_a_verdict(
    runner: CliRunner, signers: dict[str, server.Server], field: str, error: str
) -> None:
    _write_ecosystem(signers)
    report = _report(signers, ("A", 12), ("A", 9))
    _write("first.json", report)
    first_response, second_response = report["responses"]
    assert "rand" in first_response
    second_response[field] = {
        "request": "!",
        "publicKey": _key(signers["B"]),
        "rand": first_response["rand"],
    }[field]
    _write("invalid.json", report)
    result = runner.invoke(
        cli.cli, ["impeach", "--servers", "ecosystem.json", "first.json", "invalid.json"]
    )
    assert result.exit_code == 2, result.output
    assert f"invalid.json: Response 2: {error}" in result.stderr
    assert result.stdout == ""


def test_impeach_rejects_invalid_report_shape(runner: CliRunner) -> None:
    _write("invalid.json", {"responses": {}})
    result = runner.invoke(cli.cli, ["impeach", "--allow-unlisted", "invalid.json"])
    assert result.exit_code == 2, result.output
    assert "invalid.json: Expected a malfeasance report with a responses array" in result.stderr


def test_exact_draft_7_signed_bounds() -> None:
    version = DRAFT_VERSION_ZERO | 7
    profile = ProtocolProfile.from_version(version)
    signer = server.Server.create(versions=(version,), radius=1)
    key = server.public_key_bytes(signer.long_term_key)
    nonce = os.urandom(profile.nonce_size)
    request = client.build_request((version,), key, nonce).dump(profile=profile)
    now = server.Server.get_time() + 10
    unix_days, _ = divmod(now, SECONDS_IN_A_DAY)
    day_start = unix_days * SECONDS_IN_A_DAY
    signed = SignedResponse(
        midpoint=now,
        radius=1,
        root=profile.hasher(b"\x00" + nonce),
        version=version,
        versions=(version,),
        _midpoint_us=now * MICROSECONDS_PER_SECOND + 750_000,
        _radius_us=250_000,
    )
    delegated_key = signer.certificates.delegated_key
    cert = server.create_certificate(
        signer.long_term_key,
        delegated_key,
        day_start,
        day_start + SECONDS_IN_A_DAY,
        profile.delegation_context,
        profile=profile,
    )
    message = Response(
        signature=delegated_key.sign(profile.response_context + signed.to_bytes(profile=profile)),
        nonce=nonce,
        type=tags.TYPE_RESPONSE,
        path=[],
        signed_response=signed,
        certificate=cert,
        index=0,
    ).to_message(profile=profile)
    raw = Packet(message).dump(profile=profile)
    response = client.VerifiableResponse.from_packet(raw=raw, request=request)
    assert response.verify(key)
    assert response.time_bounds_us() == (
        now * MICROSECONDS_PER_SECOND + 500_000,
        (now + 1) * MICROSECONDS_PER_SECOND,
    )


def test_solver_matches_brute_force_for_small_graphs() -> None:
    vertices = "ABCD"
    possible_edges = tuple(combinations_with_replacement(vertices, 2))
    possible_covers = tuple(
        frozenset(items)
        for size in range(len(vertices) + 1)
        for items in combinations(vertices, size)
    )
    for size in range(len(possible_edges) + 1):
        for edges in combinations(possible_edges, size):
            pairs = set(edges)
            covers = [
                cover
                for cover in possible_covers
                if all(not cover.isdisjoint(pair) for pair in pairs)
            ]
            minimal = tuple(cover for cover in covers if not any(other < cover for other in covers))
            expected: impeachment.Candidate = (
                covers[0] if len(covers) == 1 or len(covers[0]) < len(covers[1]) else frozenset()
            )
            assert (
                impeachment.decide("least-keys", pairs, show_candidates=False).targets == expected
            )
            verdict = impeachment.decide("least-keys", pairs, show_candidates=True)
            assert verdict.targets == expected
            assert verdict.candidates == minimal


def test_minimum_verdict_with_many_independent_ties() -> None:
    groups = ((f"{index}-A", f"{index}-B", f"{index}-C") for index in range(20))
    pairs = {pair for group in groups for pair in combinations(group, 2)}
    verdict = impeachment.decide("least-keys", pairs, show_candidates=False)
    assert not verdict.targets
    assert verdict.unresolved == len(pairs)


def test_decide_unresolved_consistent_regardless_of_show_candidates() -> None:
    pairs = {("A", "B")}
    without = impeachment.decide("least-keys", pairs, show_candidates=False)
    with_candidates = impeachment.decide("least-keys", pairs, show_candidates=True)
    assert without.targets == with_candidates.targets == frozenset()
    assert without.unresolved == with_candidates.unresolved == 1
