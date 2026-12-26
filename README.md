# roughly

[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/teaishealthy/teaishealthy/refs/heads/main/ruff-badge.json&style=flat-square)](https://github.com/astral-sh/ruff)
![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/teaishealthy/roughly/tests.yml?style=flat-square&label=tests)
![Coveralls](https://img.shields.io/coverallsCoverage/github/teaishealthy/roughly?style=flat-square)
[![RFC 10049](https://img.shields.io/badge/RFC-10049-f2d3ff?style=flat-square)](https://www.rfc-editor.org/rfc/rfc10049)

An asynchronous implementation of the Roughtime protocol for Python.

Implements the experimental Roughtime protocol specified in [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049).

The client and server support Roughtime version 1, with the server preferring it when offered by a client.\
Drafts 07 through 19 remain supported for querying servers, and drafts 10 through 19 for running a server. The server also supports queries from Google Roughtime clients.


## Quickstart

### Installation
You can install `roughly` from PyPI using your favorite package manager, for example with `pip`:

```bash
pip install roughly
# or with the cli extra
pip install roughly[cli]
```

### As a CLI

#### Querying

You can use `roughly` as a command line tool to query Roughtime servers.
Install `roughly` with the `cli` extra using your favorite CLI package manager, for example with `uv` (or `pipx`):

```bash
uv tool install roughly[cli]
pipx install roughly[cli]
```

Then you can query a Roughtime server like so:

```bash
roughly query time.teax.dev 2002 84pMADvKUcSOq5RNbVRjVrjiU16Dxo2XV2Qkm+4DRTg=
```

The default Roughtime port is 5319. This example explicitly uses the server's configured port, 2002. Pass `--tcp` to query over TCP instead of UDP.

Or run ecosystem queries using the bundled server list (or pass `--servers FILE`):

```bash
roughly measure
roughly status
```

`roughly measure` groups servers with the same operator prefix. Each key without an operator label forms its own group.
Measurement requires three reachable groups and randomly picks one server from each of three groups. See the naming convention under [Ecosystem](#ecosystem).

#### Impeaching servers

If `roughly measure` finds a contradiction or someone hands you a `malfeasance_report.json`, you can (try to) figure out which servers are misbehaving using `roughly impeach`:

```bash
roughly impeach --policy least-keys --show-candidates first.json second.json
```

| Policy | Verdict rule |
| --- | --- |
| `direct-only` (default) | Impeach servers that contradicted themselves. |
| `least-keys` | Impeach the unique smallest set of keys that explains all contradictions. |
| `least-operators` | Same as `least-keys`, but groups keys by operators. |

Parsimony obviously doesn't guarantee correctness, but it gives you a starting point for further investigation; as the size of the next smallest explanation (disjoint from the minimum vertex cover) approaches the rest of the ecosystem, the likelihood of correctness increases and being wrong becomes more meaningless.

Output is one line on stdout so it's easy to script around:

| Output | Meaning |
| --- | --- |
| `IMPEACH ["alder#east","birch#west wing"]` | Impeach the listed servers or operators. |
| `UNDECIDED` | Contradictions exist and the policy leaves attribution undecided. |
| `CONSISTENT` | The reported times are consistent with receipt order. |

Server targets use their ecosystem name when unique, or the base64 public key when no unique name is available. Duplicate public keys in the ecosystem are rejected. Keys must appear in the bundled ecosystem (or `--servers FILE`) unless you pass `--allow-unlisted`.

Add `--show-candidates` to print all minimal explanations (for example, if A contradicts both B and C, the candidates are `{A}` and `{B, C}`, so `least-keys` blames A).

Exit codes are `0` for an impeachment, `1` for consistent/undecided, and `2` for unusable input.

#### Running a server

You can also run your own Roughtime server using `roughly`.

First, generate a keypair:

```bash
roughly keygen
```
This will output a .env file containing the server's private key.

You can then run the server like so:

```bash
ROUGHLY_PRIVATE_KEY="your_private_key_here" roughly -v serve
```

By default, the server listens on both UDP and TCP at `0.0.0.0:5319` (pass `--no-tcp` for UDP only). You can change this with `--host` and `--port`; repeat `--port` (or separate ports with spaces in `ROUGHLY_PORT`) to bind multiple ports.
I recommend running the server with verbose logging enabled (`-v`), so you can see incoming requests and debug any issues.
Additionally you might want to consider turning off response greasing while testing using the `--no-grease` flag.

Every `serve` option can also be set through an environment variable, named after
the flag with a `ROUGHLY_` prefix. Check `roughly serve --help` for more information.

### As a library

#### Querying

`roughly` can be used as an asynchronous library to query Roughtime servers from your own Python code.

```python
import roughly.client

# <snip!>

response = await roughly.client.send_request(
    host="time.teax.dev",
    port=2002,
    public_key=base64.b64decode(b"84pMADvKUcSOq5RNbVRjVrjiU16Dxo2XV2Qkm+4DRTg="),
)
midpoint = response.signed_response.midpoint
radius = response.signed_response.radius
print(f"time: {midpoint} ± {radius}s")
```

`send_request` verifies the response before returning (pass `protocol="tcp"` to query over TCP instead of UDP). Any failure raises `roughly.errors.VerificationError`; malformed packets raise `PacketError`. Both inherit from `RoughtimeError`. Once you have a response, true time is somewhere in the range `[midpoint - radius, midpoint + radius]`.

An *ecosystem* is a list of servers a client can query.
`roughly.ecosystem` provides a flow for querying them and checking for disagreement:

```python
import json

from roughly.ecosystem import (
    confirm_malfeasance,
    load_default_ecosystem,
    malfeasance_report,
    pick_servers,
    query_servers,
)

ecosystem = load_default_ecosystem()
selected_servers = await pick_servers(ecosystem)
responses = await query_servers(selected_servers)
report = malfeasance_report(responses)

if confirm_malfeasance(report):
    print("something scary is going on!")
    with open("malfeasance_report.json", "w") as f:
        json.dump(report, f, indent=2)
```

`pick_servers` randomly picks three reachable servers with distinct keys and at most one server per labeled operator. `query_servers` queries them twice in the same order and returns one `(server, response, rand)` tuple per query. `confirm_malfeasance` returns true when the reported times can't be correct in the order received.

#### Running a server

You can also programmatically run your own Roughtime server. `Server.create()` mints a long-term ed25519 keypair on each call, so for any server clients should be able to keep talking to across restarts, pass `private_key=...` with a key you've persisted yourself:

```python
import roughly.server

server = roughly.server.Server.create() # generates a fresh keypair
await server.serve()
```

`serve()` listens on both UDP and TCP on port 5319 by default; pass `ports=(...)` to bind multiple ports or `tcp=False` for UDP only.

The reason to use the library directly instead of the CLI is that both `roughly.server.Server` and `roughly.server.UDPHandler` are designed to be extended. A sample use case is a deliberately malfeasant server:

```python
import roughly
import roughly.server

class ScaryServer(roughly.server.Server):
    @staticmethod
    def get_time() -> int:
        # return a wrong-ish time
        return int(time.time()) + random.randint(-3600, 3600)

await ScaryServer.create().serve()
```

## Ecosystem

The bundled ecosystem file can be found at [roughly/ecosystem.json](roughly/ecosystem.json), I tried my best to include as many servers as I could find.

Server names in the ecosystem use `[operator#]server`. For example, `netnod#sth1.roughtime.netnod.se` identifies a server operated by `netnod`.
The operator prefix is case-sensitive and optional.

If you know of any other Roughtime servers, run your own server, or have updated public keys for any of the listed servers, please open a PR or an issue!


## Interoperability

The interopability matrix of `roughly` against Roughtime servers looks like this:

### Roughly as a client

| Server | Result |
|---|---:|
| [butterfield](https://github.com/signalsforgranted/butterfield) | ✅ |
| [cloudflare](https://github.com/cloudflare/roughtime) | ✅ |
| [pyroughtime](https://github.com/dansarie/pyroughtime) | ✅ |
| [roughenough](https://github.com/int08h/roughenough/) | ✅ |
| [roughtimed](https://github.com/dansarie/roughtimed) | ✅ |
| roughly | ✅ |
| [tannerryan-roughtime](https://github.com/tannerryan/roughtime) | ✅ |



### Roughly as a server

| Client | Result |
|---|---:|
| cloudflare | ✅ |
| craggy | ✅ |
| node-roughtime | ✅ |
| pyroughtime | ✅ |
| roughenough | ✅ |
| roughly | ✅ |
| tannerryan-roughtime | ✅ |
| vroughtime | ✅ |




### draft-7

Support for draft-7 is limited, in the sense that `roughly` fits responses from draft-7 servers into its current response data structures.
This means that some fields that are not present in draft-8+ (such as DUT1, DTAI, and LEAP) will be missing.
Additionally draft-7 offered for the precision of radius to be in microseconds, while draft-8+ uses seconds, this precision will be lost when querying draft-7 servers, and be clamped to a minimum of one second.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
