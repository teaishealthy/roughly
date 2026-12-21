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

The default Roughtime port is 5319. This example explicitly uses the server's configured port, 2002.

Or run ecosystem queries (assuming you have an `ecosystem.json` file):

```bash
roughly ecosystem malfeasance
roughly ecosystem state
```

#### Running a server

You can also run your own Roughtime server using `roughly`.

First, generate a keypair:

```bash
roughly server keygen
```
This will output a .env file containing the server's private key.

You can then run the server like so:

```bash
ROUGHLY_PRIVATE_KEY="your_private_key_here" roughly -v server run
```

By default, the server will bind to `0.0.0.0:5319`. You can change this using the `--host` and `--port` flags.
I recommend running the server with verbose logging enabled (`-v`), so you can see incoming requests and debug any issues.
Additionally you might want to consider turning off response greasing while testing using the `--no-grease` flag.

Every `server run` option can also be set through an environment variable, named after
the flag with a `ROUGHLY_` prefix. Check `roughly server run --help` for more information.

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

`send_request` verifies the response before returning. Any failure raises `roughly.errors.VerificationError`; malformed packets raise `PacketError`. Both inherit from `RoughtimeError`. Once you have a response, true time is somewhere in the range `[midpoint - radius, midpoint + radius]`.

An *ecosystem* is a list of servers a client can query.
`roughly.ecosystem` provides a flow for querying them and checking for disagreement:

```python
from pathlib import Path
import json

from roughly.ecosystem import (
    confirm_malfeasance,
    load_ecosystem,
    malfeasance_report,
    pick_servers,
    query_servers,
)

ecosystem = load_ecosystem(Path("ecosystem.json"))
selected_servers = await pick_servers(ecosystem)
responses = await query_servers(selected_servers)
report = malfeasance_report(responses)

if confirm_malfeasance(report):
    print("something scary is going on!")
    with open("malfeasance_report.json", "w") as f:
        json.dump(report, f, indent=2)
```

`pick_servers` randomly picks three reachable servers with distinct keys. `query_servers` queries them twice in the same order and returns one `(server, response, rand)` tuple per query. `confirm_malfeasance` returns true when the reported times can't be correct in the order received.

#### Running a server

You can also programmatically run your own Roughtime server. `Server.create()` mints a long-term ed25519 keypair on each call, so for any server clients should be able to keep talking to across restarts, pass `private_key=...` with a key you've persisted yourself:

```python
import roughly.server

server = roughly.server.Server.create() # generates a fresh keypair
await roughly.server.serve(server)
```

The reason to use the library directly instead of the CLI is that both `roughly.server.Server` and `roughly.server.UDPHandler` are designed to be extended. A sample use case is a deliberately malfeasant server:

```python
import roughly
import roughly.server

class ScaryServer(roughly.server.Server):
    @staticmethod
    def get_time() -> int:
        # return a wrong-ish time
        return int(time.time()) + random.randint(-3600, 3600)

await roughly.server.serve(ScaryServer.create())
```

## Ecosystem

An example ecosystem file can be found at [ecosystem.json](ecosystem.json), I tried my best to include as many servers as I could find.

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
