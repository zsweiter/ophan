---
title: Contributing
description: How to contribute to Ophan
tags: ["project"]
order: 901
---

## Feedback

Found a bug? Have a suggestion? Reach out:

📧 **zsweiter@gmail.com**

Ophan is early-stage and every piece of feedback helps shape the roadmap.

## Development

```bash
make fmt
make lint
make test
make run
```

## Black-box Tests

`tests/blackbox` is an end-to-end suite that is not part of `make test`. It runs the release
binary the way it is deployed: it writes a configuration into a temporary directory, starts
ophan on free ports and talks to it over the network, against mock upstreams and a mock
OpenID Connect provider. Each scenario starts its own instance and mocks.

The suite is written in Python with [pytest](https://docs.pytest.org) and needs only
[uv](https://docs.astral.sh/uv/): `uv run` creates `tests/blackbox/.venv` with the Python
version and the packages pinned in `uv.lock` on the first run, so there is no virtual
environment to create or activate by hand.

```bash
make blackbox                                  # build the release binary and run every level
make blackbox ARGS="--levels 0-2"              # only some levels (or --level 3)
make blackbox ARGS="-k circuit"                # scenarios whose name contains the text

cd tests/blackbox
uv run pytest --collect-only -q                # list the scenarios
uv run pytest -x -v scenarios/l4_auth.py       # one level, stop at the first failure
uv run pytest --ophan=/usr/bin/ophan           # another binary (or OPHAN_BIN=/usr/bin/ophan)
```

`--ophan` takes its value after `=`: pytest would read a separate path as a test file.

| Level | File                         | Covers                                                                         |
| ----- | ---------------------------- | ------------------------------------------------------------------------------ |
| 0     | `scenarios/l0_startup.py`    | `ophan -t`, start, probes, busy ports, `SIGTERM`                               |
| 1     | `scenarios/l1_proxy.py`      | Proxying: bodies, chunked, keep-alive, pooling, UDS, h2c, request ids, forwarding headers, 502, 504, 413, upstream cut mid-response |
| 2     | `scenarios/l2_routing.py`    | Routing: 404, 405, hosts, parameters, rewrites, dot segments, static traversal |
| 3     | `scenarios/l3_balancing.py`  | Balancing: round robin, weights, `ip_hash`, `least_connections`, retries, health checks, flapping, restarts, circuit breaker |
| 4     | `scenarios/l4_auth.py`       | Authentication: OIDC discovery, JWKS caching and rotation, provider outages, forged tokens, `alg` attacks, secrets from files, refresh and inject |
| 4     | `scenarios/l4_policies.py`   | Rate limits, CORS, helmet                                                      |
| 5     | `scenarios/l5_operation.py`  | `SIGHUP` reload, broken reloads, file watching, listener hand-over, `SIGUSR2` upgrade under load, drain, JSON access log, metrics, OTLP spans |
| 6     | `scenarios/l6_attacks.py`    | Request smuggling, header injection, oversized and odd requests, Host abuse, address spoofing, slowloris, HTTP/2 rapid reset, JWT header tricks, protocol fuzzing |

Level 6 ends with a protocol fuzzer: it mutates valid requests (bytes, CR/LF/NUL, duplicated
lines, truncation) and checks that ophan stays up, never answers an unexpected 5xx and only
sends well-formed requests upstream. Each run uses a new random seed, printed when it fails;
`BB_FUZZ_SEED` repeats a run and `BB_FUZZ_ITERATIONS` (default 400) makes it longer:

```bash
BB_FUZZ_SEED=1594538918 BB_FUZZ_ITERATIONS=5000 make blackbox ARGS="-k fuzzing"
```

Each scenario checks both the expected behavior and the unexpected one: failing upstreams,
malformed requests and forged tokens. A known defect that is not fixed yet is marked with
`@pytest.mark.xfail(reason=...)`: it is reported as `XFAIL` and does not fail the run, and it
shows as `XPASS` once fixed, so the mark can be removed. When a scenario fails, the report
includes the last lines of ophan's stderr.

Requests are sent with `Host: localhost`, which routes without `hosts` answer; a scenario that
uses other hosts lists them in its routes, or `"*"`.

The helpers live in `tests/blackbox/blackbox/`: `harness.py` writes the configuration and
runs ophan, `mock.py` has the upstreams and the OTLP collector, `oidc.py` the identity provider and test tokens, and
`rawhttp.py` a raw HTTP/1.1 client that can also send requests a real client would refuse to
build. The fixtures (`start`, `spawn`, `upstream`, `oidc`, `config_check`) are in
`tests/blackbox/conftest.py`. Run `uvx ruff check` and `uvx ruff format` in `tests/blackbox`
before sending changes.

## CI Pipeline

```bash
make ci              # fmt → lint → test → package (auto-detect OS)
make package-all     # Build + package for Linux, macOS, Windows
make package-docker  # Build Docker image (musl)
make checksum        # Generate SHA256 checksums
```

## Building from Source

Clone the repository and use the Makefile targets above to build, test, and package the gateway.

## Contributing Guidelines

- Follow the code style of the project
- Write tests for new features
- Update documentation for configuration changes
- Use the identifier naming conventions (lowercase, kebab-case, snake_case)

## Documentation

The documentation site lives in `docs/public/` (Astro). Content source files live in `docs/`. When configuration changes, update the affected pages under:

- [Configuration Reference](/configuration)
- [Authentication](/authentication)
- [WAF](/waf)
- [Rate Limiting](/rate-limiting)