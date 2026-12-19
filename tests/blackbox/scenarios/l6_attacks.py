"""Level 6: attacks and protocol fuzzing. In every case the gateway stays up, nothing it should
have refused reaches the upstream, and the client gets a coherent answer."""

import json
import os
import random
import socket
import threading
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from blackbox.harness import Setup
from blackbox.mock import MockServer, Reply, Upstream
from blackbox.oidc import ROGUE_KEY, Oidc
from blackbox.rawhttp import Conn, Request

pytestmark = pytest.mark.level(6)

MARKER = "/smuggled"
HEAD = b"GET / HTTP/1.1\r\nHost: localhost\r\n"


def proxy(api: Upstream, listener: str = "") -> Setup:
    return Setup(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}" {listener} }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ hosts = ["*"]  backend = upstream("api") }} }}"""
    )


def alive(ophan) -> None:
    assert ophan.exited() is None, f"ophan exited with {ophan.exited()}:\n{ophan.stderr_tail(20)}"
    assert Request.get("/livez").send(ophan.admin).status == 200
    assert "panicked" not in ophan.stderr(), ophan.stderr_tail(20)


def raw(port: int, data: bytes, timeout: float = 5.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(data)
        received = b""
        try:
            while chunk := sock.recv(65536):
                received += chunk
        except (ConnectionResetError, TimeoutError):
            pass
        return received


def statuses(received: bytes) -> list[int]:
    return [int(line.split()[1]) for line in received.split(b"\r\n") if line.startswith(b"HTTP/1.1 ") and len(line.split()) > 1]


SMUGGLED = f"GET {MARKER} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()


def post(headers: str, body: str) -> bytes:
    return f"POST / HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n{body}".encode() + SMUGGLED


SMUGGLING = {
    "CL and TE": post("Content-Length: 4\r\nTransfer-Encoding: chunked\r\n", "0\r\n\r\n"),
    "TE and CL": post("Transfer-Encoding: chunked\r\nContent-Length: 40\r\n", "0\r\n\r\n"),
    "two CL": post("Content-Length: 0\r\nContent-Length: 44\r\n", ""),
    "CL list": post("Content-Length: 0, 44\r\n", ""),
    "TE obfuscated": post("Transfer-Encoding: xchunked\r\nContent-Length: 0\r\n", ""),
    "TE with space": post("Transfer-Encoding : chunked\r\n", "0\r\n\r\n"),
    "TE chunked, identity": post("Transfer-Encoding: chunked, identity\r\n", "0\r\n\r\n"),
    "TE twice": post("Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n", "0\r\n\r\n"),
    "bad chunk size": post("Transfer-Encoding: chunked\r\n", "zz\r\nabc\r\n0\r\n\r\n"),
    "chunk size overflow": post("Transfer-Encoding: chunked\r\n", "ffffffffffffffffff1\r\nabc\r\n0\r\n\r\n"),
    "LF only chunk": post("Transfer-Encoding: chunked\r\n", "3\nabc\n0\n\n"),
    "negative CL": post("Content-Length: -1\r\n", ""),
    "CL with plus": post("Content-Length: +44\r\n", ""),
    "space before colon": post("Content-Length : 44\r\n", ""),
    "obs-fold": post("X-A: a\r\n Content-Length: 44\r\n", ""),
}


@pytest.mark.parametrize("payload", SMUGGLING.values(), ids=SMUGGLING.keys())
def test_request_smuggling(upstream, start, payload):
    """Ambiguous framing never lets a second request through to the upstream."""
    api = upstream("api")
    ophan = start(proxy(api))

    received = raw(ophan.http, payload)
    time.sleep(0.2)
    paths = [r.path for r in api.requests()]
    assert MARKER not in paths, f"smuggled request reached the upstream: {paths}"
    assert len(paths) <= 1, f"the payload was split into several requests: {paths}"
    codes = statuses(received)
    assert codes, "no answer to the smuggled payload"
    assert len(codes) == 1, f"the smuggled request got its own answer: {codes}"
    assert codes[0] < 500, f"the gateway failed on an ambiguous request: {codes}"
    alive(ophan)


@pytest.mark.parametrize(
    "header",
    [b"X-A: a\rX-Injected: 1", b"X-A: a\x00b", b"X-A\r\n: b", b"X A: b", b": empty-name"],
    ids=["bare CR", "NUL", "CRLF in name", "space in name", "empty name"],
)
def test_header_injection(upstream, start, header):
    """Control characters in header names or values: refused or sanitized, never a new upstream header."""
    api = upstream("api")
    ophan = start(proxy(api))

    received = raw(ophan.http, b"GET /h HTTP/1.1\r\nHost: localhost\r\n" + header + b"\r\nConnection: close\r\n\r\n")
    for seen in api.requests():
        assert seen.header("x-injected") is None, "an injected header reached the upstream"
        for name, value in seen.headers:
            assert not any(c in name + value for c in "\r\n\x00"), (name, value)
    assert received == b"" or statuses(received)[0] in (200, 400), received[:80]
    alive(ophan)


def test_crlf_in_a_route_parameter_header(upstream, start):
    """An encoded CRLF in a parameter copied to a header does not split it."""
    api = upstream("api")
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/u/:id" {{
        backend = upstream("api")
        headers {{ request_upstream {{ set = {{ "X-User" = "{{id}}" }} }} }}
    }}
}}"""
    )
    for value in ["1%0d%0aX-Injected:%20yes", "1%0aX-Injected:%20yes", "1%00", "%E2%80%A8"]:
        raw(ophan.http, f"GET /u/{value} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
    for seen in api.requests():
        assert seen.header("x-injected") is None
        assert not any(c in (seen.header("x-user") or "") for c in "\r\n\x00")
    alive(ophan)


@pytest.mark.parametrize(
    ("case", "build"),
    [
        ("uri 64 KiB", lambda: f"GET /{'a' * 65536} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()),
        ("header 128 KiB", lambda: f"GET / HTTP/1.1\r\nHost: localhost\r\nX-Big: {'a' * 131072}\r\n\r\n".encode()),
        ("1000 headers", lambda: HEAD + b"".join(b"X-%d: v\r\n" % i for i in range(1000)) + b"\r\n"),
        ("1 MiB head", lambda: HEAD + b"X: " + b"a" * (1 << 20)),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_oversized_requests(upstream, start, case, build):
    """Huge URIs and headers get a 4xx or a closed connection, and the gateway keeps serving."""
    api = upstream("api")
    ophan = start(proxy(api))

    try:
        received = raw(ophan.http, build())
    except (BrokenPipeError, ConnectionResetError):
        received = b""
    codes = statuses(received)
    assert not codes or 400 <= codes[0] < 500, f"{case}: {codes}"
    assert api.count() == 0, f"{case} reached the upstream"
    alive(ophan)
    assert Request.get("/after").send(ophan.http).status == 200


@pytest.mark.parametrize(
    "path",
    [
        b"/%00",
        b"/a%00.txt",
        b"/%ff%fe",
        b"/\xff\xfe",
        b"/a b",
        b"/a\tb",
        b"*",
        b"//evil.example/x",
        b"http://evil.example/x",
        b"/%2e%2e/%2e%2e/etc/passwd",
    ],
    ids=[
        "nul",
        "nul in name",
        "invalid utf-8 encoded",
        "raw invalid utf-8",
        "space",
        "tab",
        "asterisk",
        "network path",
        "absolute uri",
        "dot segments",
    ],
)
def test_odd_paths(upstream, start, path):
    """Odd request targets: a 4xx or a normalized path; never a raw control byte upstream."""
    api = upstream("api")
    ophan = start(proxy(api))

    received = raw(ophan.http, b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    codes = statuses(received)
    assert not codes or codes[0] < 500, codes
    assert len(codes) <= 1, f"the odd target got several answers: {codes}"
    for seen in api.requests():
        assert seen.path.startswith("/"), seen.path
        assert not any(c in seen.path for c in " \t\r\n\x00"), seen.path
        assert ".." not in seen.path.split("?")[0].split("/"), seen.path
        assert "evil.example" not in (seen.header("host") or "")
    alive(ophan)


@pytest.mark.parametrize("target", [b"z/b", b"a", b"?q=1", b"%20/x"])
def test_relative_targets_are_400(upstream, start, target):
    """An origin-form target must start with /: anything else is 400 and never proxied."""
    api = upstream("api")
    ophan = start(proxy(api))

    codes = statuses(raw(ophan.http, b"GET " + target + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
    assert codes == [400], codes
    assert api.count() == 0, [r.path for r in api.requests()]


def test_relative_target_does_not_bypass_a_protected_route(upstream, oidc, start):
    """admin/secret does not match /admin/*, falls to a public /* and reaches the upstream without a token."""
    api = upstream("api")
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/admin/*" {{ backend = upstream("api")  policies {{ auth = "oidc" }} }}
    path "/*" {{ backend = upstream("api") }}
}}
policy auth "oidc" {{ issuer = "{oidc.issuer}"  audiences = ["api"] }}"""
    )
    assert Request.get("/admin/secret").send(ophan.http).status == 401
    raw(ophan.http, b"GET admin/secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    assert all("admin" not in r.path for r in api.requests()), [r.path for r in api.requests()]


@pytest.mark.parametrize(
    "hosts",
    [
        [],
        ["a.example", "b.example"],
        [""],
        ["a.example:99999"],
        ["a.example:abc"],
        ["a b.example"],
        ["a.example\x00"],
        ["[::1"],
    ],
    ids=["none", "two", "empty", "port out of range", "port not numeric", "space", "nul", "broken ipv6"],
)
def test_host_header_abuse(upstream, start, hosts):
    """Missing, repeated or malformed Host headers: 400, or one valid host upstream."""
    api = upstream("api")
    ophan = start(proxy(api))

    head = b"GET /h HTTP/1.1\r\n" + b"".join(f"Host: {h}\r\n".encode() for h in hosts) + b"Connection: close\r\n\r\n"
    codes = statuses(raw(ophan.http, head))
    assert not codes or codes[0] < 500, codes
    assert len(codes) <= 1, f"the malformed request got several answers: {codes}"
    assert api.count() <= 1, f"the malformed request was split: {[r.path for r in api.requests()]}"
    for seen in api.requests():
        values = [v for k, v in seen.headers if k.lower() == "host"]
        assert len(values) == 1, f"upstream got Host {values}"
        for name, value in seen.headers:
            assert not any(c in name + value for c in "\r\n\x00"), (name, value)
    if len(hosts) == 2:
        assert codes == [400] and api.count() == 0, "two Host headers were accepted"
    if hosts in ([], [""]):
        assert codes == [400] and api.count() == 0, "a request without a host was accepted"
    if hosts == ["a.example\x00"]:
        assert codes == [400] and api.count() == 0, "a host with a NUL byte was accepted"
    alive(ophan)


def test_untrusted_peer_cannot_spoof_its_address(upstream, start):
    """trusted_proxies that do not include the peer: X-Real-IP and X-Forwarded-For are not believed."""
    api = upstream("api")
    trusted = 'trusted_proxies { allowed_ips = ["10.0.0.0/8"]  real_ip_header = "X-Real-IP" }'
    ophan = start(proxy(api, trusted))

    Request.get("/").header("X-Real-IP", "198.51.100.1").header("X-Forwarded-For", "198.51.100.1").send(ophan.http)
    seen = api.last()
    assert seen.header("x-real-ip") == "127.0.0.1"
    assert "198.51.100.1" not in (seen.header("x-forwarded-for") or "")


def test_untrusted_peer_rejected(upstream, start):
    """on_untrusted = reject: a client outside allowed_ips is refused before the upstream."""
    api = upstream("api")
    trusted = 'trusted_proxies { allowed_ips = ["10.0.0.0/8"]  real_ip_header = "X-Real-IP"  on_untrusted = "reject" }'
    ophan = start(proxy(api, trusted))

    status = Request.get("/").header("X-Real-IP", "198.51.100.1").send(ophan.http).status
    assert 400 <= status < 500
    assert api.count() == 0


def still_open(sock: socket.socket) -> bool:
    sock.settimeout(0.3)
    try:
        data = sock.recv(1024)
    except TimeoutError:
        return True
    except OSError:
        return False
    return data != b"" and not data.startswith(b"HTTP/1.1 4")


def half_sent(port: int, count: int) -> list[socket.socket]:
    sockets = []
    for _ in range(count):
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
        sockets.append(sock)
    return sockets


def test_slowloris_does_not_starve_clients(upstream, start):
    """200 connections stopped halfway through their headers do not delay a normal request."""
    api = upstream("api")
    ophan = start(proxy(api, 'timeouts { idle = "2s" }'))

    slow = half_sent(ophan.http, 200)
    try:
        started = time.monotonic()
        assert Request.get("/fast").send(ophan.http).status == 200
        assert time.monotonic() - started < 1, "a normal request waited behind slow clients"
    finally:
        for sock in slow:
            sock.close()
    assert all(r.path != "/" for r in api.requests()), "an incomplete request reached the upstream"
    alive(ophan)


def test_half_sent_requests_are_closed(upstream, start):
    """Connections stopped halfway through their headers are closed after the idle timeout."""
    api = upstream("api")
    ophan = start(proxy(api, 'timeouts { idle = "2s" }'))

    slow = half_sent(ophan.http, 20)
    time.sleep(3.5)
    open_count = sum(still_open(sock) for sock in slow)
    for sock in slow:
        sock.close()
    assert open_count == 0, f"{open_count} half-sent requests still open after the idle timeout"
    assert all(r.path != "/" for r in api.requests()), "an incomplete request reached the upstream"
    alive(ophan)


def test_trickled_headers_are_cut(upstream, start):
    """A client sending one header byte every 0.5 s is closed when timeouts.header runs out."""
    api = upstream("api")
    ophan = start(proxy(api, 'timeouts { idle = "2s"  header = "3s" }'))

    sock = socket.create_connection(("127.0.0.1", ophan.http), timeout=5)
    sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
    started = time.monotonic()
    cut = False
    try:
        while time.monotonic() - started < 8:
            sock.sendall(b"X")
            time.sleep(0.5)
            if not still_open(sock):
                cut = True
                break
    except OSError:
        cut = True
    finally:
        sock.close()
    assert cut, "a connection trickling its headers stayed open for 8 s"
    assert api.count() == 0
    alive(ophan)


def test_idle_connections_are_closed(upstream, start):
    """Connections that send nothing are closed after the idle timeout."""
    ophan = start(proxy(upstream("api"), 'timeouts { idle = "1s" }'))

    with Conn.open(ophan.http) as conn:
        started = time.monotonic()
        try:
            conn.read_to_close()
        except TimeoutError:
            pass
        assert time.monotonic() - started < 4, "an idle connection stayed open"
    alive(ophan)


def test_http2_rapid_reset(upstream, start):
    """HTTP/2 streams opened and reset at once (CVE-2023-44487) do not take the gateway down."""
    import h2.config
    import h2.connection
    import h2.errors
    import h2.exceptions

    api = upstream("api")
    api.slow(0.5)
    ophan = start(proxy(api, 'protocols = ["http1", "http2"]'))

    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    sent = 0
    with socket.create_connection(("127.0.0.1", ophan.http), timeout=5) as sock:
        sock.sendall(conn.data_to_send())
        try:
            for _ in range(2000):
                stream = conn.get_next_available_stream_id()
                conn.send_headers(stream, [(":method", "GET"), (":path", "/r"), (":scheme", "http"), (":authority", "x")])
                conn.reset_stream(stream, h2.errors.ErrorCodes.CANCEL)
                sock.sendall(conn.data_to_send())
                sent += 1
        except (OSError, h2.exceptions.ProtocolError):
            pass
    time.sleep(1)
    assert api.count() < 2000, f"{api.count()} reset streams were proxied"
    alive(ophan)
    assert Request.get("/after").send(ophan.http).status == 200


def test_jwt_header_tricks(upstream, start):
    """kid traversal, jku and x5u pointing to an attacker, an embedded jwk: 401, and the attacker is never called."""
    oidc = Oidc()
    attacker = MockServer(lambda request: Reply(200, oidc.jwks, [("Content-Type", "application/json")]))
    try:
        api = upstream("api")
        ophan = start(
            f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api")  policies {{ auth = "oidc" }} }} }}
policy auth "oidc" {{ issuer = "{oidc.issuer}"  audiences = ["api"] }}"""
        )
        claims = oidc.claims()
        rogue_public = serialization.load_pem_private_key(ROGUE_KEY, None).public_key()
        rogue_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rogue_public))
        headers = [
            {"kid": "../../../../dev/null"},
            {"kid": "' OR 1=1 --"},
            {"kid": "k" * 10000},
            {"kid": "trusted", "jku": f"http://{attacker.address}/jwks.json"},
            {"kid": "trusted", "x5u": f"http://{attacker.address}/cert.pem"},
            {"kid": "trusted", "jwk": rogue_jwk},
        ]
        for extra in headers:
            token = jwt.encode(claims, ROGUE_KEY, algorithm="RS256", headers=extra)
            status = Request.get("/").header("Authorization", f"Bearer {token}").send(ophan.http).status
            assert status in (400, 401, 431), f"{list(extra)}: {status}"
        assert api.count() == 0
        assert attacker.count() == 0, "the gateway fetched keys from a URL inside the token"
        alive(ophan)
    finally:
        attacker.stop()
        oidc.stop()


VALID = [
    b"GET /fuzz/a?x=1 HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n",
    b"POST /fuzz/b HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello",
    b"POST /fuzz/c HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    b"GET /fuzz/d HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nGET /fuzz/e HTTP/1.1\r\nHost: localhost\r\n\r\n",
]
TOKENS = [
    b"\r\n",
    b"\n",
    b"\r",
    b"\x00",
    b" ",
    b":",
    b"\t",
    b"0",
    b"-1",
    b"ffffffff",
    b"\xff",
    b"%",
    b"..",
    b"chunked",
    b"Content-Length: 3\r\n",
]


def mutate(rng: random.Random, data: bytes) -> bytes:
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        if not data:
            break
        at = rng.randrange(len(data))
        choice = rng.randrange(6)
        if choice == 0:
            data[at] = rng.randrange(256)
        elif choice == 1:
            data[at:at] = rng.choice(TOKENS)
        elif choice == 2:
            del data[at : at + rng.randint(1, 8)]
        elif choice == 3:
            line_end = data.find(b"\r\n", at)
            if line_end > 0:
                start = data.rfind(b"\r\n", 0, at) + 2
                data[line_end:line_end] = b"\r\n" + data[start:line_end]
        elif choice == 4:
            data = data[: rng.randrange(len(data))]
        else:
            data[at:at] = rng.choice(TOKENS) * rng.randint(1, 300)
    return bytes(data)


def test_protocol_fuzzing(upstream, start):
    """Mutated requests: the gateway stays up and the upstream only gets well-formed requests.

    BB_FUZZ_SEED and BB_FUZZ_ITERATIONS change the run; a failure prints the seed and the input.
    """
    seed = int(os.environ.get("BB_FUZZ_SEED", random.randrange(1 << 32)))
    iterations = int(os.environ.get("BB_FUZZ_ITERATIONS", "400"))
    rng = random.Random(seed)
    api = upstream("api")
    ophan = start(proxy(api, 'timeouts { idle = "1s" }'))

    errors = []

    def run(cases: list[bytes]) -> None:
        for case in cases:
            try:
                received = raw(ophan.http, case, timeout=1)
            except OSError:
                continue
            codes = statuses(received)
            if any(c >= 500 and c != 502 for c in codes):
                errors.append((case, codes))

    cases = [mutate(rng, rng.choice(VALID)) for _ in range(iterations)]
    threads = [threading.Thread(target=run, args=(cases[i::8],)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    context = f"seed {seed}"
    assert not errors, f"{context}: 5xx for {errors[:3]}"
    for seen in api.requests():
        assert not any(c in seen.path for c in " \r\n\x00"), f"{context}: upstream path {seen.path!r}"
        for name, value in seen.headers:
            assert name and not any(c in name + value for c in "\r\n\x00"), f"{context}: upstream header {name!r}: {value!r}"
        hosts = [v for k, v in seen.headers if k.lower() == "host"]
        assert len(hosts) <= 1, f"{context}: upstream Host {hosts}"
    alive(ophan)
    assert Request.get("/after").send(ophan.http).status == 200, context
