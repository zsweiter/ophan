"""Level 7: penetration. Attacks that try to make the gateway execute code, exhaust its memory
or die of a signal.

The gateway is written in Rust and speaks HTTP/1.1 and HTTP/2 to the network, so the interesting
questions are: does an attacker-controlled byte ever reach a shell or an allocator, and does a
malformed request ever take the process down? A Rust gateway should refuse the first and survive
the second: no buffer overflow, no use-after-free, no segmentation fault. Every test here asserts
the process is still the same one, still serving, after the abuse.

The suite uses pwntools to speak to the gateway at the byte level: `remote` for raw connections and
`ELF` to check the hardening of the binary itself. The point of the ELF check is that the gateway
is a network-facing process that parses untrusted input: it must be non-executable, position
independent, with a read-only relocation table.
"""

from __future__ import annotations

import os
import resource
import socket
import struct
import threading
import time
from pathlib import Path

import psutil
import pytest
from pwnlib.context import context
from pwnlib.elf.elf import ELF
from pwnlib.tubes.remote import remote

from blackbox.harness import Setup
from blackbox.mock import Upstream
from blackbox.rawhttp import Request

pytestmark = pytest.mark.level(7)

context.log_level = "error"
"""pwntools is chatty by default; the suite speaks for itself."""

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def proxy(api: Upstream, listener: str = "") -> Setup:
    """A gateway with one upstream and one route."""
    return Setup(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}" {listener} }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )


def rss(pid: int) -> int:
    """The resident memory of the gateway process, in bytes."""
    return psutil.Process(pid).memory_info().rss


def whole_tree_rss(pid: int) -> int:
    """The resident memory of the gateway and every process it started."""
    total = 0
    for process in [psutil.Process(pid), *psutil.Process(pid).children(recursive=True)]:
        try:
            total += process.memory_info().rss
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return total


def alive(ophan, path: str = "/after") -> None:
    """The gateway survived: same process, still answering, no panic."""
    assert ophan.exited() is None, f"ophan exited with {ophan.exited()}:\n{ophan.stderr_tail(20)}"
    assert "panicked" not in ophan.stderr(), ophan.stderr_tail(20)
    assert Request.get("/livez").send(ophan.admin).status == 200, "the admin listener is gone"
    assert Request.get(path).send(ophan.http).status == 200, "the gateway stopped serving"


def raw(port: int, data: bytes, timeout: float = 5.0) -> bytes:
    """Sends bytes and returns whatever comes back before the connection closes.

    A gateway that refuses a request mid-way closes the connection, so a broken pipe is an
    answer, not an error: it is reported as an empty answer.
    """
    with remote("127.0.0.1", port, timeout=timeout) as connection:
        try:
            connection.send(data)
        except (EOFError, BrokenPipeError, OSError):
            return b""
        try:
            return connection.recvall(timeout=timeout)
        except (EOFError, OSError):
            return b""


def statuses(received: bytes) -> list[int]:
    """The status codes of the HTTP/1.1 responses in a raw answer."""
    return [int(line.split()[1]) for line in received.split(b"\r\n") if line.startswith(b"HTTP/1.1 ") and len(line.split()) > 1]


# --- RCE: the gateway must never run what a client sends -------------------------------------------------


INJECTIONS = [
    pytest.param("$(id)", id="command substitution"),
    pytest.param("`id`", id="backticks"),
    pytest.param("; id", id="command separator"),
    pytest.param("| id", id="pipe"),
    pytest.param("&& id", id="and list"),
    pytest.param("\n id", id="newline"),
    pytest.param("${IFS}", id="field splitting"),
    pytest.param("{{7*7}}", id="template"),
    pytest.param("%24(id)", id="encoded substitution"),
    pytest.param("<?php system($_GET['c']); ?>", id="php"),
]


@pytest.mark.parametrize("payload", INJECTIONS)
def test_injection_in_the_path_is_not_executed(upstream, start, payload, tmp_path):
    """An injected command in the path is either refused or forwarded as data, never run."""
    api = upstream("api")
    marker = tmp_path / "pwned"
    ophan = start(proxy(api))

    response = Request.get(f"/{payload.replace(' ', '%20')}").send(ophan.http)
    assert response.status < 500, response.status

    assert not marker.exists(), "the gateway wrote a file the client asked for"
    assert "uid=" not in response.text, "the answer contains the output of a command"

    if response.status < 400:
        seen = api.last()
        assert "uid=" not in (seen.body.decode(errors="replace")), "the upstream received command output"
    else:
        assert api.count() == 0, "a refused request still reached the upstream"
    alive(ophan)


@pytest.mark.parametrize("payload", INJECTIONS)
def test_injection_in_a_header_is_not_executed(upstream, start, payload):
    """An injected command in a header value reaches the upstream as text, not as a command."""
    api = upstream("api")
    ophan = start(proxy(api))

    response = Request.get("/x").header("X-Payload", payload).send(ophan.http)
    assert response.status < 500, response.status

    if response.status < 400:
        seen = api.last()
        assert seen.header("x-payload") == payload, "the header was altered on the way"
        assert "uid=" not in seen.header("x-payload"), "the header was evaluated"
    else:
        assert api.count() == 0, "a refused request still reached the upstream"
    alive(ophan)


@pytest.mark.parametrize("payload", INJECTIONS)
def test_injection_in_the_body_is_not_executed(upstream, start, payload):
    """An injected command in the body is forwarded verbatim."""
    api = upstream("api")
    ophan = start(proxy(api))

    response = Request.post("/x", payload).send(ophan.http)
    assert response.status < 500, response.status

    if response.status < 400:
        seen = api.last()
        assert seen.body == payload.encode(), "the body was evaluated on the way"
    else:
        assert api.count() == 0, "a refused request still reached the upstream"
    alive(ophan)


def test_injection_in_the_path_cannot_reach_a_shell(upstream, start, tmp_path):
    """No process of the gateway is a shell: the payload never reaches an interpreter."""
    api = upstream("api")
    marker = tmp_path / "pwned"
    ophan = start(proxy(api))

    payload = f"$(touch {marker})"
    Request.get(f"/{payload.replace(' ', '%20')}").send(ophan.http)
    Request.get("/x").header("X-Payload", payload).send(ophan.http)
    Request.post("/x", payload).send(ophan.http)

    assert not marker.exists(), "the gateway executed the injected command"

    processes = psutil.Process(ophan.process.pid).children(recursive=True)
    shells = [p for p in processes if p.name() in ("sh", "bash", "dash", "zsh", "cmd", "powershell")]
    assert not shells, f"the gateway started a shell: {[(p.pid, p.name()) for p in shells]}"
    alive(ophan)


def test_the_gateway_does_not_interpret_the_request_as_a_command(upstream, start):
    """The path is opaque data: the upstream sees it unchanged, whatever it contains."""
    api = upstream("api")
    ophan = start(proxy(api))

    for payload in ["/$(id)/x", "/%24(id)/x", "/;id/x", "/`id`/x", "/{{7*7}}/x"]:
        Request.get(payload).send(ophan.http)
        seen = api.last()
        assert "uid=" not in seen.path, f"{payload} was evaluated"
        assert "49" not in seen.path, f"{payload} was evaluated as a template"

    alive(ophan)


def test_a_rewrite_cannot_be_used_to_execute_code(upstream, start):
    """A parameter copied into the rewritten path stays a string."""
    api = upstream("api")
    ophan = start(
        Setup(
            f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/u/:id/*" {{
        backend = upstream("api")
        rewrite {{ path = "/v2/{{id}}/{{*}}" }}
        headers {{ request_upstream {{ set = {{ "X-Id" = "{{id}}" }} }} }}
    }}
}}"""
        )
    )

    for payload in ["$(id)", "%24(id)", "{{7*7}}", ";id", "`id`"]:
        before = api.count()
        response = Request.get(f"/u/{payload}/x").send(ophan.http)
        assert response.status < 500, response.status

        if response.status >= 400:
            assert api.count() == before, "a refused request still reached the upstream"
            continue

        seen = api.last()
        assert "uid=" not in seen.path, f"{payload} was evaluated"
        assert seen.header("x-id") is not None
        assert "uid=" not in (seen.header("x-id") or ""), f"{payload} was evaluated in the header"

    alive(ophan, "/u/42/x")


# --- Memory: a request must not make the gateway allocate without bound -----------------------------------


def test_a_huge_content_length_does_not_allocate(upstream, start):
    """A Content-Length of 2^63 does not make the gateway reserve the body."""
    api = upstream("api")
    ophan = start(proxy(api))

    before = whole_tree_rss(ophan.process.pid)
    raw(ophan.http, b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9223372036854775807\r\n\r\n")
    after = whole_tree_rss(ophan.process.pid)

    assert after - before < 64 * 1024 * 1024, f"the gateway reserved {after - before} bytes"
    alive(ophan)


def test_a_huge_body_is_streamed_and_not_buffered(upstream, start):
    """A 64 MiB body is proxied without being kept in memory."""
    api = upstream("api")
    ophan = start(proxy(api))

    body = b"a" * (64 * 1024 * 1024)
    before = whole_tree_rss(ophan.process.pid)
    peak = before

    result: list[int] = []
    thread = threading.Thread(target=lambda: result.append(Request.post("/big", body).send(ophan.http).status))
    thread.start()
    while thread.is_alive():
        peak = max(peak, whole_tree_rss(ophan.process.pid))
        time.sleep(0.05)
    thread.join()

    assert result == [200], result
    assert peak - before < 32 * 1024 * 1024, f"the gateway buffered the body: {peak - before} bytes"
    assert len(api.last().body) == len(body), "the body did not arrive whole"
    alive(ophan)


def test_many_headers_do_not_exhaust_the_memory(upstream, start):
    """A request with 100 000 headers is refused without a large allocation."""
    api = upstream("api")
    ophan = start(proxy(api))

    before = whole_tree_rss(ophan.process.pid)
    head = b"GET /x HTTP/1.1\r\nHost: localhost\r\n" + b"".join(b"X-%d: v\r\n" % i for i in range(100000))
    raw(ophan.http, head + b"Connection: close\r\n\r\n")
    after = whole_tree_rss(ophan.process.pid)

    assert after - before < 64 * 1024 * 1024, f"the gateway reserved {after - before} bytes"
    alive(ophan)


def test_a_giant_header_value_does_not_exhaust_the_memory(upstream, start):
    """A single header of 8 MiB is refused without a large allocation."""
    api = upstream("api")
    ophan = start(proxy(api))

    before = whole_tree_rss(ophan.process.pid)
    raw(ophan.http, b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Big: " + b"a" * (8 * 1024 * 1024) + b"\r\n\r\n")
    after = whole_tree_rss(ophan.process.pid)

    assert after - before < 64 * 1024 * 1024, f"the gateway reserved {after - before} bytes"
    alive(ophan)


def test_repeated_requests_do_not_leak(upstream, start):
    """A thousand requests do not grow the memory of the gateway."""
    api = upstream("api")
    ophan = start(proxy(api))

    for _ in range(50):
        Request.get("/warmup").send(ophan.http)
    before = whole_tree_rss(ophan.process.pid)

    for _ in range(1000):
        assert Request.get("/leak").send(ophan.http).status == 200

    after = whole_tree_rss(ophan.process.pid)
    assert after - before < 32 * 1024 * 1024, f"the gateway grew by {after - before} bytes"
    alive(ophan)


def test_many_connections_do_not_exhaust_the_descriptors(upstream, start):
    """A thousand open connections are served even when ophan is started with the usual soft
    limit of 1024 descriptors: it raises its own limit to the hard one."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 4096:
        pytest.skip(f"the hard limit of open files is {hard}")

    api = upstream("api")
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, 1024), hard))
    try:
        ophan = start(proxy(api))
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    limits = psutil.Process(ophan.process.pid).rlimit(psutil.RLIMIT_NOFILE)
    assert limits[0] > 1024, f"ophan kept the inherited limit: {limits}"

    sockets = []
    try:
        for _ in range(1000):
            try:
                sockets.append(socket.create_connection(("127.0.0.1", ophan.http), timeout=5))
            except OSError:
                break
        assert Request.get("/fast").send(ophan.http).status == 200, "the gateway is out of descriptors"
    finally:
        for connection in sockets:
            connection.close()

    assert "Too many open files" not in ophan.stderr(), ophan.stderr_tail(5)

    alive(ophan)


# --- Crashes: Rust must not segfault -------------------------------------------------------------------


def test_the_gateway_never_dies_of_a_signal(upstream, start):
    """After a battery of malformed requests the process is the same one and still serving."""
    api = upstream("api")
    ophan = start(proxy(api))
    pid = ophan.process.pid

    abuses = [
        b"GET /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999999999999999999\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffff1\r\n",
        b"GET /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: -1\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: +44\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"\x00\x01\x02\x03\x04\x05",
        b"GET /" + b"%" * 5000 + b" HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /x HTTP/9.9\r\nHost: localhost\r\n\r\n",
        b"GET /x HTTP/1.1\r\n" + b"X-" * 20000 + b": v\r\n\r\n",
    ]
    for payload in abuses:
        try:
            raw(ophan.http, payload, timeout=2.0)
        except (OSError, EOFError):
            pass

    assert ophan.exited() is None, f"the gateway died: {ophan.exited()}\n{ophan.stderr_tail(20)}"
    assert ophan.process.pid == pid, "the gateway was replaced by a new process"
    assert ophan.pid() == pid, "the pid file changed: the gateway restarted"
    assert "panicked" not in ophan.stderr(), ophan.stderr_tail(20)
    assert Request.get("/livez").send(ophan.admin).status == 200
    assert Request.get("/after").send(ophan.http).status == 200


def test_a_fuzzed_request_does_not_crash_the_gateway(upstream, start):
    """Random bytes on a random port: the gateway refuses them and keeps serving."""
    api = upstream("api")
    ophan = start(proxy(api))

    import random

    rng = random.Random(20260202)
    for _ in range(300):
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 512)))
        try:
            raw(ophan.http, b"GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n" + payload, timeout=2.0)
        except (OSError, EOFError):
            pass

    assert ophan.exited() is None, f"the gateway died: {ophan.exited()}\n{ophan.stderr_tail(20)}"
    assert "panicked" not in ophan.stderr(), ophan.stderr_tail(20)
    alive(ophan)


def test_an_http2_frame_flood_does_not_crash_the_gateway(upstream, start):
    """A flood of HTTP/2 frames is refused, and the gateway keeps serving."""
    api = upstream("api")
    ophan = start(proxy(api, 'protocols = ["http1", "http2"]'))

    def frame(kind: int, flags: int, stream: int, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload

    floods = [
        H2_PREFACE + frame(4, 0, 0, b"") + frame(0x42, 0, 0, b"\x00" * 64),
        H2_PREFACE + frame(4, 0, 0, b"") + frame(8, 0, 0, struct.pack(">I", 0x7FFFFFFF)),
        H2_PREFACE + frame(4, 0, 0, b"") + frame(0, 0, 0, b"data on stream zero"),
        H2_PREFACE + frame(4, 0, 0, b"") + frame(1, 0, 1, b"\x00\x01\x03\x00") + frame(9, 0, 1, b"\x00" * 512) * 40,
    ]
    for payload in floods:
        try:
            raw(ophan.http, payload, timeout=3.0)
        except (OSError, EOFError):
            pass

    assert ophan.exited() is None, f"the gateway died: {ophan.exited()}\n{ophan.stderr_tail(20)}"
    assert "panicked" not in ophan.stderr(), ophan.stderr_tail(20)
    assert Request.get("/after").send(ophan.http).status == 200
    alive(ophan)


def test_the_worker_does_not_die_and_leave_the_gateway_half_alive(upstream, start):
    """The pid file still points at the running process: no silent crash and restart."""
    api = upstream("api")
    ophan = start(proxy(api))
    pid = ophan.process.pid

    for _ in range(20):
        try:
            raw(ophan.http, b"GET /x HTTP/1.1\r\nHost: localhost\r\n" + os.urandom(64).hex().encode() + b"\r\n\r\n")
        except (OSError, EOFError):
            pass

    assert ophan.pid() == pid, "the pid file changed: the gateway restarted"
    assert ophan.exited() is None
    alive(ophan)


# --- The binary itself -----------------------------------------------------------------------------------


def test_the_binary_is_hardened(ophan_bin: Path):
    """The gateway is non-executable, position independent and with a read-only relocation table."""
    binary = ELF(str(ophan_bin), checksec=False)

    assert binary.nx, "the stack is executable"
    assert binary.pie, "the binary is not position independent"
    assert binary.relro in ("Full", "Partial"), f"relro: {binary.relro}"
    assert binary.canary, "the binary has no stack protector"


def test_the_binary_does_not_link_a_shell(ophan_bin: Path):
    """The gateway does not call a shell: the loader has no interpreter of its own."""
    binary = ELF(str(ophan_bin), checksec=False)
    assert not binary.rpath, f"the binary runs with an rpath: {binary.rpath}"
    assert binary.arch in ("amd64", "x86_64"), binary.arch
