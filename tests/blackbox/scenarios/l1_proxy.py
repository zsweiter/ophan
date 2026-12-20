"""Level 1: requests reach the upstream intact and upstream failures become the right status."""

import base64
import hashlib
import socket
import threading
import time

import pytest

from blackbox.harness import Setup, free_port
from blackbox.rawhttp import Conn, Request, h2c_get

pytestmark = pytest.mark.level(1)


def single(upstream: str, route_extra: str = "") -> Setup:
    return Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{upstream}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") {route_extra} }} }}"""
    )


def test_forwards_a_get(upstream, start):
    """Path, query and forwarding headers reach the upstream."""
    api = upstream("api")
    ophan = start(single(api.address, 'hosts = ["shop.example"]'))

    response = Request.get("/items/7?sort=desc&page=2").host("shop.example").send(ophan.http)
    assert response.status == 200
    echo = response.json()
    assert echo["server"] == "api"
    assert echo["path"] == "/items/7?sort=desc&page=2"

    seen = api.last()
    assert seen.header("x-forwarded-for") == "127.0.0.1"
    assert seen.header("x-request-id"), "no X-Request-Id upstream"
    assert seen.header("x-forwarded-host") == "shop.example"


def test_forwards_request_bodies(upstream, start):
    """A 256 KiB body arrives byte for byte."""
    api = upstream("api")
    ophan = start(single(api.address))

    body = bytes(i % 251 for i in range(256 * 1024))
    response = Request.post("/upload", body).header("Content-Type", "application/octet-stream").send(ophan.http)
    assert response.status == 200
    seen = api.last()
    assert len(seen.body) == len(body)
    assert seen.body == body, "the body changed on the way"


def test_forwards_chunked_bodies(upstream, start):
    """A chunked request body is forwarded complete."""
    api = upstream("api")
    ophan = start(single(api.address))

    chunked = b"5\r\nhello\r\n7\r\n, world\r\n0\r\n\r\n"
    request = Request("POST", "/chunks").header("Transfer-Encoding", "chunked").with_body(chunked)
    assert request.send(ophan.http).status == 200
    assert api.last().body == b"hello, world"


def test_head_has_no_body(upstream, start):
    """HEAD answers without a body."""
    api = upstream("api")
    ophan = start(single(api.address))

    response = Request("HEAD", "/doc").send(ophan.http)
    assert response.status == 200
    assert response.body == b"", "HEAD returned a body"
    assert api.last().method == "HEAD"


def test_keeps_client_connections_alive(upstream, start):
    """Several requests on one client connection."""
    ophan = start(single(upstream("api").address))

    with Conn.open(ophan.http) as conn:
        for i in range(5):
            response = conn.send(Request.get(f"/n/{i}").keep_alive())
            assert response.status == 200, f"request {i}"
            assert response.json()["path"] == f"/n/{i}"


def test_reuses_upstream_connections(upstream, start):
    """Upstream connections are pooled."""
    api = upstream("api")
    ophan = start(single(api.address))

    for i in range(30):
        assert Request.get(f"/r/{i}").send(ophan.http).status == 200
    assert api.connections() <= 4, f"30 requests opened {api.connections()} upstream connections"


def test_passes_upstream_statuses(upstream, start):
    """Upstream 404 and 500 reach the client unchanged."""
    api = upstream("api")
    ophan = start(single(api.address))

    for status in [404, 500]:
        api.status(status)
        response = Request.get("/x").send(ophan.http)
        assert response.status == status
        assert response.text == f"status {status}", "the upstream body is replaced"


def test_unreachable_upstream_is_502(start):
    """Nothing listening upstream: 502."""
    ophan = start(single(f"127.0.0.1:{free_port()}"))

    response = Request.get("/x").send(ophan.http)
    assert response.status == 502
    assert response.header("x-request-id"), "error response without X-Request-Id"


def test_upstream_closing_is_502(upstream, start):
    """Upstream closes without answering: 502."""
    api = upstream("api")
    api.drop()
    ophan = start(single(api.address))

    assert Request.get("/x").send(ophan.http).status == 502


def test_slow_upstream_is_504(upstream, start):
    """Upstream slower than the read timeout: 504."""
    api = upstream("api")
    api.slow(4)
    ophan = start(single(api.address, 'timeouts { read = "1s" }'))

    started = time.monotonic()
    response = Request.get("/slow").send(ophan.http)
    elapsed = time.monotonic() - started
    assert response.status == 504
    assert elapsed < 3, f"answered after {elapsed:.1f}s, the read timeout is 1s"


def test_request_size_limit_is_413(upstream, start):
    """A body over the listener limit: 413."""
    api = upstream("api")
    ophan = start(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  limits {{ request_size = "1kb" }} }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )

    assert Request.post("/small", b"a" * 500).send(ophan.http).status == 200
    assert Request.post("/big", b"a" * 2048).send(ophan.http).status == 413
    assert api.count() == 1, "the large body reached the upstream"


def test_unix_socket_listener(upstream, start):
    """Requests over a Unix socket listener with trusted proxies."""
    api = upstream("api")
    ophan = start(
        f"""listeners {{
    listener "http" {{ address = "127.0.0.1:${{HTTP}}" }}
    listener "uds" {{
        address = "unix:${{DIR}}/gw.sock"
        permissions = "0660"
        trusted_proxies {{ real_ip_header = "X-Forwarded-For" }}
    }}
}}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )
    socket_path = str(ophan.path("gw.sock"))

    with Conn.open_unix(socket_path) as conn:
        response = conn.send(Request.get("/via-socket").header("X-Forwarded-For", "203.0.113.9"))
    assert response.status == 200
    assert api.last().header("x-forwarded-for") == "203.0.113.9"

    with Conn.open_unix(socket_path) as conn:
        response = conn.send(Request.get("/no-client"))
    assert response.status == 400, "a request without the client header"


def test_request_ids(upstream, start):
    """A client's X-Request-Id is replaced by ophan's and kept in the access log; a missing or
    invalid one is replaced too."""
    api = upstream("api")
    ophan = start(single(api.address))

    response = Request.get("/a").header("X-Request-Id", "client-id-42").send(ophan.http)
    ours = response.header("x-request-id")
    assert ours and ours != "client-id-42", "an untrusted client chose the request id"
    assert api.last().header("x-request-id") == ours
    assert "client-id-42" in ophan.access_log(), "the client's id is logged beside ours"

    for invalid in ["x" * 200, "has space"]:
        response = Request.get("/b").header("X-Request-Id", invalid).send(ophan.http)
        generated = response.header("x-request-id")
        assert generated and generated != invalid, f"kept {invalid!r}"
        assert api.last().header("x-request-id") == generated

    first = Request.get("/c").send(ophan.http).header("x-request-id")
    second = Request.get("/c").send(ophan.http).header("x-request-id")
    assert first and second and first != second


def test_trusted_proxy_keeps_its_request_id(upstream, start):
    """A request id set by a trusted proxy is kept end to end."""
    api = upstream("api")
    ophan = start(
        f"""listeners {{
    listener "http" {{
        address = "127.0.0.1:${{HTTP}}"
        trusted_proxies {{ allowed_ips = ["127.0.0.1/32"] real_ip_header = "X-Forwarded-For" }}
    }}
}}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )

    request = Request.get("/a").header("X-Request-Id", "edge-id-7").header("X-Forwarded-For", "203.0.113.9")
    response = request.send(ophan.http)
    assert response.header("x-request-id") == "edge-id-7"
    assert api.last().header("x-request-id") == "edge-id-7"


def test_forwarding_headers_without_trusted_proxies(upstream, start):
    """X-Forwarded-* sent by an untrusted client do not reach the upstream as sent."""
    api = upstream("api")
    ophan = start(single(api.address, 'hosts = ["shop.example"]'))

    request = Request.get("/x").host("shop.example")
    request.header("X-Forwarded-For", "6.6.6.6").header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "evil.example")
    assert request.send(ophan.http).status == 200

    seen = api.last()
    assert "6.6.6.6" not in (seen.header("x-forwarded-for") or ""), seen.header("x-forwarded-for")
    assert seen.header("x-forwarded-proto") == "http"
    assert seen.header("x-forwarded-host") == "shop.example"


def test_trace_headers_pass_through(upstream, start):
    """Without a tracing block, traceparent is forwarded untouched."""
    api = upstream("api")
    ophan = start(single(api.address))

    traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    Request.get("/t").header("traceparent", traceparent).send(ophan.http)
    assert api.last().header("traceparent") == traceparent
    Request.get("/t").send(ophan.http)
    assert api.last().header("traceparent") is None, "a trace was started without a tracing block"


def test_upstream_cut_mid_response(upstream, start):
    """An upstream that closes in the middle of the body: the client sees a short response, not a hang."""
    api = upstream("api")
    api.cut()
    ophan = start(single(api.address))

    with Conn.open(ophan.http) as conn:
        conn.write_raw(Request.get("/big").to_bytes())
        started = time.monotonic()
        raw = conn.read_to_close()
    assert time.monotonic() - started < 5, "the client waited for the rest of the body"
    if raw.startswith(b"HTTP/1.1 200"):
        head, _, body = raw.partition(b"\r\n\r\n")
        assert len(body) < 65536, "a truncated body was reported as complete"
    else:
        assert raw.startswith(b"HTTP/1.1 502") or raw == b"", raw[:80]

    api.echo()
    assert Request.get("/after").send(ophan.http).status == 200, "the gateway did not recover"


def test_h2c_prior_knowledge(upstream, start):
    """HTTP/2 without TLS: several streams on one connection reach the upstream over HTTP/1.1."""
    api = upstream("api")
    ophan = start(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  protocols = ["http1", "http2"] }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ hosts = ["shop.example", "localhost"]  backend = upstream("api") }} }}"""
    )

    responses = h2c_get(ophan.http, "/h2/items?x=1", streams=5, authority="shop.example")
    assert [r.status for r in responses] == [200] * 5
    assert all(r.json()["path"] == "/h2/items?x=1" for r in responses)
    assert api.count() == 5
    assert api.last().header("host") == "shop.example"

    assert Request.get("/h1").send(ophan.http).status == 200, "HTTP/1.1 on an h2c listener"


H2C_HOSTS = """listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  protocols = ["http1", "http2"] }} }}
upstreams {{
    upstream "shop" {{ static_servers = ["{shop}"] }}
    upstream "other" {{ static_servers = ["{other}"] }}
}}
routes {{
    path "/*" {{ hosts = ["shop.example"]  backend = upstream("shop") }}
    path "/*" {{ hosts = ["*"]  backend = upstream("other") }}
}}"""


def test_h2c_routes_by_authority(upstream, start):
    """Over HTTP/2 the :authority selects the host routes, as Host does over HTTP/1.1."""
    shop, other = upstream("shop"), upstream("other")
    ophan = start(H2C_HOSTS.format(shop=shop.address, other=other.address))

    assert h2c_get(ophan.http, "/x", authority="shop.example")[0].json()["server"] == "shop"
    assert h2c_get(ophan.http, "/x", authority="else.example")[0].json()["server"] == "other"


def test_h2c_forwards_the_authority_as_x_forwarded_host(upstream, start):
    """The upstream gets X-Forwarded-Host from :authority."""
    api = upstream("api")
    ophan = start(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  protocols = ["http1", "http2"] }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ hosts = ["shop.example"]  backend = upstream("api") }} }}"""
    )
    h2c_get(ophan.http, "/x", authority="shop.example")
    assert api.last().header("x-forwarded-host") == "shop.example"


def test_h2c_is_refused_without_http2(upstream, start):
    """An HTTP/2 preface on an HTTP/1-only listener is not served as HTTP/2."""
    ophan = start(single(upstream("api").address))
    with pytest.raises((AssertionError, EOFError, OSError, KeyError)):
        h2c_get(ophan.http, "/x")
    assert Request.get("/x").send(ophan.http).status == 200


def test_header_size_limit_is_431(upstream, start):
    """A request head over limits.header_size: 431, and the upstream sees nothing."""
    api = upstream("api")
    ophan = start(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  limits {{ header_size = "4kb" }} }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )

    assert Request.get("/ok").header("X-Small", "a" * 1000).send(ophan.http).status == 200
    assert Request.get("/big").header("X-Big", "a" * 5000).send(ophan.http).status == 431
    assert api.count() == 1


def test_header_timeout_does_not_cut_slow_responses(upstream, start):
    """timeouts.header only bounds the request head: a slower upstream answer still arrives."""
    api = upstream("api")
    api.slow(2.5)
    ophan = start(
        f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  timeouts {{ header = "1s" }} }} }}
upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )

    assert Request.get("/slow").send(ophan.http).status == 200
    with Conn.open(ophan.http) as conn:
        assert conn.send(Request.get("/a").keep_alive()).status == 200
        assert conn.send(Request.get("/b").keep_alive()).status == 200


class WebSocketEcho:
    """Upstream that accepts a WebSocket upgrade and echoes what it gets, never speaking first."""

    def __init__(self) -> None:
        self.server = socket.create_server(("127.0.0.1", 0))
        self.address = f"127.0.0.1:{self.server.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                head += chunk
            key = next(
                line.split(b":", 1)[1].strip()
                for line in head.split(b"\r\n")
                if line.lower().startswith(b"sec-websocket-key:")
            )
            accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
            )
            while data := conn.recv(4096):
                conn.sendall(data)

    def close(self) -> None:
        self.server.close()


def handshake(
    port: int, origin: str | None = None, method: str = "GET", connection: bool = True
) -> tuple[socket.socket, bytes]:
    """Sends a WebSocket handshake and returns the socket with the response head."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    extra = f"Origin: {origin}\r\n".encode() if origin else b""
    if connection:
        extra += b"Connection: Upgrade\r\n"
    sock.sendall(
        f"{method} /ws HTTP/1.1\r\n".encode()
        + b"Host: localhost\r\nUpgrade: websocket\r\nContent-Length: 0\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" + extra + b"\r\n"
    )
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        assert chunk, f"closed before the upgrade answer: {head!r}"
        head += chunk
    return sock, head


def open_tunnel(port: int) -> socket.socket:
    sock, head = handshake(port)
    assert head.startswith(b"HTTP/1.1 101"), head
    return sock


def echo_after(sock: socket.socket, silence: float) -> bytes:
    """Waits `silence` seconds with no traffic either way, then sends a frame and reads the echo."""
    time.sleep(silence)
    try:
        sock.sendall(b"\x81\x84abcd" + bytes(b ^ m for b, m in zip(b"ping", b"abcd", strict=True)))
        return sock.recv(4096)
    except OSError:
        return b""


@pytest.mark.parametrize("protocol", ["http1", "websocket", "http2"])
def test_websocket_tunnel_outlives_the_read_timeout(start, protocol):
    """An idle upgraded tunnel is kept past timeouts.read, and goes over HTTP/1.1 whatever the server protocol."""
    ws = WebSocketEcho()
    try:
        ophan = start(
            f"""upstreams {{ upstream "ws" {{ static_servers = [{{ endpoint = "{ws.address}", protocol = "{protocol}" }}] }} }}
routes {{ path "/*" {{ backend = upstream("ws")  protocols = ["http1", "websocket"]  timeouts {{ read = "1s"  tunnel = "30s" }} }} }}"""
        )
        with open_tunnel(ophan.http) as sock:
            assert echo_after(sock, 2.5), "the tunnel was cut after the 1s read timeout"
    finally:
        ws.close()


def test_websocket_tunnel_closes_after_the_tunnel_timeout(start):
    """timeouts.tunnel bounds an idle upgraded tunnel."""
    ws = WebSocketEcho()
    try:
        ophan = start(
            f"""upstreams {{ upstream "ws" {{ static_servers = [{{ endpoint = "{ws.address}", protocol = "websocket" }}] }} }}
routes {{ path "/*" {{ backend = upstream("ws")  protocols = ["http1", "websocket"]  timeouts {{ tunnel = "1s" }} }} }}"""
        )
        with open_tunnel(ophan.http) as sock:
            assert echo_after(sock, 0.2), "the tunnel does not carry data"
            assert not echo_after(sock, 2.5), "the tunnel outlived timeouts.tunnel"
    finally:
        ws.close()


def test_websocket_server_keeps_the_read_timeout_for_plain_requests(upstream, start):
    """A server with protocol "websocket" answers plain requests under timeouts.read."""
    api = upstream("api")
    api.slow(4)
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = [{{ endpoint = "{api.address}", protocol = "websocket" }}] }} }}
routes {{ path "/*" {{ backend = upstream("api")  timeouts {{ read = "1s" }} }} }}"""
    )

    started = time.monotonic()
    assert Request.get("/slow").send(ophan.http).status == 504
    assert time.monotonic() - started < 3


def test_websocket_tunnel_outlives_the_listener_idle_timeout(start):
    """The listener idle timeout bounds requests, not an upgraded tunnel."""
    ws = WebSocketEcho()
    try:
        ophan = start(
            f"""listeners {{ listener "http" {{ address = "127.0.0.1:${{HTTP}}"  timeouts {{ idle = "1s" }} }} }}
upstreams {{ upstream "ws" {{ static_servers = [{{ endpoint = "{ws.address}", protocol = "websocket" }}] }} }}
routes {{ path "/*" {{ backend = upstream("ws")  protocols = ["http1", "websocket"] }} }}"""
        )
        with open_tunnel(ophan.http) as sock:
            assert echo_after(sock, 2.5), "the tunnel was cut after the 1s listener idle timeout"
    finally:
        ws.close()


def test_websocket_needs_to_be_listed_in_protocols(start):
    """A route without protocols does not accept WebSocket: 426, and the upstream sees nothing."""
    ws = WebSocketEcho()
    try:
        ophan = start(
            f"""upstreams {{ upstream "ws" {{ static_servers = ["{ws.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("ws") }} }}"""
        )
        sock, head = handshake(ophan.http)
        sock.close()
        assert head.startswith(b"HTTP/1.1 426"), head
    finally:
        ws.close()


@pytest.mark.parametrize(("method", "connection"), [("GET", False), ("POST", True), ("POST", False)])
def test_websocket_is_detected_like_pingora_tunnels_it(start, method, connection):
    """Pingora tunnels any HTTP/1.1 request with `Upgrade: websocket`, with or without
    `Connection: Upgrade` and whatever its method: such a handshake is held to the route's
    protocols and to the Origin check, never let through as plain HTTP."""
    ws = WebSocketEcho()
    try:
        ophan = start(
            f"""upstreams {{ upstream "ws" {{ static_servers = ["{ws.address}"] }} }}
routes {{
    path "/ws" {{ backend = upstream("ws") }}
}}"""
        )
        sock, head = handshake(ophan.http, method=method, connection=connection)
        sock.close()
        assert head.startswith(b"HTTP/1.1 426"), head
    finally:
        ws.close()


@pytest.mark.parametrize(
    ("origin", "status"),
    [
        ("http://localhost", b"101"),
        ("https://evil.example", b"403"),
        ("https://app.example", b"101"),
    ],
)
def test_websocket_origin_is_checked(start, origin, status):
    """A browser handshake from another origin is forbidden unless the route's CORS allows it."""
    ws = WebSocketEcho()
    try:
        ophan = start(
            f"""upstreams {{ upstream "ws" {{ static_servers = ["{ws.address}"] }} }}
routes {{ path "/*" {{
    backend   = upstream("ws")
    protocols = ["http1", "websocket"]
    policies  {{ cors = "web" }}
}} }}
policy cors "web" {{ allow_origins = ["https://app.example"] }}"""
        )
        sock, head = handshake(ophan.http, origin)
        sock.close()
        assert head.startswith(b"HTTP/1.1 " + status), head
    finally:
        ws.close()
