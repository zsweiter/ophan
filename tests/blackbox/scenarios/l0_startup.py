"""Level 0: the binary validates configurations, starts, reports its probes and stops."""

import socket
import threading
import time

import pytest

from blackbox.harness import Setup, free_port
from blackbox.rawhttp import Request

pytestmark = pytest.mark.level(0)


def basic(upstream: str) -> Setup:
    return Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{upstream}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""
    )


def test_check_accepts_a_valid_config(config_check):
    """ophan -t accepts a valid configuration."""
    result = config_check(basic("127.0.0.1:9"))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "valid" in result.stdout


@pytest.mark.parametrize(
    ("gateway", "message"),
    [
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] } }
routes { path "/*" { backend = upstream("missing") } }""",
            "unknown upstream 'missing'",
            id="unknown upstream",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] }
routes { path "/*" { backend = upstream("api") } }""",
            "",
            id="syntax error",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] } }
routes { path "/*" { backend = upstream("api") rewrite { replace { "^/(a" = "/b" } } } }""",
            "rewrite",
            id="invalid rewrite",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] } }
routes { path "/u/:id" { backend = upstream("api") rewrite { path = "/x/{user}" } } }""",
            "{user}",
            id="unknown route parameter",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] circuit_breaker { max_ejection_percent = 200 } } }
routes { path "/*" { backend = upstream("api") } }""",
            "max_ejection_percent",
            id="invalid circuit breaker",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] } }
routes { path "/*" { hosts = ["localhost:8080"]  backend = upstream("api") } }""",
            "without the port",
            id="host with a port",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"] } }
routes { path "/*" { hosts = ["api.*"]  backend = upstream("api") } }""",
            "is not valid",
            id="invalid host wildcard",
        ),
        pytest.param(
            """upstreams { upstream "api" { static_servers = ["127.0.0.1:9"]  health_check = { path = "/" } } }
routes { path "/*" { backend = upstream("api") } }""",
            "'health_check' is a block",
            id="inline health_check",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"] mode = "jwks" }""",
            "'mode' is a block",
            id="auth mode assignment",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"] mode "jwks" { } }""",
            "needs algorithms",
            id="jwks without algorithms",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"] mode "static" { key = "a2V5" } }""",
            "needs alg",
            id="static without alg",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"] mode "jwks" { algorithms = ["RS265"] } }""",
            "RS265",
            id="unknown jwks algorithm",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"] allow_origins = ["*"] }""",
            "does not take 'allow_origins'",
            id="unknown auth key",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") outbound_headers { remove = ["X"] } } }""",
            "was replaced by headers",
            id="old outbound_headers block",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") rewrite { replace "/a" -> "/b" } } }""",
            'replace { "/a" = "/b" }',
            id="old replace arrow",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") headers { response_origin { append = { "X" = "1" } } } } }""",
            "append in response_egress",
            id="append in response_origin",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") headers { response_egress { add = { "X" = "1" } } } } }""",
            "'add' is now 'append'",
            id="add instead of append",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}")
headers { request_upstream { append = { "Content-Length" = "1" } } } } }""",
            "frames the message",
            id="framing header",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") headers { request_upstream { append = { "Host" = "a" } } } } }""",
            "single value",
            id="append on a single-value header",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}")
headers { response_egress { set = { "Set-Cookie" = "a=1" } } } } }""",
            "would drop every cookie",
            id="set on set-cookie",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"]
    mode "static" { key = file("/nonexistent/bb-key") alg = "HS256" } }""",
            "/nonexistent/bb-key",
            id="missing secret file",
        ),
        pytest.param(
            """routes { path "/*" { backend = static("${DIR}") } }
policy auth "a" { issuer = "https://i.test" audiences = ["api"] mode "static" { key = env("BB_KEY", hex) alg = "HS256" } }""",
            "unknown secret format 'hex'",
            id="unknown secret format",
        ),
    ],
)
def test_check_rejects_invalid_configs(config_check, gateway, message):
    """ophan -t rejects broken configurations with a clear message."""
    result = config_check(Setup(gateway))
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"accepted:\n{output}"
    assert message in output


def test_starts_and_answers_the_probes(upstream, start):
    """Probes and metrics on the admin listener."""
    ophan = start(basic(upstream("api").address))

    for probe in ["/livez", "/readyz", "/startupz"]:
        response = Request.get(probe).send(ophan.admin)
        assert response.status == 200, probe
        assert response.header("cache-control") == "no-store", probe

    assert "ophan_upstream_healthy" in ophan.metrics()
    assert Request.get("/health/ready").send(ophan.admin).status == 404, "old probe path"


def test_probe_command_asks_the_running_instance(upstream, start, probe):
    """ophan --probe exits 0 while the probe of the running instance answers 2xx."""
    ophan = start(basic(upstream("api").address))
    master = ophan.dir / "master.conf"

    for name in [None, "ready", "live", "startup"]:
        result = probe(master, name)
        assert result.returncode == 0, f"{name}: {result.stderr}"


@pytest.mark.parametrize(
    ("admin", "message"),
    [
        ('admin { listen = "127.0.0.1:${PORT}" }', "Connection refused"),
        ('admin { listen = "127.0.0.1:${PORT}"  health = false }', "health = false"),
        ("", "no admin listener"),
    ],
)
def test_probe_command_fails_without_a_probe(probe, tmp_path, admin, message):
    """Exit 1, with the reason on stderr, when there is nothing to ask."""
    master = tmp_path / "master.conf"
    master.write_text(f'master "probe" {{\n    {admin.replace("${PORT}", str(free_port()))}\n}}\n')

    result = probe(master)
    assert result.returncode == 1, result.stderr
    assert message in result.stderr


def test_probe_command_follows_the_prefix_over_a_unix_socket(probe, tmp_path):
    """The health prefix and a Unix socket admin listener; a 503 does not pass."""
    path = tmp_path / "admin.sock"
    master = tmp_path / "master.conf"
    master.write_text(f'master "probe" {{\n    admin {{ listen = "unix:{path}"  health = "/probes" }}\n}}\n')

    requests: list[bytes] = []
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        server.listen()
        server.settimeout(10)

        def answer(status: str) -> None:
            conn, _ = server.accept()
            with conn:
                requests.append(conn.recv(1024).split(b"\r\n")[0])
                conn.sendall(f"HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n".encode())

        for status, name, code in [("200 OK", "live", 0), ("503 Service Unavailable", None, 1)]:
            worker = threading.Thread(target=answer, args=(status,))
            worker.start()
            result = probe(master, name)
            worker.join()
            assert result.returncode == code, result.stderr

    assert requests == [b"GET /probes/livez HTTP/1.1", b"GET /probes/readyz HTTP/1.1"]
    assert "503" in result.stderr


def test_busy_port_fails_the_start(spawn):
    """A listener port already in use stops the start."""
    port = free_port()
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", port))
        taken.listen()

        ophan = spawn(basic("127.0.0.1:9"), http_port=port)
        ready_while_unbound = False
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            code = ophan.exited()
            if code is not None:
                assert code != 0, "exited with success although the port was taken"
                assert not ready_while_unbound, "/readyz answered 200 while the listener port was not bound"
                return
            try:
                ready_while_unbound |= Request.get("/readyz").send(ophan.admin).status == 200
            except (OSError, EOFError):
                pass
            time.sleep(0.25)
        pytest.fail(f"still running after 40s with its port taken (ready: {ready_while_unbound})")


def unix_listener(path: str) -> Setup:
    return Setup(
        f"""listeners {{
    listener "http" {{ address = "127.0.0.1:${{HTTP}}" }}
    listener "uds" {{
        address = "unix:{path}"
        trusted_proxies {{ real_ip_header = "X-Forwarded-For" }}
    }}
}}
routes {{ path "/*" {{ backend = static("${{DIR}}") }} }}"""
    )


def test_busy_unix_socket_fails_the_start(spawn, tmp_path):
    """A Unix socket another process listens on is not taken over."""
    path = tmp_path / "busy.sock"
    with socket.socket(socket.AF_UNIX) as taken:
        taken.bind(str(path))
        taken.listen()

        ophan = spawn(unix_listener(str(path)))
        assert ophan.process.wait(15) != 0
        assert "another process is listening" in ophan.stderr()

        taken.settimeout(1)
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            taken.accept()[0].close()


def test_stale_unix_socket_is_replaced(spawn, tmp_path):
    """A socket file nobody listens on, left by a stopped process, does not stop the start."""
    path = tmp_path / "stale.sock"
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(str(path))
    assert path.exists()

    ophan = spawn(unix_listener(str(path))).wait_ready()
    assert path.stat().st_mode & 0o777 == 0o600, "without permissions the socket is owner only"
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(path))
    assert ophan.stop() == 0


def test_sigterm_stops_cleanly(upstream, start):
    """SIGTERM ends the process with exit code 0."""
    ophan = start(basic(upstream("api").address))
    assert ophan.stop() == 0, ophan.stderr_tail(10)
