"""Level 5: operation. Reload with SIGHUP and file watching, drain on SIGTERM, zero-downtime
upgrade, access log, metrics and OTLP traces."""

import json
import signal
import threading
import time

import pytest

from blackbox.harness import Setup, free_port
from blackbox.mock import Collector, attributes
from blackbox.rawhttp import Conn, Request

pytestmark = pytest.mark.level(5)


def routes(api, *paths: str) -> str:
    body = "\n".join(f'    path "{p}" {{ backend = upstream("api") }}' for p in paths)
    return f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
{body}
}}"""


def wait_until(condition, timeout: float, message: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.1)
    raise AssertionError(message)


def status(port: int, path: str) -> int:
    try:
        return Request.get(path).send(port).status
    except (OSError, EOFError):
        return 0


def test_sighup_applies_new_routes(upstream, start):
    """SIGHUP swaps the routes in place: the new route answers, the removed one is 404, same process."""
    api = upstream("api")
    ophan = start(routes(api, "/old/*"))
    assert status(ophan.http, "/old/x") == 200
    assert status(ophan.http, "/new/x") == 404

    ophan.rewrite(routes(api, "/new/*"))
    ophan.signal(signal.SIGHUP)
    wait_until(lambda: status(ophan.http, "/new/x") == 200, 5, "the new route was not applied")
    assert status(ophan.http, "/old/x") == 404
    assert ophan.exited() is None
    assert ophan.pid() == ophan.process.pid, "a route change handed over to a new process"
    assert ophan.metric('ophan_config_reloads_total{outcome="swapped"}') == 1.0


def test_broken_reload_keeps_the_running_config(upstream, start):
    """An invalid file on SIGHUP is logged and the running configuration keeps serving."""
    api = upstream("api")
    ophan = start(routes(api, "/v1/*"))

    ophan.rewrite(routes(api, "/v1/*") + "\nroutes { path ")
    ophan.signal(signal.SIGHUP)
    wait_until(lambda: "bb.conf" in ophan.stderr(), 5, "the invalid file was not reported")
    for _ in range(5):
        assert status(ophan.http, "/v1/x") == 200
    assert ophan.exited() is None
    assert Request.get("/readyz").send(ophan.admin).status == 200

    ophan.rewrite(routes(api, "/v2/*"))
    ophan.signal(signal.SIGHUP)
    wait_until(lambda: status(ophan.http, "/v2/x") == 200, 5, "a valid file after a broken one was not applied")


def test_reload_does_not_cut_in_flight_requests(upstream, start):
    """A request in flight during a reload finishes with its upstream answer."""
    api = upstream("api")
    api.slow(1.5)
    ophan = start(routes(api, "/*"))

    result: list[int] = []
    request = threading.Thread(target=lambda: result.append(status(ophan.http, "/slow")))
    request.start()
    time.sleep(0.3)
    ophan.rewrite(routes(api, "/*", "/extra/*"))
    ophan.signal(signal.SIGHUP)
    request.join()
    assert result == [200]


def test_reload_keeps_rate_limit_counters(upstream, start):
    """An unchanged limiter policy keeps its counters across a reload."""
    api = upstream("api")
    gateway = f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api")  policies {{ limiter = "two" }} }} {{EXTRA}} }}
policy limiter "two" {{ rate = "2/m" }}"""
    ophan = start(gateway.replace("{EXTRA}", ""))
    assert [status(ophan.http, "/a") for _ in range(2)] == [200, 200]

    ophan.rewrite(gateway.replace("{EXTRA}", 'path "/other/*" { backend = upstream("api") }'))
    ophan.signal(signal.SIGHUP)
    wait_until(lambda: ophan.metric('ophan_config_reloads_total{outcome="swapped"}') == 1.0, 5, "no reload")
    assert status(ophan.http, "/a") == 429, "the reload reset the quota"


def test_file_watch_applies_changes(upstream, start):
    """reload { watch } picks up a changed file without a signal; an invalid file is ignored."""
    api = upstream("api")
    ophan = start(Setup(routes(api, "/a/*"), master='reload { watch = "1s" }'))

    ophan.rewrite(routes(api, "/b/*"))
    wait_until(lambda: status(ophan.http, "/b/x") == 200, 6, "the watcher did not apply the change")

    ophan.rewrite("routes {")
    time.sleep(2.5)
    assert status(ophan.http, "/b/x") == 200, "an invalid file replaced the running configuration"
    assert ophan.exited() is None


def test_listener_change_hands_over_to_a_new_process(upstream, start):
    """A new listener cannot be applied in place: SIGHUP hands over to a new process that serves both."""
    api = upstream("api")
    ophan = start(routes(api, "/*"))
    second = free_port()

    ophan.rewrite(
        f"""listeners {{
    listener "http" {{ address = "127.0.0.1:${{HTTP}}" }}
    listener "second" {{ address = "127.0.0.1:{second}" }}
}}
{routes(api, "/*")}"""
    )
    ophan.signal(signal.SIGHUP)
    wait_until(lambda: status(second, "/x") == 200, 15, "the new listener never answered")
    assert status(ophan.http, "/x") == 200
    wait_until(lambda: ophan.exited() is not None, 15, "the old process did not exit")
    assert ophan.pid() != ophan.process.pid


def test_upgrade_does_not_drop_requests(upstream, start):
    """SIGUSR2 hands the listeners to a new process while a client keeps sending requests."""
    api = upstream("api")
    ophan = start(routes(api, "/*"))
    old_pid = ophan.process.pid

    results: list[int] = []
    stop = threading.Event()

    def client() -> None:
        while not stop.is_set():
            results.append(status(ophan.http, "/x"))

    clients = [threading.Thread(target=client) for _ in range(4)]
    for thread in clients:
        thread.start()
    time.sleep(0.5)
    ophan.signal(signal.SIGUSR2)
    wait_until(lambda: ophan.pid() not in (None, old_pid), 15, "no new process took over")
    wait_until(lambda: ophan.exited() is not None, 15, "the old process did not exit")
    time.sleep(0.5)
    stop.set()
    for thread in clients:
        thread.join()

    failed = [s for s in results if s != 200]
    assert len(results) > 50
    assert not failed, f"{len(failed)} of {len(results)} requests failed during the upgrade: {set(failed)}"
    assert ophan.process.returncode == 0
    assert status(ophan.http, "/after") == 200


def test_sigterm_drains_in_flight_requests(upstream, start):
    """SIGTERM: a request in flight finishes, new connections are refused, exit code 0."""
    api = upstream("api")
    api.slow(1.5)
    ophan = start(routes(api, "/*"))

    result: list[int] = []
    request = threading.Thread(target=lambda: result.append(status(ophan.http, "/slow")))
    request.start()
    time.sleep(0.3)
    ophan.signal(signal.SIGTERM)
    time.sleep(0.3)
    assert status(ophan.http, "/new") == 0, "a new connection was served after SIGTERM"
    request.join()
    assert result == [200], "the request in flight was cut"
    assert ophan.process.wait(15) == 0


def test_drain_delay_reports_not_ready_and_closes_keep_alive(upstream, start, probe):
    """During drain_delay /readyz is 503 and responses carry Connection: close, but traffic is still served."""
    api = upstream("api")
    ophan = start(Setup(routes(api, "/*"), master='shutdown { drain_delay = "3s"  timeout = "1s" }'))

    with Conn.open(ophan.http) as conn:
        assert conn.send(Request.get("/a").keep_alive()).status == 200
        ophan.signal(signal.SIGTERM)
        time.sleep(0.3)
        assert Request.get("/readyz").send(ophan.admin).status == 503
        assert Request.get("/livez").send(ophan.admin).status == 200
        assert probe(ophan.dir / "master.conf").returncode == 1, "ophan --probe passed while draining"
        assert probe(ophan.dir / "master.conf", "live").returncode == 0
        response = conn.send(Request.get("/b").keep_alive())
        assert response.status == 200
        assert (response.header("connection") or "").lower() == "close"
    assert status(ophan.http, "/c") == 200, "a new connection during drain_delay"
    assert ophan.process.wait(15) == 0


def test_json_access_log(upstream, start):
    """One JSON object per request with the documented fields; the query string is not logged."""
    api = upstream("api")
    setup = Setup(
        routes(api, "/api/*"),
        master="""logging {
        format = "json"
        output = "stderr"
        level  = "warn"
        access_log { output = "${DIR}/access.log" }
    }""",
    )
    ophan = start(setup)
    response = Request.get("/api/items?token=secret").header("X-Request-Id", "log-check-1").send(ophan.http)
    Request.get("/missing").send(ophan.http)

    lines = [json.loads(line) for line in ophan.access_log().splitlines() if line.strip()]
    entry = next(e for e in lines if e.get("request_id") == response.header("x-request-id"))
    assert entry["client_request_id"] == "log-check-1", "the untrusted client's id is kept beside ours"
    assert entry["method"] == "GET"
    assert entry["path"] == "/api/items"
    assert entry["route"] == "/api/*"
    assert entry["upstream"] == "api"
    assert entry["backend"] == api.address
    assert entry["status"] == 200
    assert entry["gateway"] == "bb"
    assert entry["client"] == "127.0.0.1"
    assert entry["bytes_sent"] > 0
    assert isinstance(entry["duration_ms"], (int, float))
    assert "secret" not in json.dumps(lines), "the query string reached the access log"

    missing = next(e for e in lines if e["path"] == "/missing")
    assert missing["status"] == 404
    assert "route" not in missing


def test_metrics_count_requests(upstream, start):
    """Requests, upstream requests and failures are counted with their labels."""
    api = upstream("api")
    ophan = start(
        f"""upstreams {{
    upstream "api" {{ static_servers = ["{api.address}"] }}
    upstream "dead" {{ static_servers = ["127.0.0.1:{free_port()}"] }}
}}
routes {{
    path "/api/*" {{ backend = upstream("api") }}
    path "/dead/*" {{ backend = upstream("dead") }}
}}"""
    )
    for _ in range(3):
        Request.get("/api/x").send(ophan.http)
    Request.post("/api/x", "b").send(ophan.http)
    Request.get("/dead/x").send(ophan.http)
    Request.get("/nowhere").send(ophan.http)

    metric = ophan.metric
    assert metric('ophan_requests_total{gateway="bb",method="GET",route="/api/*",status="200"}') == 3
    assert metric('ophan_requests_total{gateway="bb",method="POST",route="/api/*",status="200"}') == 1
    assert metric('ophan_requests_total{gateway="bb",method="GET",route="/dead/*",status="502"}') == 1
    assert metric('ophan_requests_total{gateway="bb",method="GET",route="",status="404"}') == 1
    assert metric(f'ophan_upstream_requests_total{{gateway="bb",upstream="api",backend="{api.address}"}}') == 4
    assert metric('ophan_upstream_failures_total{gateway="bb",upstream="dead"') >= 1
    assert metric('ophan_request_duration_seconds_count{gateway="bb",route="/api/*"}') == 4
    assert Request("POST", "/metrics").send(ophan.admin).status == 405


TRACING = """tracing {{
        propagate = ["w3c"]
        otlp {{ endpoint = "{endpoint}"  sample = {sample} }}
    }}"""


@pytest.fixture
def collector():
    server = Collector()
    yield server
    server.stop()


def test_otlp_spans(upstream, start, collector):
    """One SERVER and one CLIENT span per request; the upstream sees the CLIENT span as parent."""
    api = upstream("api")
    ophan = start(Setup(routes(api, "/api/*"), master=TRACING.format(endpoint=collector.endpoint, sample=1)))

    response = Request.get("/api/items").header("X-Request-Id", "trace-1").send(ophan.http)
    spans = collector.wait_for(2)
    server = next(s for s in spans if s["kind"] in (2, "SPAN_KIND_SERVER"))
    client = next(s for s in spans if s["kind"] in (3, "SPAN_KIND_CLIENT"))

    assert server["name"] == "GET /api/*"
    assert client["parentSpanId"] == server["spanId"]
    assert client["traceId"] == server["traceId"]
    tags = attributes(server)
    assert tags["http.route"] == "/api/*"
    assert tags["ophan.request_id"] == response.header("x-request-id") != "trace-1"
    assert int(tags["http.response.status_code"]) == 200
    assert server["resource"]["service.name"]["stringValue"] == "ophan"

    _, trace_id, parent, flags = api.last().header("traceparent").split("-")
    assert trace_id == server["traceId"].lower()
    assert parent == client["spanId"].lower(), "the upstream parent is not the CLIENT span"
    assert flags == "01"


def test_otlp_follows_the_caller_trace(upstream, start, collector):
    """An incoming sampled traceparent keeps its trace id; an unsampled one exports nothing."""
    api = upstream("api")
    ophan = start(Setup(routes(api, "/*"), master=TRACING.format(endpoint=collector.endpoint, sample=0)))

    Request.get("/unsampled").header("traceparent", "00-11111111111111111111111111111111-2222222222222222-00").send(ophan.http)
    Request.get("/started-here").send(ophan.http)
    assert api.last().header("traceparent").endswith("-00"), "sample = 0 marked a trace as sampled"

    Request.get("/sampled").header("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01").send(ophan.http)
    spans = collector.wait_for(2)
    time.sleep(2.5)
    spans = collector.spans()
    assert spans, "the sampled trace was not exported"
    assert {s["traceId"].lower() for s in spans} == {"0af7651916cd43dd8448eb211c80319c"}
    server = next(s for s in spans if s["kind"] in (2, "SPAN_KIND_SERVER"))
    assert server["parentSpanId"].lower() == "b7ad6b7169203331"


def test_collector_down_does_not_affect_requests(upstream, start):
    """With the collector unreachable, requests are served at full speed and the failures are counted."""
    api = upstream("api")
    endpoint = f"http://127.0.0.1:{free_port()}"
    ophan = start(Setup(routes(api, "/*"), master=TRACING.format(endpoint=endpoint, sample=1)))

    started = time.monotonic()
    assert all(status(ophan.http, f"/{i}") == 200 for i in range(20))
    assert time.monotonic() - started < 3
    wait_until(
        lambda: (ophan.metric('ophan_trace_spans_total{outcome="failed"}') or 0) > 0,
        8,
        "failed exports were not counted",
    )
