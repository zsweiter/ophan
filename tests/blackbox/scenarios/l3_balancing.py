"""Level 3: traffic is spread as configured and failing servers stop receiving it."""

import threading
import time
from collections import Counter

import pytest

from blackbox.harness import Setup, free_port
from blackbox.rawhttp import Request

pytestmark = pytest.mark.level(3)


def pool(servers: str, extra: str = "") -> Setup:
    return Setup(
        f"""upstreams {{ upstream "pool" {{ static_servers = [{servers}] {extra} }} }}
routes {{ path "/*" {{ backend = upstream("pool") }} }}"""
    )


def quoted(*upstreams) -> str:
    return ", ".join(f'"{u.address}"' for u in upstreams)


def spread(port: int, n: int) -> Counter:
    """Sends `n` GETs and counts the answers per server name."""
    counts: Counter = Counter()
    for i in range(n):
        response = Request.get(f"/s/{i}").send(port)
        counts[response.json()["server"] if response.status == 200 else f"status {response.status}"] += 1
    return counts


def ejected_metric(server) -> str:
    return f'ophan_upstream_ejected{{gateway="bb",upstream="pool",backend="{server.address}"}}'


def test_round_robin_spreads_evenly(upstream, start):
    """Two servers get the same share."""
    a, b = upstream("a"), upstream("b")
    ophan = start(pool(quoted(a, b)))

    counts = spread(ophan.http, 40)
    assert counts == {"a": 20, "b": 20}


def test_weights_are_followed(upstream, start):
    """Weights 3 and 1 split the traffic 3 to 1."""
    a, b = upstream("a"), upstream("b")
    servers = f'"{a.address}", {{ endpoint = "{b.address}", weight = 3 }}'
    ophan = start(pool(servers, 'load_balance = "weighted_round_robin"'))

    assert spread(ophan.http, 40) == {"a": 10, "b": 30}


def test_connect_errors_are_retried_for_get(upstream, start):
    """A dead server is retried for GET, not for POST."""
    alive = upstream("alive")
    ophan = start(pool(f'"127.0.0.1:{free_port()}", "{alive.address}"'))

    assert spread(ophan.http, 10) == {"alive": 10}

    statuses = [Request.post("/p", "x").send(ophan.http).status for _ in range(10)]
    assert 502 in statuses, "no POST failed: POSTs must not be retried on another server"


def test_health_checks_remove_and_restore(upstream, start):
    """A failing health check takes a server out and back."""
    a, b = upstream("a"), upstream("b")
    check = 'health_check { path = "/__health" interval = 1s timeout = 500ms healthy_threshold = 1 unhealthy_threshold = 1 }'
    ophan = start(pool(quoted(a, b), check))

    b.status(503)
    time.sleep(2.5)
    b.clear()
    counts = spread(ophan.http, 10)
    assert counts == {"a": 10}, "with b failing its health check"
    assert ophan.metric(f'ophan_upstream_healthy{{gateway="bb",upstream="pool",backend="{b.address}"}}') == 0.0

    b.echo()
    time.sleep(2.5)
    counts = spread(ophan.http, 10)
    assert counts["b"] >= 4, f"b did not come back: {counts}"


def test_circuit_breaker_ejects_and_restores(upstream, start):
    """Consecutive 503s eject a server for ejection_time."""
    a, b = upstream("a"), upstream("b")
    ophan = start(pool(quoted(a, b), 'circuit_breaker { consecutive_failures = 3  ejection_time = "2s" }'))

    b.status(503)
    counts = spread(ophan.http, 30)
    failures = counts["status 503"]
    assert 3 <= failures <= 4, f"only the failures before the ejection reach the client: {counts}"
    assert counts["a"] + failures == 30, counts

    assert ophan.metric(ejected_metric(b)) == 1.0
    assert "ejected for 2s after 3 consecutive failures" in ophan.stderr(), "no warning logged"

    b.echo()
    time.sleep(2.3)
    counts = spread(ophan.http, 10)
    assert counts["b"] >= 4, f"b did not return after the ejection: {counts}"
    assert ophan.metric(ejected_metric(b)) == 0.0


def test_ejection_percent_keeps_servers(upstream, start):
    """max_ejection_percent keeps one of two servers in service."""
    a, b = upstream("a"), upstream("b")
    breaker = 'circuit_breaker { consecutive_failures = 2  ejection_time = "30s"  max_ejection_percent = 50 }'
    ophan = start(pool(quoted(a, b), breaker))

    a.status(503)
    b.status(503)
    spread(ophan.http, 20)

    total = (ophan.metric(ejected_metric(a)) or 0) + (ophan.metric(ejected_metric(b)) or 0)
    assert total == 1.0, "servers ejected at once with 50% of 2"


def test_max_requests_sheds_load(upstream, start):
    """Over max_requests in flight: immediate 503 without error logs."""
    slow = upstream("slow")
    slow.slow(1.5)
    ophan = start(pool(quoted(slow), "circuit_breaker { max_requests = 1 }"))

    first: list[int] = []
    thread = threading.Thread(target=lambda: first.append(Request.get("/first").send(ophan.http).status))
    thread.start()
    time.sleep(0.3)

    started = time.monotonic()
    shed = Request.get("/second").send(ophan.http)
    waited = time.monotonic() - started
    assert shed.status == 503
    assert waited < 0.5, f"the shed request waited {waited:.2f}s"

    thread.join()
    assert first == [200]
    assert Request.get("/third").send(ophan.http).status == 200, "after the first request ended"

    assert "UpstreamAtCapacity" in ophan.access_log(), "no reason in the access log"
    assert "ERROR" not in ophan.stderr(), "shed requests logged as errors"


def behind_proxy(servers: str, extra: str) -> Setup:
    return Setup(
        f"""listeners {{
    listener "http" {{
        address = "127.0.0.1:${{HTTP}}"
        trusted_proxies {{ allowed_ips = ["127.0.0.1/32"]  real_ip_header = "X-Real-IP" }}
    }}
}}
upstreams {{ upstream "pool" {{ static_servers = [{servers}] {extra} }} }}
routes {{ path "/*" {{ backend = upstream("pool") }} }}"""
    )


def test_ip_hash_keeps_clients_on_one_server(upstream, start):
    """ip_hash: each client IP always reaches the same server, and the clients are spread."""
    a, b, c = upstream("a"), upstream("b"), upstream("c")
    ophan = start(behind_proxy(quoted(a, b, c), 'load_balance = "ip_hash"'))

    chosen = {}
    for client in range(30):
        ip = f"198.51.100.{client + 1}"
        servers = {Request.get("/").header("X-Real-IP", ip).send(ophan.http).json()["server"] for _ in range(4)}
        assert len(servers) == 1, f"{ip} reached {servers}"
        chosen[ip] = servers.pop()
    assert len(set(chosen.values())) >= 2, f"30 clients all on {set(chosen.values())}"


def test_least_connections_avoids_the_busy_server(upstream, start):
    """least_connections: while one server holds a slow request, new ones go to the other."""
    slow, fast = upstream("slow"), upstream("fast")
    ophan = start(pool(quoted(slow, fast), 'load_balance = "least_connections"'))

    slow.slow(2)
    fast.slow(2)
    held = threading.Thread(target=lambda: Request.get("/hold").send(ophan.http))
    held.start()
    time.sleep(0.4)
    busy = "slow" if slow.count() else "fast"
    (slow if busy == "fast" else fast).echo()

    counts = spread(ophan.http, 6)
    held.join()
    assert busy not in counts, f"requests went to the busy server: {counts}"


def test_all_servers_down_is_502(start):
    """Every server unreachable: 502 for every request, no hang."""
    ophan = start(pool(f'"127.0.0.1:{free_port()}", "127.0.0.1:{free_port()}"'))
    started = time.monotonic()
    assert spread(ophan.http, 6) == {"status 502": 6}
    assert time.monotonic() - started < 10


def test_discovery_without_servers_is_503(start):
    """A name that resolves to no server yet is a temporary 503, not an internal error."""
    ophan = start(
        """upstreams { upstream "api" {
    discovery { driver = "dns" dns = "ophan-blackbox.invalid:8080" refresh_interval = "1s" }
} }
routes { path "/*" { backend = upstream("api") } }"""
    )
    assert Request.get("/").send(ophan.http).status == 503


def test_restarted_server_receives_traffic_again(upstream, start):
    """A server that goes away and comes back on the same address is used again."""
    a, b = upstream("a"), upstream("b")
    ophan = start(pool(quoted(a, b)))
    assert spread(ophan.http, 4) == {"a": 2, "b": 2}

    b.stop()
    counts = spread(ophan.http, 10)
    assert counts["a"] >= 8, f"with b stopped: {counts}"

    b.restart()
    time.sleep(0.2)
    counts = spread(ophan.http, 10)
    assert counts["b"] >= 3, f"b did not come back: {counts}"


def test_flapping_server_is_not_trusted(upstream, start):
    """A server that alternates between healthy and failing stays out while it flaps."""
    a, b = upstream("a"), upstream("b")
    check = 'health_check { path = "/__health" interval = 1s timeout = 500ms healthy_threshold = 3 unhealthy_threshold = 1 }'
    ophan = start(pool(quoted(a, b), check))

    for _ in range(3):
        b.status(503)
        time.sleep(1.3)
        b.echo()
        time.sleep(1.3)
    b.status(503)
    time.sleep(1.3)
    counts = spread(ophan.http, 10)
    assert counts == {"a": 10}, f"a flapping server received traffic: {counts}"
