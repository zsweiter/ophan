"""Level 4: rate limiting, CORS and security headers."""

import pytest

from blackbox.harness import Setup
from blackbox.mock import Reply
from blackbox.rawhttp import Request

pytestmark = pytest.mark.level(4)


def with_policies(api, route_policies: str, policies: str = "") -> Setup:
    return Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/api/*" {{ backend = upstream("api")  policies {{ {route_policies} }} }}
    path "/open/*" {{ backend = upstream("api") }}
}}
{policies}"""
    )


def statuses(port: int, n: int, path: str = "/api/x", headers: dict[str, str] | None = None) -> list[int]:
    result = []
    for _ in range(n):
        request = Request.get(path)
        for name, value in (headers or {}).items():
            request.header(name, value)
        result.append(request.send(port).status)
    return result


def test_rate_limit_rejects_over_the_rate(upstream, start):
    """Over the rate: 429 with Retry-After, and the upstream only sees the allowed requests."""
    api = upstream("api")
    ophan = start(with_policies(api, 'limiter = "five"', 'policy limiter "five" { rate = "5/m" }'))

    first = Request.get("/api/x").send(ophan.http)
    assert first.status == 200
    assert first.header("x-ratelimit-limit") == "5"
    assert first.header("x-ratelimit-remaining") == "4"

    results = statuses(ophan.http, 6)
    assert results == [200] * 4 + [429, 429], results
    assert api.count() == 5

    rejected = Request.get("/api/x").send(ophan.http)
    assert rejected.status == 429
    assert rejected.header("retry-after") and int(rejected.header("retry-after")) > 0
    assert rejected.header("x-ratelimit-remaining") == "0"
    assert ophan.metric('ophan_policy_rejections_total{gateway="bb",policy="rate_limit"}') >= 3


def test_rate_limit_only_on_its_routes(upstream, start):
    """Routes without the policy and excluded paths are not limited."""
    api = upstream("api")
    policy = 'policy limiter "one" { rate = "1/m"  exclude_paths = ["/api/health"] }'
    ophan = start(with_policies(api, 'limiter = "one"', policy))

    assert statuses(ophan.http, 3) == [200, 429, 429]
    assert statuses(ophan.http, 5, "/open/x") == [200] * 5
    assert statuses(ophan.http, 5, "/api/health") == [200] * 5


def test_rate_limit_per_header_identifier(upstream, start):
    """identifier = header: each API key has its own quota; without the header, a shared one."""
    api = upstream("api")
    policy = 'policy limiter "keys" { rate = "2/m"  identifier = "header:X-Api-Key" }'
    ophan = start(with_policies(api, 'limiter = "keys"', policy))

    assert statuses(ophan.http, 3, headers={"X-Api-Key": "alpha"}) == [200, 200, 429]
    assert statuses(ophan.http, 3, headers={"X-Api-Key": "beta"}) == [200, 200, 429]


def test_rate_limit_ignores_spoofed_client_ips(upstream, start):
    """identifier = ip without trusted proxies: X-Forwarded-For does not buy a new quota."""
    api = upstream("api")
    ophan = start(with_policies(api, 'limiter = "ip"', 'policy limiter "ip" { rate = "2/m" }'))

    results = [
        Request.get("/api/x")
        .header("X-Forwarded-For", f"203.0.113.{i}")
        .header("X-Real-IP", f"203.0.113.{i}")
        .send(ophan.http)
        .status
        for i in range(5)
    ]
    assert results.count(200) == 2, results


CORS = """policy cors "web" {
    allow_origins     = ["https://app.example"]
    allow_methods     = ["GET", "POST"]
    allow_headers     = ["Authorization", "Content-Type"]
    expose_headers    = ["X-Request-Id"]
    allow_credentials = true
    max_age           = "2h"
}"""


def test_cors_preflight_from_an_allowed_origin(upstream, start):
    """An allowed preflight is answered by the gateway with 204 and never reaches the upstream."""
    api = upstream("api")
    ophan = start(with_policies(api, 'cors = "web"', CORS))

    response = (
        Request("OPTIONS", "/api/items")
        .header("Origin", "https://app.example")
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Headers", "content-type")
        .send(ophan.http)
    )
    assert response.status == 204
    assert response.header("access-control-allow-origin") == "https://app.example"
    assert response.header("access-control-allow-credentials") == "true"
    assert "POST" in response.header("access-control-allow-methods")
    assert "Content-Type" in response.header("access-control-allow-headers")
    assert response.header("access-control-max-age") == "7200"
    assert "origin" in (response.header("vary") or "").lower()
    assert api.count() == 0


def test_cors_simple_request(upstream, start):
    """A request from an allowed origin gets the CORS headers on the upstream answer."""
    api = upstream("api")
    ophan = start(with_policies(api, 'cors = "web"', CORS))

    response = Request.get("/api/items").header("Origin", "https://app.example").send(ophan.http)
    assert response.status == 200
    assert response.header("access-control-allow-origin") == "https://app.example"
    assert response.header("access-control-expose-headers") == "X-Request-Id"


@pytest.mark.parametrize(
    "origin",
    ["https://evil.example", "https://app.example.evil.example", "http://app.example", "null", "https://APP.example.", ""],
    ids=["other origin", "suffix", "other scheme", "null", "case and dot", "empty"],
)
def test_cors_other_origins_get_no_grant(upstream, start, origin):
    """Origins outside the list never get Access-Control-Allow-Origin or credentials."""
    api = upstream("api")
    ophan = start(with_policies(api, 'cors = "web"', CORS))

    preflight = Request("OPTIONS", "/api/items").header("Origin", origin).header("Access-Control-Request-Method", "POST")
    for request in [preflight, Request.get("/api/items").header("Origin", origin)]:
        response = request.send(ophan.http)
        assert response.header("access-control-allow-origin") is None, f"{request.method}: granted to {origin!r}"
        assert response.header("access-control-allow-credentials") is None


HTML = "text/html; charset=utf-8"


def helmet_headers(response) -> dict[str, str]:
    names = [
        "x-content-type-options",
        "cross-origin-resource-policy",
        "x-frame-options",
        "referrer-policy",
        "cross-origin-embedder-policy",
    ]
    return {name: response.header(name) for name in names if response.header(name) is not None}


def test_helmet_default_profile(upstream, start):
    """Without a helmet policy every response gets nosniff and CORP; browser headers only on documents."""
    api = upstream("api")
    ophan = start(with_policies(api, ""))

    json_response = Request.get("/api/x").send(ophan.http)
    assert helmet_headers(json_response) == {
        "x-content-type-options": "nosniff",
        "cross-origin-resource-policy": "same-origin",
    }

    api.reply(Reply(200, b"<h1>hi</h1>", [("Content-Type", HTML)]))
    page = Request.get("/api/page").send(ophan.http)
    assert page.header("x-frame-options") == "SAMEORIGIN"
    assert page.header("referrer-policy") == "strict-origin-when-cross-origin"
    assert page.header("origin-agent-cluster") == "?1"
    assert page.header("cross-origin-embedder-policy") is None


def test_helmet_keeps_upstream_headers(upstream, start):
    """A header the upstream already set is not overwritten."""
    api = upstream("api")
    api.reply(Reply(200, b"<p>", [("Content-Type", HTML), ("X-Frame-Options", "ALLOW-FROM https://a.example")]))
    ophan = start(with_policies(api, ""))
    assert Request.get("/api/x").send(ophan.http).header("x-frame-options") == "ALLOW-FROM https://a.example"


def test_helmet_named_profiles_and_off(upstream, start):
    """api + strict adds no-referrer; helmet = off keeps only nosniff."""
    api = upstream("api")
    setup = Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/strict/*" {{ backend = upstream("api")  policies {{ helmet = "api-strict" }} }}
    path "/off/*" {{ backend = upstream("api")  policies {{ helmet = off }} }}
}}
policy helmet "api-strict" {{ target = "api"  level = "strict" }}"""
    )
    ophan = start(setup)

    api.reply(Reply(200, b"{}", [("Content-Type", "application/json")]))
    strict = helmet_headers(Request.get("/strict/x").send(ophan.http))
    assert strict["referrer-policy"] == "no-referrer"
    assert strict["cross-origin-resource-policy"] == "same-origin"
    assert helmet_headers(Request.get("/off/x").send(ophan.http)) == {"x-content-type-options": "nosniff"}
