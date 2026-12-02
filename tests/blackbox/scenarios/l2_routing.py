"""Level 2: requests reach the right backend with the path the configuration says, and paths
built to escape a route do not."""

import pytest

from blackbox.harness import Setup
from blackbox.mock import Reply
from blackbox.rawhttp import Request, exchange_raw, first_status

pytestmark = pytest.mark.level(2)


def raw_get(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()


def test_unknown_paths_are_404(upstream, start):
    """No route: 404 and the upstream sees nothing."""
    api = upstream("api")
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/api/*" {{ backend = upstream("api") }} }}"""
    )

    for path in ["/", "/apix", "/other/api"]:
        assert Request.get(path).send(ophan.http).status == 404, path
    assert api.count() == 0


def test_other_methods_are_405_with_allow(upstream, start):
    """A routed path with another method: 405 and Allow."""
    api = upstream("api")
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/orders" {{ methods = ["GET"]  backend = upstream("api") }}
    path "/orders" {{ methods = ["POST", "PUT"]  backend = upstream("api") }}
}}"""
    )

    assert Request.get("/orders").send(ophan.http).status == 200
    assert Request.post("/orders", "{}").send(ophan.http).status == 200

    response = Request("DELETE", "/orders").send(ophan.http)
    assert response.status == 405
    assert response.header("allow") == "GET, POST, PUT"
    assert api.count() == 2


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("shop.example", "shop"),
        ("SHOP.EXAMPLE:8080", "shop"),
        ("eu.shop.example", "shop"),
        ("blog.example.", "blog"),
        ("unknown.example", "fallback"),
        ("10.0.0.7:8080", "fallback"),
        ("localhost", "fallback"),
    ],
)
def test_hosts_select_the_route(upstream, start, host, expected):
    """The Host header selects between routes."""
    shop, blog, fallback = upstream("shop"), upstream("blog"), upstream("fallback")
    ophan = start(
        f"""upstreams {{
    upstream "shop" {{ static_servers = ["{shop.address}"] }}
    upstream "blog" {{ static_servers = ["{blog.address}"] }}
    upstream "fallback" {{ static_servers = ["{fallback.address}"] }}
}}
routes {{
    path "/*" {{ hosts = ["shop.example", "*.shop.example"]  backend = upstream("shop") }}
    path "/*" {{ hosts = ["blog.example"]  backend = upstream("blog") }}
    path "/*" {{ hosts = ["*"]  backend = upstream("fallback") }}
}}"""
    )

    response = Request.get("/").host(host).send(ophan.http)
    assert response.status == 200
    assert response.json()["server"] == expected


def test_most_specific_path_wins(upstream, start):
    """Static, parameter and wildcard routes on the same prefix."""
    me, user, files = upstream("me"), upstream("user"), upstream("files")
    ophan = start(
        f"""upstreams {{
    upstream "me" {{ static_servers = ["{me.address}"] }}
    upstream "user" {{ static_servers = ["{user.address}"] }}
    upstream "files" {{ static_servers = ["{files.address}"] }}
}}
routes {{
    path "/users/me" {{ backend = upstream("me") }}
    path "/users/:id" {{ backend = upstream("user") }}
    path "/users/*" {{ backend = upstream("files") }}
}}"""
    )

    for path, expected in [("/users/me", "me"), ("/users/42", "user"), ("/users/42/avatar.png", "files"), ("/users", "files")]:
        response = Request.get(path).send(ophan.http)
        assert response.status == 200, path
        assert response.json()["server"] == expected, path


def test_route_parameters_in_path_and_headers(upstream, start):
    """rewrite { path } and request_upstream headers with {id} and {*}."""
    accounts = upstream("accounts")
    ophan = start(
        f"""upstreams {{ upstream "accounts" {{ static_servers = ["{accounts.address}"] }} }}
routes {{
    path "/users/:id/*" {{
        backend = upstream("accounts")
        rewrite {{ path = "/v2/accounts/{{id}}/{{*}}" }}
        headers {{ request_upstream {{ set = {{ "X-User-Id" = "{{id}}", "X-Note" = "{{not a param}}" }} }} }}
    }}
}}"""
    )

    cases = [
        ("/users/42/orders/7?page=2", "/v2/accounts/42/orders/7?page=2", "42"),
        ("/users/a%20b/f.txt", "/v2/accounts/a%20b/f.txt", "a%20b"),
        ("/users/42", "/v2/accounts/42/", "42"),
    ]
    for path, upstream_path, user in cases:
        assert Request.get(path).send(ophan.http).status == 200, path
        seen = accounts.last()
        assert seen.path == upstream_path, path
        assert seen.header("x-user-id") == user, path
        assert seen.header("x-note") == "{not a param}", path

    raw = exchange_raw(ophan.http, raw_get("/users/1%0d%0aX-Injected:%20yes/x"))
    if first_status(raw) == 200:
        assert accounts.last().header("x-injected") is None, "an encoded CRLF in a parameter became a header"


def test_header_set_replaces_and_add_appends(upstream, start):
    """remove, set and add in every header block: set leaves one value, add keeps the others."""
    api = upstream("api")
    api.reply(
        Reply(
            200,
            b"ok",
            [("Cache-Control", "public"), ("Vary", "Accept"), ("X-Served-By", "other"), ("X-Debug", "1")],
        )
    )
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{
    backend = upstream("api")
    headers {{
        request_ingress  {{ remove = ["X-Drop"]  set = {{ "X-Edge" = "1" }} }}
        request_upstream {{ set = {{ "X-Env" = "prod" }}  append = {{ "X-Tag" = "edge" }} }}
        response_origin  {{ remove = ["X-Debug", "X-Request-Id"]  set = {{ "X-Served-By" = "api" }} }}
        response_egress  {{ set = {{ "Cache-Control" = "no-store" }}  append = {{ "Vary" = "Origin" }} }}
    }}
}} }}"""
    )

    response = Request.get("/").header("X-Env", "dev").header("X-Tag", "client").header("X-Drop", "1").send(ophan.http)
    assert response.status == 200

    seen = api.last()
    assert [v for k, v in seen.headers if k.lower() == "x-env"] == ["prod"]
    assert [v for k, v in seen.headers if k.lower() == "x-tag"] == ["client", "edge"]
    assert seen.header("x-drop") is None
    assert [v for k, v in seen.headers if k.lower() == "x-edge"] == ["1"]

    def values(name: str) -> list[str]:
        return [v for k, v in response.headers if k.lower() == name]

    assert values("cache-control") == ["no-store"]
    assert values("vary") == ["Accept", "Origin"]
    assert values("x-served-by") == ["api"]
    assert values("x-debug") == []
    assert len(values("x-request-id")) == 1, "response_origin runs before the gateway adds its headers"


def test_response_egress_reaches_gateway_responses(start):
    """response_egress applies to responses the gateway generates, response_origin does not."""
    ophan = start(
        """upstreams { upstream "down" { static_servers = ["127.0.0.1:9"] } }
routes { path "/*" {
    backend = upstream("down")
    headers {
        response_origin { set = { "X-Origin" = "1" } }
        response_egress { set = { "X-Egress" = "1" } }
    }
} }"""
    )

    response = Request.get("/").send(ophan.http)
    assert response.status == 502
    assert response.header("x-egress") == "1"
    assert response.header("x-origin") is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/api/users?q=1", "/users?q=1"),
        ("/v1/things", "/v2/things"),
        ("/legacy/99?page=3", "/items?id=99&page=3"),
        ("/legacy/abc", "/legacy/abc"),
        ("/dir/sub", "/dir/sub/"),
    ],
)
def test_rewrite_rules(upstream, start, path, expected):
    """strip_prefix, prefix with $1, regex with a query, trailing slash."""
    api = upstream("api")
    ophan = start(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/api/*" {{ backend = upstream("api") rewrite {{ strip_prefix "/api" }} }}
    path "/v1/*" {{ backend = upstream("api") rewrite {{ replace {{ "/v1/*" = "/v2/$1" }} }} }}
    path "/legacy/:n" {{ backend = upstream("api") rewrite {{ replace {{ "^/legacy/(\\d+)$" = "/items?id=$1" }} }} }}
    path "/dir/*" {{ backend = upstream("api") rewrite {{ trailing_slash "ensure" }} }}
}}"""
    )

    response = Request.get(path).send(ophan.http)
    assert response.status == 200
    assert response.json()["path"] == expected


@pytest.mark.parametrize(
    "path", ["/api/../admin/panel", "/api/%2e%2e/admin/panel", "/api/./../admin/panel", "/api//..//admin/panel"]
)
def test_dot_segments_do_not_escape_a_route(upstream, start, path):
    """/api/../admin does not reach the api upstream as is."""
    api, admin = upstream("api"), upstream("admin")
    ophan = start(
        f"""upstreams {{
    upstream "api" {{ static_servers = ["{api.address}"] }}
    upstream "admin" {{ static_servers = ["{admin.address}"] }}
}}
routes {{
    path "/api/*" {{ backend = upstream("api") }}
    path "/admin/*" {{ methods = ["GET"]  backend = upstream("admin") }}
}}"""
    )

    assert first_status(exchange_raw(ophan.http, raw_get(path))) is not None, "no response"
    for seen in api.requests():
        assert ".." not in seen.path, f"reached the api upstream as {seen.path}"
    if admin.count():
        assert admin.last().path == "/admin/panel"


def test_static_files_and_traversal(start):
    """Static backend serves files and refuses traversal."""
    setup = (
        Setup(
            """routes {
    path "/assets/*" {
        backend = static("${DIR}/www")
        static_config { listing = false  dotfiles = false  index = true }
    }
}"""
        )
        .file("www/assets/app.js", "console.log('ok')")
        .file("www/assets/.env", "SECRET=1")
        .file("secret.txt", "top secret")
    )
    ophan = start(setup)

    response = Request.get("/assets/app.js").send(ophan.http)
    assert response.status == 200, response.text
    assert response.text == "console.log('ok')"
    assert Request.get("/assets/.env").send(ophan.http).status >= 400, "dotfile served"

    for path in ["/assets/../secret.txt", "/assets/%2e%2e/secret.txt", "/assets/..%2fsecret.txt", "/assets/....//secret.txt"]:
        assert b"top secret" not in exchange_raw(ophan.http, raw_get(path)), f"{path} served a file outside the root"


LOCAL_ONLY = """upstreams {{ upstream "api" {{ static_servers = ["{api}"] }} }}
routes {{ path "/*" {{ backend = upstream("api") }} }}"""


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost", 200),
        ("localhost:8080", 200),
        ("app.localhost:3000", 200),
        ("127.0.0.1:8080", 200),
        ("[::1]:8080", 200),
        ("api.example.com", 404),
        ("10.0.0.7", 404),
        ("localhost.example.com", 404),
    ],
)
def test_routes_without_hosts_serve_local_names_only(upstream, start, host, expected):
    """A route without hosts answers localhost, *.localhost and the loopback addresses only."""
    api = upstream("api")
    ophan = start(LOCAL_ONLY.format(api=api.address))
    assert Request.get("/x").host(host).send(ophan.http).status == expected
    assert api.count() == (1 if expected == 200 else 0)


def test_exact_hosts_win_over_any_host(upstream, start):
    """Exact names, then wildcards, then "*"."""
    exact, wildcard, anything = upstream("exact"), upstream("wildcard"), upstream("anything")
    ophan = start(
        f"""upstreams {{
    upstream "exact" {{ static_servers = ["{exact.address}"] }}
    upstream "wildcard" {{ static_servers = ["{wildcard.address}"] }}
    upstream "anything" {{ static_servers = ["{anything.address}"] }}
}}
routes {{
    path "/*" {{ hosts = ["*"]  backend = upstream("anything") }}
    path "/*" {{ hosts = ["*.example.com"]  backend = upstream("wildcard") }}
    path "/*" {{ hosts = ["api.example.com"]  backend = upstream("exact") }}
}}"""
    )
    for host, expected in [("api.example.com", "exact"), ("www.example.com", "wildcard"), ("example.org", "anything")]:
        assert Request.get("/").host(host).send(ophan.http).json()["server"] == expected, host


def test_absolute_form_targets(upstream, start):
    """http://host/path is routed by its path; an authority other than Host is refused."""
    api = upstream("api")
    ophan = start(LOCAL_ONLY.format(api=api.address))

    raw = exchange_raw(
        ophan.http, b"GET http://localhost:8080/a/b?c=1 HTTP/1.1\r\nHost: localhost:8080\r\nConnection: close\r\n\r\n"
    )
    assert first_status(raw) == 200
    assert api.last().path == "/a/b?c=1"

    raw = exchange_raw(ophan.http, b"GET http://evil.example/a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    assert first_status(raw) == 400
    assert api.count() == 1
