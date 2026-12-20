---
title: Path & Header Matching
description: How Ophan matches requests to routes by path, hosts, and methods
tags: ["routing"]
order: 300
---

Routes define how incoming requests are matched and forwarded to backends.

Routes are declared one path at a time with `path` (or `route`), or grouped by host with a
`host` block.

---

## Route Definition

```hcl
routes {
    path "/api/*" {
        hosts   = ["api.example.me"]
        methods = ["GET", "POST", "PUT", "DELETE"]
        backend = upstream("api")
    }
}
```

Without `hosts` a route only answers the local machine; see [Hosts](#hosts).

## Route Pattern Reference

| Type                   | DSL Pattern          | Example Match                          | Example No Match  |
| ---------------------- | -------------------- | -------------------------------------- | ----------------- |
| Exact                  | `/api/users`         | `/api/users`                           | `/api/users/123`  |
| Param simple           | `/api/users/:id`     | `/api/users/1`                         | `/api/users/1/x`  |
| Multi-segment wildcard | `/api/files/*`       | `/api/files/a/b/c`, `/api/files`       | `/api/filesystem` |
| Param + wildcard mix   | `/users/:id/posts/*` | `/users/1/posts/a/b`, `/users/1/posts` | `/users/1/x`      |
| Catch-all              | `/*`                 | any path                               | —                 |

- When several patterns match a path, the most specific wins: an exact path, then a parameter,
  then a wildcard. `/users/me`, `/users/:id` and `/users/*` can be declared together:
  `/users/me` takes the first, `/users/42` the second and `/users/42/avatar.png` the third.
- A wildcard also serves the methods that a more specific pattern of the same path does not
  route: with `GET /users/:id` and `/users/*`, `POST /users/42` reaches the wildcard.
- `/x/*` also matches `/x` and `/x/`, for the methods that `/x` does not route itself.
- A trailing slash is ignored on both the pattern and the request (`/users/` ≡ `/users`).
- Before routing, the request path is normalized: `.` and `..` segments are resolved,
  repeated slashes are merged and percent-encoded unreserved characters are decoded.
  Upstreams and policies see the normalized path.
- The request target must be a path starting with `/` (`OPTIONS *` is accepted too); anything
  else, such as `GET admin/secret`, gets `400`. A full URL (`GET http://host/path`) is routed
  by its path and forwarded as a path; its host must be the one in the `Host` header.

## Route Parameters

The values of `:name` (or `{name}`) segments and of a trailing `*`, written `{*}`, can be
used in the [rewritten path](/rewriting#rewriting-with-route-parameters) and in the headers
sent to the upstream:

```hcl
path "/users/:id/*" {
    backend = upstream("accounts")

    rewrite { path = "/v2/accounts/{id}/{*}" }

    headers {
        request_upstream { set = { "X-User-Id" = "{id}" } }
    }
}
```

`GET /users/42/orders/7?page=2` reaches the upstream as `/v2/accounts/42/orders/7?page=2`
with `X-User-Id: 42`.

- Values are passed as they appear in the URL, still percent-encoded (`a%20b`), so they
  cannot add path segments or break a header.
- A `{*}` that matched nothing, as for `/users/42`, is empty.
- `{name}` must be a parameter of the route; the configuration is rejected otherwise. Text
  in braces that is not a name, such as `{not a param}`, is kept as written.
- Use either `:name` or `{name}` in one pattern, not both.

## Hosts

Every route answers a set of hosts, compared with the `Host` header (`:authority` on HTTP/2).
Matching ignores case, the port and a trailing dot: the port belongs to the
[listener](/listeners), as `listen` does in nginx.

```hcl
path "/" {
    hosts   = ["blob.domain.com", "storage.domain.com"]
    backend = static("/var/www/public")
}
```

| `hosts`                     | The route answers                                                                       |
| --------------------------- | --------------------------------------------------------------------------------------- |
| `["api.example.com"]`       | That name only                                                                          |
| `["*.example.com"]`         | Any subdomain (`www.example.com`, `a.b.example.com`), not `example.com` itself          |
| `["10.0.0.7", "::1"]`       | Those IP addresses (IPv6 without brackets)                                              |
| `["*"]`                     | Any host that no other route lists                                                      |
| *not set*                   | The local machine only: `localhost`, `*.localhost`, `127.0.0.1` and `::1`               |

When several routes could serve a host, the most specific one wins: an exact name, then a
wildcard, then `"*"`. Each host has its own routes: a request for `api.example.com` is not
served by a path that only a `"*"` route declares when `api.example.com` has routes of its own.

A route without `hosts` only answers the local machine, so a configuration written on a laptop
works there without any setup and does not answer arbitrary names once deployed. To serve every
host, as behind a load balancer whose health checks use the instance IP, or in Kubernetes and
Docker where clients use the service name, write `hosts = ["*"]`.

`ophan -t` rejects hosts with a port (`"localhost:8080"`), brackets (`"[::1]"`) or a misplaced
wildcard (`"api.*"`, `"*example.com"`).

Requests without a host, or with an empty one, get `400`, as HTTP/1.1 requires.

> **The host is not access control.** The `Host` header is written by the client: anyone can
> send `Host: localhost` to a public listener. Hosts choose the routes and protect against DNS
> rebinding and links generated with a forged host, but to keep a route private, bind its
> listener to `127.0.0.1`, use the listener `firewall`, or an `auth` policy.

### Local development

Browsers send the host you type, port included (`Host: localhost:8080`). Three ways to work with
the production host names on your machine:

**1. `*.localhost`, no setup.** Chrome, Edge, Firefox and `curl` resolve any name under
`localhost` to `127.0.0.1` on their own. List it next to the production name:

```hcl
path "/*" {
    hosts   = ["api.example.com", "api.localhost"]
    backend = upstream("api")
}
```

and open `http://api.localhost:8080`. Safari and most HTTP libraries (Python, Node.js, Postman)
ask the operating system instead, which only knows `localhost`; use option 2 for them.

**2. The hosts file.** Map the production name (or a made-up one) to your machine. Use the
`.test` top-level domain for made-up names: it is reserved for this, while `.dev` and `.local`
are not safe choices (`.dev` is a real domain that forces HTTPS, `.local` belongs to mDNS).

```text
127.0.0.1   api.example.test app.example.test
::1         api.example.test app.example.test
```

| System  | File                                    | Edit with                                                 | Then                                                        |
| ------- | --------------------------------------- | --------------------------------------------------------- | ----------------------------------------------------------- |
| Linux   | `/etc/hosts`                            | `sudo nano /etc/hosts`                                    | Nothing; with systemd-resolved, `resolvectl flush-caches`   |
| macOS   | `/etc/hosts`                            | `sudo nano /etc/hosts`                                    | `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder` |
| Windows | `C:\Windows\System32\drivers\etc\hosts`  | Notepad, started with **Run as administrator**            | `ipconfig /flushdns` in a terminal                          |

On Windows some antivirus programs block or undo changes to the hosts file; allow the change
when asked. Browsers keep their own DNS cache for about a minute, so restart the browser if a
new name does not resolve. Remove the lines when you no longer need them.

**3. Without a name.** Send the header yourself: `curl -H "Host: api.example.com" http://localhost:8080/`.

The Android emulator reaches your machine as `10.0.2.2`, and a phone on the same network by
your computer's LAN address; add those to `hosts` in your local configuration, or use `"*"`.

## HTTP Methods

Restrict the allowed HTTP methods:

```hcl
path "/api/*" {
    methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]
    backend = upstream("api")
}
```

A request with another method gets `405 Method Not Allowed` with an `Allow` header listing
the methods of the path.

## Client Protocols

`protocols` restricts the protocols a client may use on the route. Without it the route
accepts every protocol but WebSocket, which has to be listed: a WebSocket handshake on a route
that does not list it gets `426`.

```hcl
path "/ws" {
    protocols = ["websocket"]
    backend   = upstream("realtime")
}

path "/grpc.health.v1.Health/*" {
    protocols = ["grpc"]
    backend   = upstream("grpc")
}
```

| Value       | A request matches when                                   |
| ----------- | -------------------------------------------------------- |
| `http1`     | It is HTTP/1.x and not a WebSocket upgrade or gRPC call  |
| `http2`     | It is HTTP/2 and not a gRPC call                         |
| `websocket` | It carries `Upgrade: websocket`                          |
| `grpc`      | Its `Content-Type` is `application/grpc` (or `+proto`, …) |

A request with another protocol gets `415` on a route that only accepts `grpc`, and `426` on
any other route. The protocol used towards the backend is set on the upstream servers
(`{ address = "…", protocol = "http2" }`); the configuration warns when a route accepts
`websocket` and every server of its upstream uses `grpc`, or accepts `grpc` and none speaks
HTTP/2. The listener must accept the protocol too (`http2` for gRPC).

### WebSocket

```hcl
path "/*" {
    backend   = upstream("vite")
    protocols = ["http1", "websocket"]
}
```

A route that accepts `websocket` forwards the upgrade to any server of its upstream, always on
an HTTP/1.1 connection: HTTP/2 has no `Upgrade` (WebSocket over HTTP/2 is the extended `CONNECT`
of RFC 8441, which Ophan does not speak), so the server protocol only applies to the other
requests. A server must therefore also accept HTTP/1.1, which a `grpc` server does not.
`websocket` on a server only stops it from negotiating HTTP/2 over TLS for its other requests.

Once the upgrade is accepted, both sides of the tunnel wait up to `timeouts.tunnel` (default
`24h`) for data, instead of the route's `read`/`send` and the listener's `idle`. Plain requests
on the same route and server keep `read` and `send`.

```hcl
path "/*" {
    backend = upstream("vite")

    timeouts {
        read   = "30s"
        tunnel = "1h"
    }
}
```

When a tunnel times out it is closed without a WebSocket close frame. Clients such as the Vite
HMR client treat that as a lost server and reload the page. Each direction of the tunnel is timed
on its own, so the client's pings do not keep the server's direction alive: `tunnel` must be
longer than the longest time either side stays silent. The Vite server sends nothing while no
file changes, which is why the default is long.

Browsers apply no CORS check to WebSockets, so a page of any site could open one with the user's
cookies (Cross-Site WebSocket Hijacking). Ophan answers `403` to a handshake whose `Origin` is
not the host and port the request was sent to, unless the route's CORS policy lists it in
`allow_origins`. A handshake without `Origin` comes from a client that is not a browser and is
not checked.

```hcl
path "/live" {
    backend   = upstream("realtime")
    protocols = ["http1", "websocket"]
    policies  { cors = "web" }        # allow_origins = ["https://app.example.com"]
}
```

## Backend Targets

A route must define exactly one backend target.

### Upstream Backend

```hcl
backend = upstream("api")
```

### Static Backend

```hcl
backend = static("/var/www/public")
```

## Route Options

```hcl
path "/api/*" {
    hosts   = ["api.example.me"]
    methods = ["GET", "POST"]

    backend = upstream("api")

    timeouts {
        connect = "600s"
        read    = "3600s"
        send    = "3600s"
        tunnel  = "24h"
    }

    streaming {
        buffering = false
        chunked   = false
    }

    policies {
        auth  = "default"
        cors  = "cors-default"
        waf   = "waf-default"
    }
}
```

## Host Blocks

A `host` block declares the routes of one or more hosts. Everything written at the host level
(backend, policies, headers, rewrite, timeouts, streaming, methods) is inherited by its `match`
blocks, which only state what changes:

```hcl
routes {
    host ["example.com", "www.example.com"] {
        backend = upstream("api")
        policies { limiter = "default" cors = "web" }

        match "GET /users/*" { }                     # inherits everything
        match "POST|PUT /users" {
            backend = upstream("users")
            policies { auth = "oauth" }              # adds auth; limiter and cors stay
        }
        match "/health" {                            # no method: every method
            policies { limiter = off }               # drops the inherited limiter
        }
    }

    host "static.example.com" {                      # one host: a string; no match blocks: "/*"
        backend = static("/var/www")
    }
}
```

- `host` takes one host as a string (`host "example.com"`) or several as an array
  (`host ["example.com", "www.example.com"]`); wildcards like `*.example.com` work in both.
- A `match` pattern is `"<METHOD|METHOD> /path"` or just `"/path"`; the path uses the same
  syntax as `path` routes. Without methods the match accepts every method (or the host's
  `methods`, when the block sets them).
- A host block without `match` blocks serves every path (`/*`). With `match` blocks, paths
  that match none of them get `404`.
- The same path may appear in several matches as long as their methods do not overlap:
  `GET /users` and `POST /users` can have different backends and policies. A request with
  another method gets `405`. CORS preflights (`OPTIONS`) of that path are answered by the
  first match that has a CORS policy.
- **Inheritance:** `backend` (with its `static_config`), `rewrite`, `timeouts`, `streaming` and
  `protocols` are replaced as a whole by the match. `policies` are merged by kind, and
  `<kind> = off` removes an inherited one. `headers` are merged stage by stage and by
  header name; on the same header the match wins.
- `hosts` is not allowed inside a host block, and `methods` is not allowed inside a match:
  write them after `host` and in the pattern.
- A path of a host cannot be declared both by a `path` route and by a host block, nor twice
  with a common method; the configuration is rejected with the conflicting host and path.

## Full Example

```hcl
routes {
    path "/api/v1/*" {
        hosts   = ["api.example.me"]
        methods = ["GET", "POST", "PUT", "DELETE"]
        backend = upstream("api")
        policies {
            auth = "default"
            waf  = "waf-default"
        }
    }
}
```

## Next Steps

- [URL & Header Rewriting](/rewriting)
- [Configuration Reference](/configuration)
