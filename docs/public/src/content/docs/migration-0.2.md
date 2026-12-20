---
title: Upgrading from 0.1 to 0.2
description: Breaking changes, new defaults and container changes in Ophan 0.2
tags: ["reference"]
order: 801
---

Ophan 0.2 reworks the `master` block for containers and orchestrators: structured logs, an
admin listener with health probes, a drain on shutdown, configuration file watching,
tracing and DNS service discovery. Most 0.1 configurations need only the changes below.

> **Check first:** run `ophan -t -c /etc/ophan/master.conf` with the new binary. Removed
> entries fail with a message that names their replacement.

---

## Routes without `hosts` answer the local machine only

In 0.1 a route without `hosts` answered every host. In 0.2 it only answers `localhost`,
`*.localhost`, `127.0.0.1` and `::1`; any other host gets `404`. Routes reached through a public
name, an IP address, a load balancer or a Kubernetes or Docker service name need their hosts,
or `"*"` to keep answering any host:

**Before (0.1)**

```hcl
routes {
    path "/*" { backend = upstream("api") }
}
```

**After (0.2)**

```hcl
routes {
    path "/*" {
        hosts   = ["*"]          # or ["api.example.com"]
        backend = upstream("api")
    }
}
```

`ophan -t` does not flag routes without `hosts`, since local-only routes are valid. It does
reject hosts with a port (`"api.example.com:443"`), which never matched.

Requests are also checked before routing: a missing or empty host, or a target that does not
start with `/`, now gets `400`, and a request head over 64 KiB gets `431`
(`limits { header_size }` on the listener). See [Routing](/routing#hosts) and
[Listeners](/listeners#request-heads).

## `error_log` → `logging`

`error_log` was removed and is now a parse error.

**Before (0.1)**

```hcl
master "ophan-01" {
    error_log = "/var/log/ophan/error.log"
}
```

**After (0.2)**

```hcl
master "ophan-01" {
    logging {
        output = "/var/log/ophan/error.log"
    }
}
```

Without a `logging` block ophan now logs to **stderr** (text format, level `warn`). The `logging`
block also adds `format = "json"`, `level` and an `access_log`; see
[Observability](/observability#logging).

## `metrics` → `admin`

The `metrics { listen path }` block was removed and is now a parse error. Metrics are served
by the admin listener, together with the health probes.

**Before (0.1)**

```hcl
master "ophan-01" {
    metrics {
        listen = "127.0.0.1:9100"
        path   = "/metrics"
    }
}
```

**After (0.2)**

```hcl
master "ophan-01" {
    admin {
        listen  = "127.0.0.1:9100"
        metrics = "/metrics"
    }
}
```

The same listener also serves the `/livez`, `/readyz` and `/startupz` probes; set
`health = false` to turn them off. See [Observability](/observability#admin-listener).

## `user` and `pid` are optional

- `user` is only used by pingora daemon mode and is ignored otherwise; it can be dropped.
- `pid` is only used by builds with the `upgrade` Cargo feature (packages and release
  archives), which default to `/var/run/ophan/ophan.pid`. Other builds, such as the container
  image, log a warning that it is ignored.

A minimal 0.2 master block:

```hcl
master "ophan-01" {
    workers  = "auto"
    includes = "/etc/ophan/gateways/*.conf"
}
```

## Upstreams need `static_servers` or `discovery`

Every upstream needs exactly one of `static_servers` or a `discovery` block. An upstream with
neither, or with both, is rejected.

```hcl
upstream "api" {
    discovery {
        driver = "dns"
        dns    = "api.default.svc.cluster.local:8080"
    }
}
```

See [Service Discovery](/service-discovery).

## `health_check` is a block

`health_check` is written as a block, without `=` and without commas. The old inline form fails
with a message that shows the new one.

**Before (0.1)**

```hcl
health_check = { path = "/health", interval = 10s }
```

**After (0.2)**

```hcl
health_check {
    path     = "/health"
    interval = 10s
}
```

## Auth `mode` fields

`mode` is always a block. The fields each mode needs are now required instead of falling back
to defaults that rejected every token:

| Mode     | Now required                                            | Before                                                        |
| -------- | ------------------------------------------------------- | ------------------------------------------------------------- |
| `jwks`   | `algorithms = ["RS256"]`, the algorithms tokens may use | missing: every token was rejected; unknown names were dropped |
| `static` | `alg = "HS256"` (or `HS384`, `HS512`)                   | defaulted to `HS256`                                          |

`mode = "jwks"` written as an assignment, and any key an auth policy does not take, were
ignored and the policy fell back to OIDC discovery; both are configuration errors now.

With `jwks` or `static`, a `refresh` block without `endpoint` now finds the token endpoint in
`<issuer>/.well-known/openid-configuration`, as `oidc` already did; before, every refresh
failed. See [Authentication](/authentication#verification-modes).

## `headers` replaces `inbound_headers` and `outbound_headers`

Header rules now live in one `headers` block, with a block per stage of the exchange. The old
blocks are a configuration error that points to the new one:

```hcl
# 0.1
inbound_headers {
    remove = ["X-Bad-Header"]
    to_upstream { set = { "X-Forwarded-By" = "edge" } add = { "Via" = "1.1 ophan" } }
}
outbound_headers {
    from_upstream { remove = ["X-Internal-Cluster-ID"] }
    remove = ["Server"]
    add    = { "Vary" = "Origin" }
}

# 0.2
headers {
    request_ingress  { remove = ["X-Bad-Header"] }
    request_upstream { set = { "X-Forwarded-By" = "edge" } append = { "Via" = "1.1 ophan" } }
    response_origin  { remove = ["X-Internal-Cluster-ID"] }
    response_egress  { remove = ["Server"] append = { "Vary" = "Origin" } }
}
```

| 0.1                                      | 0.2                                                          |
| ---------------------------------------- | ------------------------------------------------------------ |
| `inbound_headers { }`                    | `request_ingress { }`; its `add` moves to `request_upstream` |
| `inbound_headers { to_upstream { } }`    | `request_upstream { }`                                       |
| `outbound_headers { from_upstream { } }` | `response_origin { }`; its `add` moves to `response_egress`  |
| `outbound_headers { }`                   | `response_egress { }`                                        |
| `add`                                    | `append`                                                     |

`append` adds a value and keeps the ones already there, and `set` replaces them; in 0.1 `add`
behaved like `set`. `request_ingress` and `response_origin` take `remove` and `set` only.

Rules that break HTTP are now rejected when the configuration loads: any change to
`Content-Length` or `Transfer-Encoding`, `set` or `append` on hop-by-hop headers
(`Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Upgrade`), `Host` outside
`request_upstream` (it can only be `set` there), `Cookie` on a response, `Set-Cookie` on a
request or with `set`, and `append` on single-value headers such as `Content-Type` or
`Authorization`. See [Rewriting](/rewriting#checks).

## `replace` is a block

Rewrite rules are written in one `replace` block. The `->` form is a configuration error that
shows the block to write:

```hcl
# 0.1
rewrite { replace "/v1/*" -> "/v2/$1" }

# 0.2
rewrite {
    replace {
        "/v1/*" = "/v2/$1"
    }
}
```

See [Rewriting](/rewriting#url-rewriting).

## Secrets from files and formats

Besides `env("NAME")`, secrets accept `file("path")`, and both take an optional format:
`utf8` (default), `base64` or `base64url`. `client_secret` now accepts them in `auth extends`
and in a route's inline `auth { }` too (before only a literal worked there), and so does
`trusted_proxies { require_header { value } }`. The `static` key keeps reading base64 unless it
names another format. See [Secret values](/authentication#secret-values).

## Shutdown defaults

0.1 always waited 3 seconds after `SIGTERM` before closing the listeners, then gave in-flight
requests up to 5 seconds. In 0.2 the sequence is configurable and the defaults are
`drain_delay = "0s"` and `timeout = "3s"`:

```hcl
master "ophan-01" {
    shutdown {
        drain_delay = "5s"   # keep serving, reporting not ready
        timeout     = "20s"  # in-flight requests after the listeners close
    }
}
```

Termination takes up to `drain_delay + timeout + 5s`; keep the grace period of your
orchestrator above it. See [Deployment](/deployment#graceful-shutdown).

## Docker image

| 0.1                                         | 0.2                                                                       |
| ------------------------------------------- | ------------------------------------------------------------------------- |
| Built with the default features             | Built with `--no-default-features` (no `upgrade` feature)                 |
| PID file and upgrade socket in `/tmp/ophan` | No PID file, no in-place binary upgrade: a new version is a new container |
| Volume `/var/log/ophan`                     | Removed: logs go to stderr (JSON), access log to stdout                   |
| Port 80                                     | Ports 80 and 9090 (admin listener)                                        |
| No health check                             | `HEALTHCHECK` runs `ophan --probe` on the ready probe                     |
| 3s wait + 5s for in-flight requests         | `shutdown { drain_delay = "2s"  timeout = "3s" }`                         |
| Reload on `SIGHUP` only                     | `reload { watch = "10s" }`, and `SIGHUP`                                  |

`-s/--signal`, `--update`, `--upgrade`, `--rollback` and `--doctor` are not available in the image. Remove the
`/var/log/ophan` volume from your compose files and manifests. If you mount your own
`master.conf`, add an `admin` block, or the image health check fails with exit code `78`:

```hcl
admin {
    listen = "0.0.0.0:9090"
}
```

See [Deployment](/deployment#docker).

## Reload changes

Changing the `admin`, `logging` or `tracing` blocks cannot be applied in place. Builds with the
`upgrade` feature hand over to a new process on `SIGHUP`; the container image logs the
reason and needs a restart.

## Several replicas

0.2 makes it easy to run several replicas behind Kubernetes or Swarm. Their in-memory state
is **not shared**:

- Rate limiter counters are per replica: the effective limit is about `replicas × rate`,
  and counters reset on restart.
- The DPoP replay cache is per replica: a proof replayed against another replica is not
  detected. Keep DPoP-protected routes on one replica or use sticky routing until shared
  stores land (planned for 0.3).
- JWKS and static file caches, and upstream health state, are per replica.

See [Deployment](/deployment#multiple-replicas).

## Next Steps

- [Configuration Reference](/configuration)
- [Observability](/observability)
- [Deployment & Hot Reload](/deployment)
