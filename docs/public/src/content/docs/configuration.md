---
title: Configuration Schema Spec
description: Complete reference of the Ophan configuration language, inspired by HCL
tags: ["reference"]
order: 800
---

Ophan uses a declarative configuration language **inspired by HCL**. It is not HCL — the syntax is similar, but Ophan implements its own parser and semantics. This is the complete schema reference.

> **⚠️ Work in progress** — The configuration language is under active development. Some blocks are planned. Syntax and behavior may change without notice.

---

## Global Rules

### Identifier Naming

Named entities use lowercase, `kebab-case`, or `snake_case`.

**Valid:** `edge-gateway-prod`, `oauth_core`, `waf-hardened`
**Invalid:** `EdgeGateway`, `oauth core`, `MyPolicy`

### Statement Terminators

Statements are terminated by a newline or a comma `,`. Both are identical.

### Comments

Lines beginning with `#` are ignored.

---

## Type System

Ophan infers native types from literal suffixes. Do not wrap durations or memory sizes in quotes.

### Primitives

| Type       | Description          | Example                |
| ---------- | -------------------- | ---------------------- |
| `String`   | UTF-8 text value     | `"hello"`              |
| `Boolean`  | True or false        | `true`                 |
| `Integer`  | Signed integer       | `42`                   |
| `Float`    | Decimal number       | `0.75`                 |
| `Array<T>` | Ordered collection   | `["GET", "POST"]`      |
| `Map<K,V>` | Inline key-value map | `{ path = "/health" }` |

### Duration

Format: `<number><unit>` — time value.

| Unit | Meaning     | Example |
| ---- | ----------- | ------- |
| `ms` | millisecond | `250ms` |
| `s`  | second      | `15s`   |
| `m`  | minute      | `10m`   |
| `h`  | hour        | `2h`    |

### Size

Format: `<number><unit>` — data size.

| Unit | Meaning  | Example |
| ---- | -------- | ------- |
| `b`  | byte     | `512b`  |
| `kb` | kilobyte | `512kb` |
| `mb` | megabyte | `10mb`  |
| `gb` | gigabyte | `2gb`   |

### Rate

Format: `<number>/<unit>` — number of requests per time unit.

| Example   | Meaning                  |
| --------- | ------------------------ |
| `10/s`    | 10 requests per second   |
| `500/m`   | 500 requests per minute  |
| `10000/h` | 10,000 requests per hour |

### Address

Three supported formats:

| Format         | Example                        | Use case           |
| -------------- | ------------------------------ | ------------------ |
| TCP/IP         | `"0.0.0.0:443"`                | Network bindings   |
| UNIX socket    | `"unix:///var/run/ophan.sock"` | Local IPC          |
| Plain hostname | `"api.example.me"`             | Backend references |

---

## Top-Level Blocks

| Block       | Description                   |
| ----------- | ----------------------------- |
| `name`      | Gateway name                  |
| `master`    | Process-level settings        |
| `listeners` | Physical ingress points       |
| `upstreams` | Backend server clusters       |
| `routes`    | Request routing rules         |
| `policy`    | Reusable security definitions |

---

## master

```hcl
master "ophan-01" {
    workers  = "auto"          # or a number
    includes = "/etc/ophan/gateways/*.conf"
    user     = "ophan"         # optional
    pid      = "/var/run/ophan/ophan.pid"   # optional, builds with the `upgrade` feature
    max_open_files = 65536     # optional; by default raised to the hard limit

    logging {
        format = "json"        # or "text"
        level  = "info"
        output = "stderr"      # or "stdout", or a file path
        access_log { output = "stdout" }
    }

    admin {
        listen  = "0.0.0.0:9090"   # or "unix:/run/ophan/admin.sock"
        metrics = "/metrics"
        health  = "/health"
    }

    shutdown {
        drain_delay = "5s"
        timeout     = "10s"
    }

    reload {
        watch = "10s"
    }

    tracing {
        propagate = ["w3c", "b3"]
        otlp {
            endpoint = "http://otel-collector:4318"
            sample   = 0.1
        }
    }
}
```

| Property   | Type     | Description                                                                                                                                        |
| ---------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `workers`  | `String` | `"auto"` (one per CPU, the default) or an explicit count                                                                                           |
| `includes` | `String` | Glob of additional gateway files ending in \*.conf                                                                                                 |
| `user`     | `String` | Optional. User for pingora daemon mode; ignored otherwise                                                                                          |
| `pid`      | `String` | Optional. PID file path, used only by builds with the `upgrade` feature (default `/var/run/ophan/ophan.pid`); other builds warn that it is ignored |
| `max_open_files` | `Integer` | Optional. Soft limit of open files set at startup. Without it, the inherited soft limit is raised to the hard limit; above the hard limit it needs root. A limit under 4096 is reported at startup |
| `logging`  | `Block`  | Log format, level, output and access log, see [Observability](/observability#logging)                                                              |

Every connection takes a file descriptor, and a proxied request a second one towards its
upstream. When the limit is reached new connections are refused, so ophan raises the soft
limit it inherits (usually 1024 in a terminal) as far as the hard limit allows, and warns
when it stays under 4096. The [systemd unit](/deployment#linux-service-systemd) sets
`LimitNOFILE=65535`; Docker sets it with `--ulimit nofile=`.
| `admin`    | `Block`  | Admin listener with Prometheus metrics and health probes, see [Observability](/observability#admin-listener)                                       |
| `shutdown` | `Block`  | Drain delay and in-flight timeout on `SIGTERM`, see [Deployment](/deployment#graceful-shutdown)                                                    |
| `reload`   | `Block`  | Reload the configuration when its files change, see [Deployment](/deployment#watching-the-configuration-files)                                     |
| `tracing`  | `Block`  | Trace propagation and OTLP export, see [Observability](/observability#tracing)                                                                     |

Every block is optional. Without `logging`, ophan writes human-readable logs at level `warn` to
stderr and has no access log; without `admin` there are no metrics nor probes; without
`tracing`, trace headers pass through untouched.

> **Removed in 0.2:** `error_log = "..."` is replaced by `logging { output = "..." }`, and the
> `metrics { listen path }` block by `admin { listen  metrics }`. Both are now parse errors.
> See [Upgrading from 0.1 to 0.2](/migration-02).

---

## listeners

### listener "<unique-name>"

```hcl
listeners {
    listener "public-https" {
        address   = "0.0.0.0:443"
        protocols = ["http1", "http2", "grpc", "websocket"]

        tls {
            cert        = "/etc/certs/public.pem"
            key         = "/etc/certs/private.key"
            versions    = ["TLS1.2", "TLS1.3"]
            client_auth = "required"   # mTLS ("optional" is rejected: see listener docs)
            client_ca   = "/etc/certs/ca.pem"
            ciphers     = ["TLS_AES_256_GCM_SHA384"]   # planned
        }

        firewall {
            allow = ["10.0.0.0/8"]
            deny  = ["10.0.0.66/32"]
            iface = "eth0"                  # optional, XDP (Linux)
        }

        trusted_proxies {
            allowed_ips    = ["173.245.48.0/20"]
            real_ip_header = "CF-Connecting-IP"
            on_untrusted   = "degrade"           # degrade | reject
            require_header { name = "X-Origin-Secret" value = env("ORIGIN_SECRET") }   # optional
        }

        limits {
            connections  = 100000   # planned
            request_size = "10mb"
            header_size  = "64kb"
        }

        timeouts {
            idle      = "60s"
            keepalive = "30s"
            header    = "30s"
        }
    }
}
```

| Property          | Type            | Required | Description                                           |
| ----------------- | --------------- | -------- | ----------------------------------------------------- |
| `address`         | `Address`       | Yes      | Bind address or UNIX socket                           |
| `protocols`       | `Array<String>` | Yes      | `http1`, `http2`, `grpc`, `websocket`, `https`, `wss` |
| `tls`             | `Block`         | No       | TLS/mTLS (required on `:443`)                         |
| `firewall`        | `Block`         | No       | Connection access control (`allow`, `deny`, `iface`)  |
| `trusted_proxies` | `Block`         | No       | Original client address behind edge proxies           |
| `permissions`     | `String`        | No       | Octal file mode of a UNIX socket (default `"0600"`)   |
| `limits`          | `Block`         | No       | `request_size`, `header_size` (`connections` planned) |
| `timeouts`        | `Block`         | No       | `idle`, `keepalive`, `header`                         |

---

## upstreams

### upstream `"<unique-name>"`

```hcl
upstreams {
    upstream "api" {
        balance_strategy = "round_robin"
        static_servers = [
            "api-1:8080",
            { address = "api-2:8080", weight = 50 }
        ]

        tls { ... }             # TLS / mTLS towards the servers
        health_check { ... }    # active health checks
        circuit_breaker { ... } # ejection of failing servers
        registry { ... }        # planned
    }

    upstream "users" {
        discovery {             # instead of static_servers
            driver           = "dns"
            dns              = "users.default.svc.cluster.local:8080"
            refresh_interval = "10s"
        }
    }
}
```

| Property           | Type     | Required | Description                                                                                              |
| ------------------ | -------- | -------- | -------------------------------------------------------------------------------------------------------- |
| `balance_strategy` | `String` | No       | `round_robin`, `weighted_round_robin`, `ip_hash`, `least_connections`                                    |
| `static_servers`   | `Array`  | One of   | Plain addresses and/or weighted objects                                                                  |
| `discovery`        | `Block`  | One of   | DNS service discovery (`driver`, `dns`, `refresh_interval`), see [Service Discovery](/service-discovery) |
| `tls`              | `Block`  | No       | TLS / mTLS towards the servers (`sni`, `ca`, `cert`, `key`, `versions`, `verify`)                        |
| `circuit_breaker`  | `Block`  | No       | Ejects servers that fail in a row, see [Circuit Breaking](/health-checks#circuit-breaking)               |

`static_servers` item variants:

| Variant         | Example                                   |
| --------------- | ----------------------------------------- |
| Plain address   | `"api-1:8080"`                            |
| Weighted object | `{ address = "api-2:8080", weight = 50 }` |

An upstream needs exactly one of `static_servers` or `discovery`; declaring both is an error.

See [Load Balancing](/load-balancing) for `tls`, `health_check`, `circuit_breaker` and `registry` details, and [Service Discovery](/service-discovery) for `discovery`.

---

## routes

### path `"<path-pattern>"`

```hcl
routes {
    path "/api/*" {
        hosts   = ["api.example.me"]
        methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]
        backend = upstream("api")

        static_config { ... }    # when backend is static

        timeouts {
            connect = "600s"
            read    = "3600s"
            send    = "3600s"
        }

        streaming {
            buffering = false
            chunked   = false
        }

        policies {
            auth  = "default"
            waf   = "waf-default"
            cors  = "cors-default"
            limiter = "api-limits"
        }

        rewrite {
            strip_prefix = "/api"
            replace { "/v1/*" = "/v2/$1" }
        }

        headers {
            request_ingress {
                remove = ["X-Bad-Header"]
                set    = { "X-Client-Layer" = "edge" }
            }
            request_upstream {
                remove = ["Authorization"]
                set    = { "X-Forwarded-By" = "Ophan-Edge" }
                append = { "Via" = "1.1 ophan" }
            }
            response_origin { remove = ["X-Internal-Cluster-ID"] }
            response_egress {
                remove = ["Server", "X-Powered-By"]
                set    = { "Cache-Control" = "no-store" }
                append = { "Vary" = "Origin" }
            }
        }
    }
}
```

| Property           | Type            | Required | Description                             |
| ------------------ | --------------- | -------- | --------------------------------------- |
| `hosts`            | `Array<String>` | No       | Hosts served; `["*"]` for any, local names only when unset (see [Routing](/routing#hosts)) |
| `methods`          | `Array<String>` | No       | Allowed HTTP methods                    |
| `backend`          | `BackendTarget` | Yes      | `upstream("name")` or `static("/path")` |
| `static_config`    | `Block`         | No       | Static serving options                  |
| `timeouts`         | `Block`         | No       | Connect/read/send/tunnel                |
| `streaming`        | `Block`         | No       | Buffering / chunked                     |
| `policies`         | `Block`         | No       | Policy references                       |
| `rewrite`          | `Block`         | No       | URL rewriting                           |
| `headers`          | `Block`         | No       | Header `remove`/`set`/`append` per stage: `request_ingress`, `request_upstream`, `response_origin`, `response_egress` (see [Rewriting](/rewriting#headers)) |

### Backend Targets

```hcl
backend = upstream("api")          # forward to a pool
backend = static("/var/www/public")  # serve local files
```

A route must define **exactly one** backend target.

---

## policies

Policies are declared globally and referenced by name from routes. They may be used directly, extended, or defined inline.

```hcl
policy auth "default" {
    issuer   = "https://auth.example.com"
    audiences = ["api"]
}

# Direct assignment
policies {
    auth = "default"
}

# Extends — clone and override specific fields
policies {
    auth extends "default" {
        sources {
            cookie { name = "access_token" }
        }
    }
}

# Local inline policy
policies {
    limiter {
        rate = "50/m"
    }
}
```

### policy auth

```hcl
policy auth "default" {
    issuer   = "https://auth.example.com"
    audiences = ["api"]

    mode "jwks" {
        algorithms = ["RS256", "ES256"]   # required
        ttl        = "1h"                 # uri defaults to <issuer>/.well-known/jwks.json
    }

    dpop_proof = "required"

    sources {
        header { name = "Authorization", prefix = "Bearer " }
        cookie { name = "access_token" }
        query  { name = "access_token" }
    }

    exclude_paths = ["/health"]
}
```

Validating tokens needs only `issuer` and `audiences`: without a `mode` block, keys come from OIDC discovery. `client_id` and `client_secret` are for the `refresh` flow. See [Authentication](/authentication#verification-modes) for what each mode requires, the `oidc` and `static` (HMAC) modes, `refresh`, and secrets read with `env("NAME")` or `file("path")` (see [Secret values](/authentication#secret-values)).

### policy waf

```hcl
policy waf "default" {
    mode              = "block"      # or "detection_only"
    ruleset           = "owasp"
    max_body_size     = "10mb"
    anomaly_threshold = 5
    exclude_paths     = ["/health"]
}
```

See [WAF](/waf) for custom `rule` blocks.

### policy limiter

```hcl
policy limiter "default" {
    rate       = "100/s"
    burst      = 50
    identifier = "ip"            # or "header:{name}", "token:{dotted path}"
    strategy   = "sliding_window"
    exclude_paths = ["/health"]
}
```

### policy cors

```hcl
policy cors "default" {
    allow_origins      = ["app.example.me"]
    allow_methods      = ["GET", "POST", "OPTIONS"]
    allow_headers      = ["Authorization"]
    expose_headers     = ["X-Request-Id"]
    allow_credentials  = true
    max_age            = "2h"
    exclude_paths      = ["/health"]
}
```

### policy helmet

```hcl
policy helmet "web-strict" {
    target = "web"   # or "api"
    level  = "strict" # or "disabled", "standard"
}
```

---

## Complete Example

```hcl
name = "edge-gateway-prod"

master "ophan-01" {
    workers  = "auto"
    includes = "/etc/ophan/gateways/*.conf"

    logging {
        format = "json"
        access_log { output = "stdout" }
    }

    admin {
        listen = "0.0.0.0:9090"
    }

    shutdown {
        drain_delay = "5s"
        timeout     = "10s"
    }
}

listeners {
    listener "ingress-https" {
        address    = "0.0.0.0:443"
        protocols  = ["http1", "http2"]

        tls {
            cert = "/etc/ophan/certs/cert.pem"
            key  = "/etc/ophan/certs/key.pem"
        }
    }
}

upstreams {
    upstream "api-main" {
        balance_strategy = "least_connections"
        static_servers = [
            "10.0.1.10:4040",
            { address = "10.0.1.11:8080", weight = 50 }
        ]

        health_check {
            path                = "/healthz"
            interval            = "10s"
            timeout             = "250ms"
            healthy_threshold   = 2
            unhealthy_threshold = 3
        }
    }
}

routes {
    path "/api/v1/*" {
        hosts   = ["api.example.me"]
        methods = ["GET", "POST", "PUT", "DELETE"]
        backend = upstream("api-main")

        policies {
            auth  = "default"
            waf   = "waf-default"
            cors  = "cors-default"
        }

        rewrite {
            strip_prefix "/api"
        }
    }
}

policy auth "default" {
    issuer   = "https://auth.example.com"
    audiences = ["api"]
}

policy waf "waf-default" {
    mode    = "block"
    ruleset = "owasp"
}

policy cors "cors-default" {
    allow_origins = ["https://app.example.com"]
}
```
