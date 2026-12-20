# OPHAN CONFIGURATION REFERENCE MANUAL (v0.1.0) (DEV)

This document defines the syntax, semantic rules, business constraints, and configuration model for **Ophan Api Gateway**.

Ophan is designed with a **secure-by-default** architecture. Every configuration directive exists either to orchestrate gateway behavior or to explicitly and surgically relax specific protections when operationally required.

---

# 1. GLOBAL RULES AND NAMING CONVENTIONS

To ensure parser consistency and deterministic behavior, all identifiers inside configuration files must follow these strict rules.

---

## 1.1 Identifier Naming Rules

All named entities must use:

- lowercase only
- `kebab-case`
- `snake_case`

### Valid Examples

```hcl
"edge-gateway-prod"
"oauth_core"
"waf-hardened"
```

### Invalid Examples

```hcl
"EdgeGateway"
"oauth core"
"MyPolicy"
```

---

## 1.2 Statement Terminators

Ophan accepts either:

- a newline
- a comma `,`

Both are treated identically by the parser.

### Example

```hcl
address = "0.0.0.0:443"
protocols = ["http1", "http2"]
```

Equivalent to:

```hcl
address = "0.0.0.0:443",
protocols = ["http1", "http2"],
```

---

## 1.3 Comments

Any line beginning with `#` is ignored.

```hcl
# This is a comment
```

---

# 2. TYPE SYSTEM AND LITERAL FORMATS

Ophan automatically infers native types from literal suffixes.

Do not wrap durations or memory sizes in quotes.

---

# 2.1 Primitive Types

| Type       | Description          | Example                |
| ---------- | -------------------- | ---------------------- |
| `String`   | UTF-8 text value     | `"hello"`              |
| `Boolean`  | True or false        | `true`                 |
| `Integer`  | Signed integer       | `42`                   |
| `Float`    | Decimal number       | `0.75`                 |
| `Array<T>` | Ordered collection   | `["GET", "POST"]`      |
| `Map<K,V>` | Inline key-value map | `{ path = "/health" }` |

---

# 2.2 Duration

Represents a time interval.

## Syntax

```text
<number><unit>
```

## Supported Units

| Unit | Meaning      |
| ---- | ------------ |
| `ms` | milliseconds |
| `s`  | seconds      |
| `m`  | minutes      |
| `h`  | hours        |

## Examples

```hcl
250ms
15s
10m
2h
```

---

# 2.3 Size

Represents a memory or payload size.

## Syntax

```text
<number><unit>
```

## Supported Units

| Unit | Meaning   |
| ---- | --------- |
| `b`  | bytes     |
| `kb` | kilobytes |
| `mb` | megabytes |
| `gb` | gigabytes |

## Examples

```hcl
512kb
10mb
2gb
```

---

# 2.4 Address

Represents a network endpoint.

Supports three formats.

---

## TCP/IP Address

```hcl
"0.0.0.0:443"
"localhost:8080"
```

---

## UNIX Domain Socket (UDS)

Must begin with the `unix:` prefix.

```hcl
"unix:/var/run/ophan.sock"
```

---

## Plain Hostname

Used for HTTP host matching.

```hcl
"api.example.me"
```

---

# 2.5 Union Types

Some directives support multiple possible shapes.

These are represented as union types.

Example:

```text
String | Object | Array<Object>
```

This means the field accepts any of the listed forms.

---

# 2.6 Secret Values

Fields that hold a secret accept an inline string, an environment variable or a file:

```hcl
client_secret = "inline"
client_secret = env("OPHAN_CLIENT_SECRET")              # falls back to the file in OPHAN_CLIENT_SECRET_FILE
client_secret = file("/run/secrets/client_secret")      # path used as written
key           = env("JWT_SECRET_KEY", base64)           # optional format
```

| Format      | The text is                                                                 |
| ----------- | --------------------------------------------------------------------------- |
| `utf8`      | The secret itself (default). A trailing newline is removed                  |
| `base64`    | Base64, standard or URL-safe alphabet, padding optional, whitespace ignored |
| `base64url` | Base64 with the URL-safe alphabet only, padding optional                    |

`env("NAME")` reads `NAME`, or the file whose path is in `NAME_FILE` when `NAME` is not set;
`env("NAME_FILE")` reads that file directly. Secrets are resolved on load and on every
reload. An empty secret, a value that must be text and does not decode to UTF-8, an unknown
format, a missing variable and an unreadable file are errors.

| Field                                            | Default format |
| ------------------------------------------------ | -------------- |
| auth `client_secret` (policy, `extends`, inline) | `utf8`         |
| auth `mode "static" { key }`                     | `base64`       |
| `trusted_proxies { require_header { value } }`   | `utf8`         |

---

# 3. RESERVED KEYWORDS

These keywords are reserved internally by the Ophan parser and cannot be used as identifiers.

| Category        | Reserved Keywords                                 |
| --------------- | ------------------------------------------------- |
| Root Containers | `listeners`, `upstreams`, `routes`, `policies`    |
| Declarations    | `listener`, `upstream`, `route`, `policy`, `rule` |
| Backend Targets | `static`, `backend`                               |
| Infrastructure  | `extends`, `server`, `ssl`, `refresh`, `sources`  |
| Policy Types    | `auth`, `waf`, `cors`, `limiter`                  |

---

# 4. CONFIGURATION MODEL

---

# 4.1 listeners

Defines physical ingress points into the gateway.

---

## listener "<NAME>"

### Properties

| Property    | Type            | Required | Description                 |
| ----------- | --------------- | -------- | --------------------------- |
| `address`   | `Address`       | Yes      | Bind address or UNIX socket |
| `protocols` | `Array<String>` | Yes      | Supported protocols         |
| `ssl`       | `Block`         | No       | Enables TLS                 |

---

## Supported Protocols

| Value     |
| --------- |
| `"http1"` |
| `"http2"` |
| `"grpc"`  |

---

## ssl Block

| Property | Type     | Required | Description                         |
| -------- | -------- | -------- | ----------------------------------- |
| `cert`   | `String` | Yes      | Absolute path to `.pem` certificate |
| `key`    | `String` | Yes      | Absolute path to `.pem` private key |

---

## Example

```hcl
listener "ingress-secure" {
    address = "0.0.0.0:443"

    protocols = [
        "http1",
        "http2"
    ]

    ssl {
        cert = "/etc/certs/fullchain.pem"
        key  = "/etc/certs/privkey.pem"
    }
}
```

---

# 4.2 upstreams

Defines backend server clusters.

---

## upstream "<NAME>"

### Properties

| Property          | Type                                | Required | Description                                                                                    |
| ----------------- | ----------------------------------- | -------- | ---------------------------------------------------------------------------------------------- |
| `load_balance`    | `String`                            | No       | Load balancing strategy: `round_robin`, `weighted_round_robin`, `ip_hash`, `least_connections` |
| `servers`         | `String \| Object \| Array<Object>` | One of   | Backend targets                                                                                |
| `discovery`       | `Block`                             | One of   | DNS service discovery                                                                          |
| `health_check`    | `Block`                             | No       | Active health monitoring: `health_check { ... }`                                               |
| `circuit_breaker` | `Block`                             | No       | Ejection of failing servers                                                                    |

An upstream needs either a static server list or a `discovery` block, not both.

---

## circuit_breaker

```hcl
circuit_breaker {
    consecutive_failures = 5
    failure_statuses     = [502, 503, 504]
    ejection_time        = "30s"
    max_ejection_time    = "5m"
    max_ejection_percent = 50
    max_requests         = 1000
}
```

| Property               | Type        | Default           | Description                                   |
| ---------------------- | ----------- | ----------------- | --------------------------------------------- |
| `consecutive_failures` | `Integer`   | `5`               | Failures in a row that eject a server         |
| `failure_statuses`     | `[Integer]` | `[502, 503, 504]` | 4xx/5xx upstream statuses counted as failures |
| `ejection_time`        | `Duration`  | `30s`             | First ejection, doubled on each new ejection  |
| `max_ejection_time`    | `Duration`  | `5m`              | Longest ejection                              |
| `max_ejection_percent` | `Integer`   | `50`              | Most servers ejected at once, `0` to `100`    |
| `max_requests`         | `Integer`   | —                 | Requests in flight per server                 |

---

## discovery

```hcl
discovery {
    driver           = "dns"
    dns              = "api.default.svc.cluster.local:8080"
    refresh_interval = "10s"
}
```

| Property           | Type       | Required | Description                                                  |
| ------------------ | ---------- | -------- | ------------------------------------------------------------ |
| `driver`           | `String`   | Yes      | `"dns"`; `"kubernetes"` and `"consul"` are not supported yet |
| `dns`              | `String`   | Yes      | `name:port`, resolved to every A/AAAA record                 |
| `refresh_interval` | `Duration` | No       | Default `10s`, minimum `1s`                                  |

---

## Load Balancing Algorithms

| Algorithm             |
| --------------------- |
| `"round_robin"`       |
| `"least_connections"` |
| `"ip_hash"`           |
| `"random"`            |

Default:

```text
least_connections
```

---

## servers Union Type

The `servers` field supports three distinct forms.

---

### Variant 1 — Simple String

```hcl
servers = "localhost:4040"
```

---

### Variant 2 — Inline Object

```hcl
servers = {
    endpoint = "10.0.0.5:80"
    weight   = 50
}
```

---

### Variant 3 — Array of Objects

```hcl
servers = [
    {
        endpoint = "srv-1.internal:8080"
        weight   = 100
    },

    {
        endpoint = "srv-2.internal:8080"
        weight   = 50
        protocol = "http2"
    }
]
```

---

## Server Object Schema

| Field      | Type      | Required | Description           |
| ---------- | --------- | -------- | --------------------- |
| `endpoint` | `Address` | Yes      | Backend target        |
| `weight`   | `Integer` | No       | Load balancing weight |
| `protocol` | `String`  | No       | Upstream protocol     |

---

## health_check Schema

```hcl
health_check {
    path     = "/healthz"
    interval = 10s
}
```

| Field                 | Type       |
| --------------------- | ---------- |
| `path`                | `String`   |
| `interval`            | `Duration` |
| `timeout`             | `Duration` |
| `unhealthy_threshold` | `Integer`  |
| `healthy_threshold`   | `Integer`  |

---

# 4.3 routes

Defines request routing behavior.

---

## route "<PATH_PATTERN>"

### Properties

| Property  | Type            | Required | Description                                                                                                                                  |
| --------- | --------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `hosts`   | `Array<String>` | No       | Hosts served: names, `*.suffix` wildcards, IP addresses or `"*"` for any host. Unset: `localhost`, `*.localhost`, `127.0.0.1` and `::1` only |
| `methods` | `Array<String>` | No       | Allowed HTTP methods                                                                                                                         |
| `rewrite` | `Block`         | No       | URL rewrite rules (`strip_prefix`, `strip_suffix`, `replace`, `path`, `trailing_slash`), see Rewriting                                       |
| `headers` | `Block`         | No       | Header rules per stage: `request_ingress`, `request_upstream`, `response_origin`, `response_egress`                                          |
| `backend` | `BackendTarget` | Yes      | Route destination                                                                                                                            |

---

## headers Block

```hcl
headers {
    request_ingress {
        remove = ["X-Debug"]
        set    = { "X-Client-Layer" = "edge" }
    }
    request_upstream {
        set    = { "X-Forwarded-By" = "Ophan", "X-User-Id" = "{id}" }
        append = { "Via" = "1.1 ophan" }
    }
    response_origin {
        remove = ["X-Internal-Cluster-ID"]
    }
    response_egress {
        remove = ["Server"]
        set    = { "Cache-Control" = "no-store" }
        append = { "Vary" = "Origin" }
    }
}
```

| Stage              | Applies to                                                                                     | Operations                |
| ------------------ | ---------------------------------------------------------------------------------------------- | ------------------------- |
| `request_ingress`  | The request as received, before the policies; the changes reach the upstream                   | `remove`, `set`           |
| `request_upstream` | The request sent to the upstream, after the policies; values may use `{param}`                 | `remove`, `set`, `append` |
| `response_origin`  | The upstream response, before the gateway adds its own headers                                 | `remove`, `set`           |
| `response_egress`  | Every response to the client, including the gateway's own (`401`, `429`, errors), applied last | `remove`, `set`, `append` |

| Operation | Type                    | Effect                                           |
| --------- | ----------------------- | ------------------------------------------------ |
| `remove`  | `Array<String>`         | Removes every value of the header                |
| `set`     | `Object<String,String>` | Replaces every value of the header with this one |
| `append`  | `Object<String,String>` | Adds a value, keeping the values already there   |

Within a stage they apply in that order: `remove`, then `set`, then `append`. Each stage may
appear once. The following are configuration errors:

- Any operation on `Content-Length` or `Transfer-Encoding`.
- `set` or `append` on `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE` or `Upgrade`.
- `Host` in a response stage, removed, appended, or set in `request_ingress`.
- `Cookie` in a response stage; `Set-Cookie` in a request stage or with `set`.
- `append` on a single-value header (`Authorization`, `Content-Type`, `Cookie`, `Host`,
  `Location`, `Server`, `Access-Control-Allow-Origin`, ... see Rewriting for the full list).
- `inbound_headers`, `outbound_headers` and `add`, replaced by `headers` and `append`.

---

## rewrite Block

```hcl
rewrite {
    strip_prefix   = "/api"
    strip_suffix   = ".json"
    trailing_slash = "strip"          # strip | ensure | keep
    replace {
        "/v1/*"                = "/v2/$1"
        "^/users/(\d+)/posts$" = "/posts?user=$1"
    }
}
```

`replace` is a block of `"from" = "to"` rules and appears once. Strings have no escape
sequences, so a regex backslash is written once. `path = "/v2/{id}"` replaces the whole path
and cannot be combined with `strip_prefix`, `strip_suffix` or `replace`.

---

## Backend Target Types

A route may define only one backend target.

Declaring multiple backend targets is invalid.

---

## upstream() Backend

```hcl
backend = upstream("api-cluster")
```

---

## static Backend

Transforms the route into a local static file server.

### Properties

| Property   | Type      | Description              |
| ---------- | --------- | ------------------------ |
| `root`     | `String`  | Public root directory    |
| `listing`  | `Boolean` | Enable directory listing |
| `dotfiles` | `Boolean` | Allow hidden files       |

---

## Example

```hcl
backend = static {
    root     = "/var/www/public"
    listing  = false
    dotfiles = false
}
```

---

# 4.4 policies

Defines reusable security policies.

Policies are globally declared and may be:

- directly assigned
- extended
- locally defined

---

# 4.4.1 Direct Assignment

Uses the policy exactly as declared.

```hcl
auth = "oauth-core"
```

---

# 4.4.2 extends Inheritance

Clones and overrides specific fields.

```hcl
waf extends "waf-hardened" {
    max_body_size = 100mb
}
```

---

# 4.4.3 Local Inline Policy

Defines a route-local policy.

```hcl
auth {
    issuer    = "https://auth.example.com"
    audiences = ["api"]
}
```

---

# 5. POLICY CATALOG

---

# 5.1 policy auth

JWT and identity validation.

---

## Schema

| Property        | Type               | Required       |
| --------------- | ------------------ | -------------- |
| `issuer`        | `String`           | Yes            |
| `audiences`     | `Array<String>`    | Yes            |
| `mode`          | `Block`            | No (`oidc`)    |
| `client_id`     | `String`           | With `refresh` |
| `client_secret` | `Secret` (see 2.6) | No             |
| `dpop_proof`    | `String`           | No             |
| `sources`       | `Block`            | No             |
| `refresh`       | `Block`            | No             |
| `exclude_paths` | `Array<String>`    | No             |

A token is accepted when its `aud` contains at least one of `audiences`. The single-valued
`audience = "api"` is deprecated: it is still read, as `audiences = ["api"]`, with a warning.

---

## mode Block

`mode "<name>" { ... }`. Without it, the policy uses `oidc`.

| Mode     | Required                                   | Optional               |
| -------- | ------------------------------------------ | ---------------------- |
| `oidc`   | —                                          | `discovery_url`, `ttl` |
| `jwks`   | `algorithms`                               | `uri`, `ttl`           |
| `static` | `key` (`Secret`, base64 by default), `alg` | —                      |

```hcl
mode "jwks" {
    algorithms = ["RS256"]
}
```

---

## refresh Block

| Property      | Type      | Default                                                                                                                                                    |
| ------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`     | `Boolean` | `true`                                                                                                                                                     |
| `endpoint`    | `String`  | `token_endpoint` from the discovery document                                                                                                               |
| `dpop_header` | `String`  | `DPoP-Refresh`: carries the proof for the token endpoint when a DPoP session is refreshed                                                                  |
| `sources`     | `Block`   | the cookie `refresh_token`                                                                                                                                 |
| `inject`      | `Block`   | each token goes back the way it came: the same cookie or header, `X-Access-Token` / `X-Refresh-Token` for `Authorization`; a `query` source needs `inject` |

`inject` headers take `name` and `prefix` (an authentication scheme, written as
`<prefix> <token>`). `inject` cookies take `name`, `prefix` (written right before the token),
`path` (`"/"`), `domain` (none: host-only), `secure` (`true`), `http_only` (`true`) and
`same_site` (`"Strict"`). Without `prefix`, a destination takes the prefix of the source with
the same name.

---

## sources Block

Defines where access tokens are extracted from.

Supports:

- `header`
- `cookie`
- `query`

---

## header Source

| Property | Type     |
| -------- | -------- |
| `name`   | `String` |
| `prefix` | `String` |

---

## cookie Source

| Property | Type     |
| -------- | -------- |
| `name`   | `String` |

---

# 5.2 policy waf

Application firewall.

---

## Schema

| Property            | Type      |
| ------------------- | --------- |
| `enabled`           | `Boolean` |
| `mode`              | `String`  |
| `max_body_size`     | `Size`    |
| `anomaly_threshold` | `Integer` |

---

## Modes

| Mode               | Description        |
| ------------------ | ------------------ |
| `"blocking"`       | Active blocking    |
| `"detection_only"` | Audit/logging only |

---

# 5.3 policy cors

Cross-Origin Resource Sharing.

| Property            | Type            |
| ------------------- | --------------- |
| `allow_origin`      | `Array<String>` |
| `allow_methods`     | `Array<String>` |
| `allow_headers`     | `Array<String>` |
| `allow_credentials` | `Boolean`       |
| `max_age`           | `Duration`      |

---

# 5.4 policy limiter

Traffic shaping and rate limiting.

| Property        | Type      |
| --------------- | --------- |
| `rate`          | `String`  |
| `burst`         | `Integer` |
| `identifier`    | `String`  |
| `strategy`      | `String`  |
| `exclude_paths` | `Array`   |
| `key_seed`      | `Secret`  |

`key_seed` is only valid on the policy, not in a route's `extends` block.

---

## Rate Format

```text
<requests>/<unit>
```

Examples:

```hcl
10/s
500/m
10000/h
```

---

# 6. MAIN CONFIGURATION FILE

```hcl
master "ophan-01" {
    workers  = "auto"
    includes = "/etc/ophan/gateways/*.conf"

    user = "www-data"           # optional, pingora daemon mode only
    pid  = "/run/ophan.pid"     # optional, builds with the `upgrade` feature only

    logging {
        format = "json"         # "text" (default) | "json"
        level  = "info"         # error | warn (default) | info | debug | trace
        output = "stderr"       # "stderr" (default) | "stdout" | "/path/to/file"

        access_log {
            enabled = true      # default true when the block is present
            output  = "stdout"  # "stdout" (default) | "stderr" | "/path/to/file"
        }
    }

    admin {
        listen  = "0.0.0.0:9090"   # or "unix:/run/ophan/admin.sock"
        metrics = "/metrics"       # path | true (= "/metrics") | false
        health  = true             # true (= /livez, /readyz, /startupz) | prefix | false
    }

    shutdown {
        drain_delay = "5s"      # default "0s"
        timeout     = "10s"     # default "3s"
    }

    reload {
        watch = "10s"           # interval | false (default)
    }

    tracing {
        propagate = ["w3c", "b3"]   # default ["w3c"]

        otlp {
            endpoint = "http://otel-collector:4318"
            sample   = 0.1          # 0..1, default 1
        }
    }
}
```

| Entry            | Type                | Description                                                                         |
| ---------------- | ------------------- | ----------------------------------------------------------------------------------- |
| `workers`        | `String \| Integer` | `"auto"` or a worker thread count                                                   |
| `includes`       | `String`            | Glob of gateway files                                                               |
| `user`           | `String`            | Optional; only used by pingora daemon mode                                          |
| `pid`            | `String`            | Optional; ignored with a warning without the `upgrade` feature                      |
| `max_open_files` | `Integer`           | Optional; soft limit of open files at startup, at least 64. Default: the hard limit |
| `logging`        | `Block`             | Process log and access log                                                          |
| `admin`          | `Block`             | Prometheus metrics and health probes; `listen` is required                          |
| `shutdown`       | `Block`             | Drain delay and in-flight timeout after `SIGTERM`                                   |
| `reload`         | `Block`             | Watch the configuration files and reload on change                                  |
| `tracing`        | `Block`             | W3C / B3 propagation; `otlp` requires `"w3c"` in `propagate`                        |

Removed entries are parse errors:

| Removed                    | Replacement                           |
| -------------------------- | ------------------------------------- |
| `error_log = "/path"`      | `logging { output = "/path" }`        |
| `metrics { listen  path }` | `admin { listen  metrics = "/path" }` |

---

# 7. COMPLETE PRODUCTION CONFIGURATION EXAMPLE

```hcl
name = "edge-gateway-prod"

listeners {
    listener "ingress-secure" {
        address = "0.0.0.0:443"

        protocols = [
            "http1",
            "http2"
        ]

        ssl {
            cert = "/etc/ophan/certs/cert.pem"
            key  = "/etc/ophan/certs/key.pem"
        }
    }
}

upstreams {
    upstream "api-main-cluster" {
        load_balance = "least_connections"

        servers = [
            {
                endpoint = "10.0.1.10:4040"
                weight   = 100
            },

            {
                endpoint = "10.0.1.11:8080"
                weight   = 50
                protocol = "http2"
            }
        ]

        health_check {
            path     = "/healthz"
            interval = 10s
            timeout  = 250ms
        }
    }
}

routes {
    route "/api/v1/*" {
        hosts = [
            "api.example.me"
        ]

        methods = [
            "GET",
            "POST",
            "PUT",
            "DELETE"
        ]

        backend = upstream("api-main-cluster")

        policies {
            auth = "oauth-core"
            waf  = "waf-hardened"
        }
    }
}
```
