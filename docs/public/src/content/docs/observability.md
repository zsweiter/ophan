---
title: Observability (Logs, Metrics & Tracing)
description: Structured logs, access logs, Prometheus metrics, health probes and distributed tracing
tags: ["operations"]
order: 700
---

Ophan reports what it does through four channels, all configured in the `master` block:
process logs, an access log, an admin listener (Prometheus metrics and health probes) and
distributed tracing (W3C / B3 propagation and OTLP export).

> **Note:** Logging, metrics, health probes and tracing are available. The admin dashboard is planned.

---

## Logging

```hcl
master "ophan-01" {
    logging {
        format = "json"          # text | json
        level  = "info"          # error | warn | info | debug | trace
        output = "stderr"        # stderr | stdout | /path/to/file

        access_log {
            enabled = true
            output  = "stdout"   # stdout | stderr | /path/to/file
        }
    }
}
```

| Property     | Type     | Default    | Description                                                        |
| ------------ | -------- | ---------- | ------------------------------------------------------------------ |
| `format`     | `String` | `"text"`   | `text` (readable lines) or `json` (one JSON object per line)       |
| `level`      | `String` | `"warn"`   | `error`, `warn`, `info`, `debug` or `trace`                        |
| `output`     | `String` | `"stderr"` | `stderr`, `stdout` or a file path (parent directories are created) |
| `access_log` | `Block`  | disabled   | One line per request, see below                                    |

Without a `logging` block ophan writes human-readable lines at level `warn` to stderr. Lines are
written by a background thread, so a slow terminal or disk never blocks requests.

### Environment overrides

| Variable           | Effect                                                                 |
| ------------------ | ---------------------------------------------------------------------- |
| `OPHAN_LOG_FORMAT` | Overrides `format` (`text` or `json`)                                  |
| `OPHAN_LOG_LEVEL`  | Overrides `level`                                                      |
| `RUST_LOG`         | Per-target filter on top of the level, e.g. `ophan=debug,pingora=warn` |

An invalid value in `OPHAN_LOG_FORMAT` or `OPHAN_LOG_LEVEL` stops ophan at startup.

### Access log

The access log is off unless an `access_log` block is present. Inside the block `enabled`
defaults to `true` and `output` to `stdout`, so `access_log {}` is enough to turn it on. It
uses the same `format` as the process log.

With `format = "json"` each request is one object:

```json
{
    "timestamp": "2026-11-30T03:48:53.120Z",
    "request_id": "9b2c…",
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "gateway": "edge",
    "client": "203.0.113.7",
    "method": "GET",
    "path": "/api/users",
    "route": "/api/*",
    "upstream": "api",
    "backend": "10.0.0.1:8080",
    "status": 200,
    "bytes_sent": 512,
    "duration_ms": 1.5
}
```

| Field         | Description                                             |
| ------------- | ------------------------------------------------------- |
| `timestamp`   | UTC, RFC 3339 with milliseconds                         |
| `request_id`  | The `X-Request-Id` of the request                       |
| `client_request_id` | The `X-Request-Id` an untrusted client sent, replaced by `request_id`; omitted otherwise (`client_id=` in `text`) |
| `trace_id`    | Trace id, only when a `tracing` block is configured     |
| `gateway`     | Gateway name                                            |
| `client`      | Client address (after `trusted_proxies`); omitted when unknown, such as a Unix socket request refused for lacking its client address header (`-` in `text`) |
| `method`      | HTTP method                                             |
| `path`        | Request path, **without** the query string              |
| `route`       | Matched route pattern, omitted when no route matched    |
| `upstream`    | Upstream name, omitted for static routes and rejections |
| `backend`     | Selected server address, omitted when none was selected |
| `status`      | Response status, `0` when no response was written       |
| `bytes_sent`  | Bytes of the response body sent to the client           |
| `duration_ms` | Time from request start to the end of the response      |
| `error`       | Error description, only when the request failed or was refused by the listener (access rules, client address header, request size, invalid path) |

With `format = "text"` the same data is one line:

```text
2026-11-30T03:48:53.120Z 203.0.113.7 "GET /api/users" 200 512 1.5ms id=9b2c… trace=4bf92f35… gateway=edge route=/api/* upstream=api backend=10.0.0.1:8080
```

In containers the usual setup is JSON process logs on stderr and the access log on stdout, so
the log collector can tell them apart.

Each worker thread formats its lines into its own buffer; a writer thread writes the buffers
in batches of about 64 KiB and at least every 200 ms, and flushes them on shutdown. A line can
therefore reach the output up to 200 ms after the request ends. If the output is slower than
the traffic, whole batches are dropped instead of slowing requests down, and counted in
`ophan_access_log_dropped_batches_total`. On a 4-thread benchmark at about 120k requests per
second the JSON access log costs about 1.3 µs of CPU per request.

## Admin Listener

Metrics and health probes are served by a separate listener, never through a gateway route:

```hcl
master "ophan-01" {
    admin {
        listen  = "0.0.0.0:9090"   # or "unix:/run/ophan/admin.sock" (Unix only)
        metrics = "/metrics"       # path, true (= /metrics) or false
        health  = true             # true (= /livez, /readyz, /startupz), a prefix or false
    }
}
```

| Property  | Type                | Default      | Description                                         |
| --------- | ------------------- | ------------ | --------------------------------------------------- |
| `listen`  | `String`            | —            | `ip:port` or `unix:/path/to/socket`. Required.      |
| `metrics` | `String \| Boolean` | `"/metrics"` | Path of the Prometheus metrics; `false` disables it |
| `health`  | `String \| Boolean` | `true`       | Prefix of the probes; `false` disables them         |

Without an `admin` block there are no metrics and no probes. The metrics path may not live
under the health prefix. Only `GET` and `HEAD` are accepted.

Scraping over a Unix socket with Prometheus requires a proxy or an agent that can read
from Unix sockets (for example the OpenTelemetry Collector or Grafana Alloy).

### Health probes

| Path        | `200` when                               | Otherwise |
| ----------- | ---------------------------------------- | --------- |
| `/livez`    | Always, while the process answers        | —         |
| `/readyz`   | Started and not draining after `SIGTERM` | `503`     |
| `/startupz` | The gateways are built and serving       | `503`     |

The names follow the Kubernetes API server's own probes. The trailing `z` comes from the
diagnostic pages of Google's Borg (`/healthz`, `/statusz`) and keeps the paths from colliding
with application routes. With `health = "/probes"` they move to `/probes/livez`,
`/probes/readyz` and `/probes/startupz`.

The probes describe the gateway process only: they **never depend on upstream health**, so a
failing backend does not make the orchestrator restart or unroute every gateway replica. Use
[upstream health checks](/health-checks) for the backends.

`/readyz` turns `503` as soon as termination begins, during the `shutdown { drain_delay }`,
so load balancers stop sending new traffic before the listeners close (see
[Deployment](/deployment#graceful-shutdown)).

### Container health checks

The container image has no shell or curl. The `ophan` binary asks the probes itself:

```dockerfile
HEALTHCHECK --interval=5m --timeout=3s --start-period=30s --start-interval=1s \
    CMD ["ophan", "--probe"]
```

`ophan --probe [ready|live|startup]` reads the `admin` block of the master file (`-c`, or
`CONFIG_PATH`), without the gateways it includes, and sends a `GET` to the probe on the admin
listener. It defaults to `ready`, follows the `health` prefix, reaches an unspecified bind
address (`0.0.0.0`, `[::]`) on the loopback and also works over a Unix socket.

| Exit code | Meaning                                                                                       |
| --------- | --------------------------------------------------------------------------------------------- |
| `0`       | The probe answered `2xx`                                                                      |
| `1`       | Any other answer, no answer within 2 seconds, no `admin` block, or `health = false`           |

The reason of a failure is printed on stderr, which `docker inspect` keeps in the health log:

```text
ready probe: 503 from 127.0.0.1:9090/readyz
```

Keep the admin listener with the health probes enabled, or override the health check. Docker
and Swarm use `HEALTHCHECK`; Kubernetes should use `httpGet` probes on the admin port, or an
`exec` probe running `ophan --probe live` where the admin port is not reachable.

### Exported metrics

| Metric                                               | Type      | Labels                                 |
| ---------------------------------------------------- | --------- | -------------------------------------- |
| `ophan_requests_total`                               | Counter   | `gateway`, `route`, `method`, `status` |
| `ophan_request_duration_seconds`                     | Histogram | `gateway`, `route`                     |
| `ophan_policy_rejections_total`                      | Counter   | `gateway`, `policy`                    |
| `ophan_upstream_requests_total`                      | Counter   | `gateway`, `upstream`, `backend`       |
| `ophan_upstream_failures_total`                      | Counter   | `gateway`, `upstream`, `backend`       |
| `ophan_upstream_active_requests`                     | Gauge     | `gateway`, `upstream`, `backend`       |
| `ophan_upstream_healthy`                             | Gauge     | `gateway`, `upstream`, `backend`       |
| `ophan_upstream_ejected`                             | Gauge     | `gateway`, `upstream`, `backend`       |
| `ophan_upstream_ejections_total`                     | Counter   | `gateway`, `upstream`, `backend`       |
| `ophan_rate_limit_tracked_clients`                   | Gauge     | `gateway`                              |
| `ophan_config_reloads_total`                         | Counter   | `outcome`                              |
| `ophan_config_last_reload_success_timestamp_seconds` | Gauge     | —                                      |
| `ophan_discovery_refreshes_total`                    | Counter   | `gateway`, `upstream`, `outcome`       |
| `ophan_discovery_endpoints`                          | Gauge     | `gateway`, `upstream`, `state`         |
| `ophan_trace_spans_total`                            | Counter   | `outcome`                              |
| `ophan_access_log_dropped_batches_total`             | Counter   |                                        |

- `route` is the route path pattern as written in the configuration; requests that
  match no route use an empty value.
- `method` is one of the standard HTTP methods, or `OTHER`.
- `status` is the response status code, or `0` when the client went away before a
  response was written.
- `policy` is `rate_limit`, `auth`, or `other`.
- `ophan_config_reloads_total{outcome}` is `swapped`, `unchanged` or `upgrade` (the change
  needs a new process or a restart).
- `ophan_config_last_reload_success_timestamp_seconds` is the Unix time of the last reload
  that was applied; alert when files changed but it did not move.
- `ophan_discovery_refreshes_total{outcome}` is `updated`, `unchanged`, `empty` or `failed`
  (see [Service Discovery](/service-discovery)).
- `ophan_discovery_endpoints{state}` is the number of discovered servers `active` (receiving
  requests) and `draining` (no longer returned by DNS, finishing their requests).
- `ophan_trace_spans_total{outcome}` is `exported`, `failed` (the collector refused or was
  unreachable) or `dropped` (the export queue was full).

## Tracing

```hcl
master "ophan-01" {
    tracing {
        propagate = ["w3c", "b3"]                  # default ["w3c"]

        otlp {
            endpoint = "http://otel-collector:4318"
            sample   = 0.1                          # 0 to 1, default 1
        }
    }
}
```

| Property        | Type            | Default   | Description                                                                |
| --------------- | --------------- | --------- | -------------------------------------------------------------------------- |
| `propagate`     | `Array<String>` | `["w3c"]` | `w3c` (`traceparent`) and/or `b3` (single or multi header)                 |
| `otlp.endpoint` | `String`        | —         | OTLP/HTTP base URL; spans go to `<endpoint>/v1/traces`. Required in `otlp` |
| `otlp.sample`   | `Float`         | `1`       | Fraction of the traces started by ophan that are exported                  |

`otlp` exports W3C traces, so it requires `"w3c"` in `propagate`. No extra Cargo feature is
needed.

### Propagation only

Without a `tracing` block ophan forwards trace headers untouched and generates nothing.

With a `tracing` block and no `otlp`:

- An incoming W3C `traceparent` (or a B3 header when `b3` is enabled; W3C wins when both are
  present) gives the `trace_id` written to the access log, and the client's trace headers are
  forwarded unchanged.
- When the client sent no trace, ophan starts one and injects `traceparent` (and a single
  `b3` header when `b3` is enabled) into the upstream request, so the backend logs share the
  same trace id.

### OTLP export

With an `otlp` block ophan takes part in the trace:

- It exports one span of kind `SERVER` per request, named `<METHOD> <route>`, and one span of
  kind `CLIENT` per attempt to reach the upstream, named `<METHOD>`, child of the `SERVER`
  span, over OTLP/HTTP with a JSON body.
- The `CLIENT` span covers the connection and the upstream exchange. A connection that
  fails and is retried on another server leaves its own `CLIENT` span with an error status.
- It becomes the parent of the upstream request: `traceparent` (and `b3`) carry the span id
  of the `CLIENT` span of the attempt that reached the server.
- It respects the caller's sampled flag; traces started by ophan are sampled with `sample`.
- Spans are queued (8192) and sent in batches of 512 or every 2 seconds. When the queue is
  full spans are dropped and counted in `ophan_trace_spans_total{outcome="dropped"}`; requests
  never wait for the collector.

`SERVER` span attributes:

| Span attribute              | Value                                 |
| --------------------------- | ------------------------------------- |
| `http.request.method`       | HTTP method                           |
| `url.path`                  | Request path                          |
| `url.scheme`                | `http` or `https`                     |
| `client.address`            | Client address                        |
| `ophan.gateway`             | Gateway name                          |
| `ophan.request_id`          | `X-Request-Id`                        |
| `http.response.status_code` | Response status, when one was written |
| `http.route`                | Matched route pattern                 |
| `ophan.upstream`            | Upstream name                         |
| `ophan.backend`             | Selected backend address              |

The `SERVER` span status is error when the request failed or the response is a 5xx.

`CLIENT` span attributes:

| Span attribute                              | Value                                                |
| ------------------------------------------- | ---------------------------------------------------- |
| `http.request.method`                       | HTTP method                                          |
| `server.address`                            | Backend IP or host name                              |
| `server.port`                               | Backend port                                         |
| `network.transport`, `network.peer.address` | `unix` and the socket path, for Unix socket backends |
| `http.response.status_code`                 | Upstream response status, when one was received      |

The `CLIENT` span status is error when the connection or the upstream exchange failed, or
the upstream answered with a 4xx or 5xx. The resource
carries `service.name` (`ophan`, overridden by the `OTEL_SERVICE_NAME` environment variable),
`service.instance.id` (the `master` name) and `service.version`.

### End-to-end traces in your services

Ophan's spans end where your upstream begins: without instrumentation in the upstream, a
trace shows how long it took, but not where the time went. Every upstream request carries a
`traceparent` header (and `b3` when enabled) with the trace id and the span that sent it, so
a service can take part at one of these levels:

| Level           | In the service                                                | Result                                                            |
| --------------- | ------------------------------------------------------------- | ----------------------------------------------------------------- |
| Nothing         | —                                                             | Only ophan's spans; the service is a single `CLIENT` span         |
| Log correlation | Read `traceparent` and write its trace id in the service logs | Jump from a trace to the logs of that request, with no SDK        |
| OpenTelemetry   | OpenTelemetry SDK or agent                                    | The full tree: handler, database queries, calls to other services |

The trace id is the second field of `traceparent`:

```text
traceparent: 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01
                └────────── trace id ──────────┘ └─── parent ───┘ └┘ sampled
```

**Propagate it, not just read it.** A service must also forward the trace context on every
request it makes in turn (HTTP and gRPC calls, queued messages). A service that drops it
breaks the trace: everything after it shows up as separate traces. A service mesh such as
[Linkerd](/linkerd) cannot do this for the service, since only the service knows which
outgoing request belongs to which incoming one.

In most languages the OpenTelemetry auto-instrumentation does all of this without code
changes: it reads `traceparent`, creates spans for the HTTP server, HTTP clients and database
drivers, and forwards the context on outgoing calls.

| Language | Auto-instrumentation                                                                                                            |
| -------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Java     | `java -javaagent:opentelemetry-javaagent.jar -jar app.jar`                                                                      |
| Node.js  | `node --require @opentelemetry/auto-instrumentations-node/register app.js`                                                      |
| Python   | `opentelemetry-instrument python app.py`                                                                                        |
| .NET     | OpenTelemetry .NET automatic instrumentation, or `AddOpenTelemetry()`                                                           |
| Go, Rust | OpenTelemetry middleware in the HTTP server and client; in Rust `tracing` with `tracing-opentelemetry` and `opentelemetry-otlp` |

Configure the services with the standard environment variables, pointing them at the same
collector as ophan:

```sh
OTEL_SERVICE_NAME=orders-api
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
OTEL_TRACES_SAMPLER=parentbased_traceidratio
OTEL_TRACES_SAMPLER_ARG=0.1
```

A `parentbased_*` sampler follows the sampled flag in `traceparent`: the services record the
traces ophan sampled and skip the others, so no trace is left half recorded. The ratio only
applies to the traces a service starts itself.

## Request IDs

Every request gets an `X-Request-Id`. The value a [trusted proxy](/network-filtering#trusted_proxies)
sends is kept when it is at most 128 visible ASCII characters. Any other request gets a UUID v4:
a client outside `trusted_proxies` cannot choose the id the upstream and the logs see. A valid
id such a client sent is written to the access log as `client_request_id`, so its requests can
still be correlated. The id is forwarded to the upstream, returned on every response,
including error pages, and written to the access log.

## Reloading

Routes, upstreams and policies reload in place. Changing the `logging`, `admin` or `tracing`
settings cannot be applied in place: the reload reports it in the logs and in
`ophan_config_reloads_total{outcome="upgrade"}`. Restart ophan (a new container) to apply
it; on builds with the `upgrade` feature a `SIGHUP` hands over to a new process instead.

## Integrations

- Prometheus metrics export
- Structured JSON logging and access log
- Distributed tracing (W3C, B3, OTLP/HTTP)
- Liveness, readiness and startup probes
- Admin dashboard <span class="status-badge badge-planned">Planned</span>

## Runtime Signals

- **SIGHUP** — triggers a config reload (see [Deployment](/deployment))
- **SIGTERM / SIGINT** — graceful shutdown with drain (see [Deployment](/deployment#graceful-shutdown))
- **PID file** — written to the path configured in `master { pid }`, only by builds with the
  `upgrade` feature

## Next Steps

- [Deployment & Hot Reload](/deployment)
- [Configuration Reference](/configuration)
