---
title: Health Checks & Resiliency
description: Active health monitoring, thresholds, and circuit breaking
tags: ["upstreams"]
order: 502
---

Ophan monitors backend availability with active health checks. Unhealthy servers are removed from the load balancing pool; circuit breaking ejects them temporarily.

---

## Configuration

Health checks are defined inside an upstream block:

```hcl
upstreams {
    upstream "api" {
        static_servers = [
            "10.0.1.10:4040",
            { address = "10.0.1.11:8080", weight = 50 }
        ]

        health_check {
            path                = "/health"   # omit for TCP-only checks
            interval            = 10s
            timeout             = 2s
            healthy_threshold   = 2
            unhealthy_threshold = 3
        }
    }
}
```

## Schema

| Field                | Type       | Description                                        |
| -------------------- | ---------- | -------------------------------------------------- |
| `path`               | `String`   | Health check endpoint (omit for TCP-only checks)   |
| `interval`           | `Duration` | How often to check                                 |
| `timeout`            | `Duration` | Request timeout                                    |
| `healthy_threshold`  | `Integer`  | Consecutive successes before marking healthy       |
| `unhealthy_threshold`| `Integer`  | Consecutive failures before marking unhealthy      |

## Behavior

- Servers failing health checks are excluded from load balancing
- Servers that recover are automatically re-added to the pool
- Health checks use HTTP GET requests to the configured path (or TCP connect when `path` is omitted); any 2xx or 3xx status is healthy
- HTTPS backends are checked with a TCP connect only
- Upstreams without a `health_check` block are never actively checked
- The current state is exported as `ophan_upstream_healthy` (see [Observability](/observability))
- `on_finish` updates health state on every request
- Servers found by [DNS discovery](/service-discovery) are checked like static ones; a server
  that stays in the DNS answer keeps its health state across refreshes
- Health state is kept per gateway replica: each replica checks the backends on its own

## Gateway Probes vs Upstream Health Checks

Two different things are called "health" in Ophan:

|                     | Upstream health checks                        | Gateway probes                                          |
| ------------------- | --------------------------------------------- | ------------------------------------------------------- |
| Question answered   | Can ophan send traffic to this backend?       | Should the orchestrator send traffic to this ophan?     |
| Configured in       | `upstream { health_check { ... } }`           | `master { admin { health = true } }`                    |
| Who calls           | Ophan, towards each backend                   | Kubernetes, Docker, Swarm or a load balancer, towards ophan |
| Effect              | Unhealthy servers leave the balancing pool    | Restart (`live`), unroute (`ready`), wait (`startup`)   |

The gateway probes (`/livez`, `/readyz` and `/startupz` on the admin listener) **never
depend on upstream health**: when a backend fails, the gateway keeps reporting ready and only
the routes of that upstream fail, instead of every gateway replica being restarted or removed
from the load balancer. See
[Observability](/observability#health-probes) for the probes and the container health check.

## Circuit Breaking

Health checks probe a server every few seconds; the circuit breaker reacts to the real
requests. A server that fails several requests in a row is ejected: it leaves the balancing
for `ejection_time`, then receives requests again.

```hcl
upstream "api" {
    static_servers = ["10.0.1.10:8080", "10.0.1.11:8080", "10.0.1.12:8080"]

    circuit_breaker {
        consecutive_failures = 5
        failure_statuses     = [502, 503, 504]
        ejection_time        = "30s"
        max_ejection_time    = "5m"
        max_ejection_percent = 50
        max_requests         = 1000
    }
}
```

`circuit_breaker { }` with no settings uses the defaults below.

| Property               | Type        | Default           | Description                                                    |
| ---------------------- | ----------- | ----------------- | -------------------------------------------------------------- |
| `consecutive_failures` | `Integer`   | `5`               | Failures in a row that eject a server                          |
| `failure_statuses`     | `[Integer]` | `[502, 503, 504]` | Upstream statuses counted as failures                          |
| `ejection_time`        | `Duration`  | `30s`             | First ejection; doubles each time the server is ejected again  |
| `max_ejection_time`    | `Duration`  | `5m`              | Longest ejection                                               |
| `max_ejection_percent` | `Integer`   | `50`              | Most servers of the upstream ejected at once, in percent       |
| `max_requests`         | `Integer`   | —                 | Requests in flight per server; optional                        |

### What counts as a failure

- A connection error or a timeout towards the server. A connect error that is retried on
  another server still counts against the first one.
- A response with one of the `failure_statuses`.
- Any other response is a success and resets the count. Requests the client abandons count
  as neither.

### Ejection and return

- The first ejection lasts `ejection_time`. A server that fails again soon after returning
  is ejected for twice as long, up to `max_ejection_time`. Once it stays in service for
  `max_ejection_time`, the next ejection starts again from `ejection_time`.
- `max_ejection_percent` keeps part of the upstream in service: with 2 servers and the
  default `50`, only one can be ejected at a time. A single server is never ejected below
  `100`.
- When every server is ejected or unhealthy, the ejected servers still receive requests
  instead of every request failing with `503`.
- Servers kept across a hot reload or a [discovery](/service-discovery) refresh keep their
  state.

### Request limit

With `max_requests`, a server with that many requests in flight is skipped. When every
healthy server is at the limit, the request is answered right away with
`503 Service Unavailable`. These are recorded in the access log with the reason
`UpstreamAtCapacity` and are not logged as server errors.

### Circuit breaker vs health checks

|                   | Health checks                    | Circuit breaker                             |
| ----------------- | -------------------------------- | ------------------------------------------- |
| Signal            | Probe request on an interval     | The real traffic                            |
| Detects           | Servers that stopped answering   | Servers that answer with errors or time out |
| Server comes back | After `healthy_threshold` probes | When the ejection ends                      |

Both can be used on the same upstream: a server must be healthy and not ejected to receive
requests. An ejection is logged as a warning, and the
[metrics](/observability#exported-metrics) `ophan_upstream_ejected` and
`ophan_upstream_ejections_total` show each server's state.

## Next Steps

- [Backend Pools & Load Balancing](/load-balancing)
- [Service Discovery](/service-discovery)
- [Configuration Reference](/configuration)