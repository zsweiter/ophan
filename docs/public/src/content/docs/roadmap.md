---
title: Roadmap
description: Project status and what's coming next for Ophan
tags: ["project"]
order: 902
---

Ophan is early-stage and under active development. This page tracks what is implemented, what is in development, and what is planned.

> **Heads-up:** Feature status is also called out on every documentation page via status badges.

---

## Current Status

| Area                                   | Status                                                     |
| -------------------------------------- | ---------------------------------------------------------- |
| Configuration & routing                | <span class="status-badge badge-stable">Available</span> |
| Listeners (HTTP/1.1, HTTP/2, UDS)      | <span class="status-badge badge-stable">Available</span> |
| TLS/mTLS                               | <span class="status-badge badge-dev">In development</span> |
| WebSocket & gRPC                       | <span class="status-badge badge-dev">In development</span> |
| Network filtering (XDP)                | <span class="status-badge badge-dev">In development</span> |
| Authentication                         | <span class="status-badge badge-stable">Available</span> |
| WAF                                    | <span class="status-badge badge-dev">In development</span> |
| Rate limiting                          | <span class="status-badge badge-stable">Available</span> |
| CORS & security headers                | <span class="status-badge badge-stable">Available</span> |
| Static file serving                    | <span class="status-badge badge-stable">Available</span> |
| Load balancing, health checks, circuit breaking | <span class="status-badge badge-stable">Available</span> |
| Gateway health probes                  | <span class="status-badge badge-stable">Available</span> |
| Service discovery (DNS)                | <span class="status-badge badge-stable">Available</span> |
| Observability (logs, metrics, tracing) | <span class="status-badge badge-stable">Available</span> |
| Container & orchestrator support       | <span class="status-badge badge-stable">Available</span> |
| Shared state across replicas           | <span class="status-badge badge-dev">In development</span> |
| Authorization (RBAC/ABAC)              | <span class="status-badge badge-planned">Planned</span>    |

## What's Available

- The configuration language (inspired by HCL) and hot reload (`SIGHUP`)
- Routing by host and path, route parameters in rewrites and upstream headers, and header
  `remove`/`set`/`append` at four stages of the exchange
- HTTP/1.1, HTTP/2 (h2 and h2c) and Unix domain socket listeners, with request head limits
- Policies: authentication (OIDC, JWKS, HMAC, refresh flow), rate limiting, CORS, helmet
- Static file serving with hardened defaults
- Round robin, weighted round robin, least connections and IP hash balancing, active health
  checks, circuit breaking, and DNS service discovery with draining and retry backoff
- Structured JSON logs, access log, Prometheus metrics, W3C/B3 tracing with OTLP export
  (`SERVER` and upstream `CLIENT` spans)
- Admin listener with liveness, readiness and startup probes
- Graceful drain on `SIGTERM`, configuration file watching, images for Docker, Kubernetes
  and Docker Swarm, and guides for [Cilium](/cilium) and [Linkerd](/linkerd)

## What's In Development

- Shared state across replicas: rate limiter counters and the DPoP replay cache kept in
  memory and synchronized between replicas (Raft or a custom gossip protocol), with no
  external store; until then each replica keeps its own (see
  [Multiple Replicas](/deployment#multiple-replicas))
- TLS/mTLS on listeners and towards upstreams; cipher suites and `limits.connections` are not
  enforced yet
- WebSocket and gRPC proxying
- L4 filtering in XDP and software modes
- The WAF engine

## What's Planned

### 0.3

| Feature              | Details                                                                           | See                                         |
| -------------------- | --------------------------------------------------------------------------------- | ------------------------------------------- |
| Kubernetes discovery | Upstream servers from EndpointSlices                                              | [Service Discovery](/service-discovery)     |
| JSON configuration   | The configuration model in JSON, as an alternative to the DSL                     | [Configuration](/configuration)             |

### Later

| Feature               | Details                                     | See                                     |
| --------------------- | ------------------------------------------- | --------------------------------------- |
| Docker Swarm provider | Upstreams and routes from the Swarm API     | [Deployment](/deployment#docker-swarm)  |
| Gateway API           | Kubernetes Gateway API support              | —                                       |
| Consul discovery      | Upstream servers from the Consul catalog    | [Service Discovery](/service-discovery) |
| Passive discovery     | Servers registering themselves (registry)   | [Service Discovery](/service-discovery) |
| Admin dashboard       | Web view of gateways, upstreams and metrics | [Observability](/observability)         |
| Authorization         | Fine-grained RBAC & ABAC                    | [Authorization Roadmap](/authorization) |
| WAF custom rules      | Declarative rule language                   | [WAF](/waf)                             |
| External state store  | Redis/Valkey for the shared state, as an alternative to synchronizing it between replicas | [Deployment](/deployment#multiple-replicas) |

## Feedback

Every piece of feedback helps shape the roadmap. Reach out at **zsweiter@gmail.com** or see [Contributing](/contributing).

## Next Steps

- [Authorization Roadmap](/authorization)
- [Contributing](/contributing)
