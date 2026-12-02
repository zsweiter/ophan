---
title: Linkerd
description: Run Ophan inside the Linkerd service mesh with mTLS towards the upstreams
tags: ["operations"]
order: 703
---

Linkerd adds mTLS, retries and latency-aware balancing between workloads. Ophan runs as the
edge of the mesh: it terminates the client connections, applies its routes and policies,
and sends the requests to the upstreams through its Linkerd proxy.

The manifests are in
[`deploy/kubernetes/linkerd`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/linkerd)
and apply on top of [`deploy/kubernetes/ophan.yaml`](/deployment#kubernetes).

---

## Setup

Mesh the namespace of the upstreams, then the Ophan Deployment:

```sh
kubectl annotate namespace default linkerd.io/inject=enabled
kubectl rollout restart deployment api

kubectl apply -f deploy/kubernetes/linkerd/ophan.yaml
kubectl patch deployment ophan --patch-file deploy/kubernetes/linkerd/deployment-patch.yaml
```

The patch adds three annotations to the Ophan pods:

| Annotation                                               | Value       | Why                                                                                        |
| -------------------------------------------------------- | ----------- | ------------------------------------------------------------------------------------------ |
| `linkerd.io/inject`                                      | `enabled`   | Adds the Linkerd proxy                                                                     |
| `config.linkerd.io/skip-inbound-ports`                   | `8080,9090` | Clients and Prometheus reach Ophan directly, outside the mesh                              |
| `config.alpha.linkerd.io/proxy-wait-before-exit-seconds` | `30`        | The proxy outlives Ophan's [drain](/deployment#graceful-shutdown): `drain_delay + timeout` |

Without the last annotation the Linkerd proxy stops on `SIGTERM` together with Ophan, and
the requests Ophan still forwards during `drain_delay` fail.

## Who balances

Choose one per upstream:

| Upstream configuration                                                                        | Balancing | When                                                                                |
| --------------------------------------------------------------------------------------------- | --------- | ----------------------------------------------------------------------------------- |
| `static_servers = ["api-mesh.default.svc.cluster.local:8080"]` (ClusterIP Service)            | Linkerd   | Default with Linkerd: latency-aware (EWMA), retries and traffic splits from Linkerd |
| `discovery { driver = "dns"  dns = "api.default.svc.cluster.local:8080" }` (headless Service) | Ophan     | You need Ophan's strategies (`ip_hash`, weights) or [health checks](/health-checks) |

Both get mTLS: Linkerd identifies the destination pod even when Ophan connects to its IP.
[`ophan.yaml`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/linkerd/ophan.yaml)
uses the first option with an `api-mesh` ClusterIP Service.

## TLS

Linkerd already encrypts and authenticates the traffic between Ophan and the upstreams. Do
not add an upstream [`tls`](/load-balancing) block: the request would be encrypted twice.
Ophan keeps terminating the client TLS on its listeners.

## Tracing

Linkerd's proxies continue W3C and B3 traces. With
`tracing { propagate = ["w3c", "b3"] }` Ophan forwards the client's trace, or starts one,
and with [`otlp`](/observability#otlp-export) exports its own `SERVER` and `CLIENT` spans,
so the Linkerd spans appear under Ophan's in the same trace.

## HTTP/2 and gRPC

Linkerd detects HTTP/1.1 and HTTP/2 on its own, so no port needs to be marked opaque. Set
the upstream servers' `protocol` to `http2` for gRPC as without the mesh.

## Metrics

Linkerd's `linkerd viz` shows success rate and latency per route between Ophan and each
upstream. Ophan's own [metrics](/observability#exported-metrics) on `:9090/metrics` add the
gateway view: rejected requests, policy outcomes and per-backend counters.

## Next Steps

- [Deployment & Hot Reload](/deployment)
- [Cilium](/cilium)
- [Observability](/observability)
