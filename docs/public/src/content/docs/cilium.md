---
title: Cilium
description: Run Ophan on clusters that use Cilium as CNI, with network policies, Hubble and LoadBalancer addresses
tags: ["operations"]
order: 702
---

Cilium is the network of the cluster; Ophan is the HTTP gateway on top of it. Ophan needs no
Cilium-specific configuration: it runs like any other pod, and Cilium provides
connectivity, network policies, `LoadBalancer` addresses and visibility through Hubble.

The manifests are in
[`deploy/kubernetes/cilium`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/cilium)
and apply on top of [`deploy/kubernetes/ophan.yaml`](/deployment#kubernetes).

---

## Who does what

| Concern                                | Cilium                      | Ophan                                       |
| -------------------------------------- | --------------------------- | ------------------------------------------- |
| Pod networking, kube-proxy replacement | ✅                          | —                                           |
| L3/L4 policies between workloads       | ✅ `CiliumNetworkPolicy`    | —                                           |
| `LoadBalancer` / `NodePort` addresses  | ✅ LB IPAM, L2 or BGP       | —                                           |
| HTTP routing, auth, WAF, rate limits   | —                           | ✅                                          |
| Balancing across upstream pods         | —                           | ✅ with [DNS discovery](/service-discovery) |
| Flow visibility                        | ✅ Hubble                   | Access log, metrics and traces              |
| XDP                                    | ✅ owns the node interfaces | ❌ not built into the container image       |

Ophan's own [XDP filtering](/network-filtering) is for bare metal hosts only. The container
image is built without it, so it never competes with Cilium for an interface. On a bare
metal host that also runs Cilium, keep Ophan's firewall in software mode.

## Network policies

[`network-policy.yaml`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/cilium/network-policy.yaml)
limits Ophan to what it needs:

| Direction | Peer                      | Port                        | Why                                       |
| --------- | ------------------------- | --------------------------- | ----------------------------------------- |
| Ingress   | `world`, `cluster`        | `8080`                      | Client traffic                            |
| Ingress   | `host`                    | `9090`                      | Kubelet probes                            |
| Ingress   | Prometheus (`monitoring`) | `9090`, `GET /metrics` only | Metrics scraping                          |
| Egress    | `kube-dns`                | `53`                        | DNS discovery of the upstreams            |
| Egress    | `app: api`                | `8080`                      | Upstream servers                          |
| Egress    | OpenTelemetry Collector   | `4318`                      | [OTLP export](/observability#otlp-export) |

A second policy lets the `api` pods accept traffic only from Ophan. Adjust the labels to
your upstreams, monitoring and collector namespaces.

```sh
kubectl apply -f deploy/kubernetes/cilium/network-policy.yaml
```

- The DNS rule on port 53 lets Hubble show the lookups of [DNS discovery](/service-discovery).
- The HTTP rule on the admin port sends it through Cilium's proxy: Hubble shows every scrape
  and requests other than `GET /metrics` are refused. Avoid L7 rules on the traffic port
  `8080`; they would put a second proxy in front of every request.

## Exposing Ophan

[`load-balancer.yaml`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/cilium/load-balancer.yaml)
gives Ophan a `LoadBalancer` address from a `CiliumLoadBalancerIPPool` and announces it with
L2 announcements, with no cloud load balancer. It needs Cilium with LB IPAM and
`l2announcements.enabled=true`, or BGP instead of the L2 policy.

```sh
kubectl apply -f deploy/kubernetes/cilium/load-balancer.yaml
kubectl get service ophan-public
```

The Service uses `externalTrafficPolicy: Local` so the client address reaches Ophan
unchanged: the access log, rate limits and listener [network policies](/network-filtering)
see the real client. A `NodePort` Service works the same way.

## Hubble

Hubble shows the flows between the load balancer, Ophan and its upstreams. To follow one
request from end to end, use the trace id in Ophan's access log and spans:

```sh
hubble observe --pod default/ophan --protocol http
```

With [`tracing`](/observability#tracing) enabled Ophan forwards or starts a W3C trace and
injects `traceparent` towards the upstream, so Hubble's L7 flows, Ophan's spans and the
upstream logs share the trace id.

## Gateway API

Cilium ships its own Gateway API implementation. Ophan's Gateway API support is
[planned](/roadmap); until then, expose Ophan with the `LoadBalancer` Service above and
route inside Ophan's configuration.

## Next Steps

- [Deployment & Hot Reload](/deployment)
- [Linkerd](/linkerd)
- [Service Discovery](/service-discovery)
