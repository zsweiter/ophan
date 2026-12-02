---
title: Service Discovery (Active & Passive)
description: Static servers, DNS discovery, and planned discovery drivers
tags: ["upstreams"]
order: 501
---

Ophan resolves upstream servers from a **static** list or through **active DNS discovery**. Kubernetes and Consul drivers, and passive discovery (external registration), are planned.

> **Note:** Static servers and DNS discovery are available; the Kubernetes and Consul drivers and passive discovery are planned.

---

## Static Discovery

Backend servers are defined explicitly in the configuration:

```hcl
upstreams {
    upstream "api" {
        static_servers = [
            "10.0.1.10:4040",
            { address = "10.0.1.11:8080", weight = 50 }
        ]
    }
}
```

## Single Server

```hcl
upstream "example" {
    static_servers = ["localhost:4040"]
}
```

---

## DNS Discovery

Ophan resolves a DNS name and keeps the servers of the upstream equal to its A and AAAA
records:

```hcl
upstream "api" {
    balance_strategy = "round_robin"

    discovery {
        driver           = "dns"
        dns              = "api.default.svc.cluster.local:8080"
        refresh_interval = "10s"
    }
}
```

| Property           | Type       | Required | Description                                            |
| ------------------ | ---------- | -------- | ------------------------------------------------------ |
| `driver`           | `String`   | Yes      | `dns`. `kubernetes` and `consul` are rejected as not supported yet |
| `dns`              | `String`   | Yes      | `name:port`; the port is required                      |
| `refresh_interval` | `Duration` | No       | How often to resolve again. Default `10s`, minimum `1s` |

`discovery` and `static_servers` are mutually exclusive, and an upstream needs one of them.

### Behavior

- The name is resolved with the system resolver (`/etc/resolv.conf`, including search
  domains), at startup and then every `refresh_interval`. Every A and AAAA record becomes a
  server on the given port.
- Servers whose address is still returned keep their health state and counters; new
  addresses are added.
- A server whose address is no longer returned stops receiving new requests and is
  **drained**: its in-flight requests finish, and it is tracked for two refresh intervals,
  or while it still has requests in flight (at most 10 minutes). If the address comes back
  in that time, the same server returns with its health state, so a name that briefly
  returns fewer records does not reset the health checks.
- When the lookup fails, times out (5s) or returns no address, the current servers are
  kept: discovery never empties an upstream. The lookup is retried with a backoff of 1s,
  2s, 4s… up to `refresh_interval`, then every `refresh_interval` again after a success. If
  the name does not resolve at startup, the upstream starts without servers and gets them
  within a second of the name resolving; until then its requests get `503`.
- Discovered servers use HTTP/1.1 with weight `1`. With an upstream `tls` block and no `sni`,
  the DNS name is sent as SNI and verified against the certificate.
- [Active health checks](/health-checks) apply to discovered servers like to static ones.
- A reload that keeps the same `dns` name and `tls` settings keeps the discovered servers.
- Every refresh is counted in `ophan_discovery_refreshes_total{gateway,upstream,outcome}`,
  with `outcome` `updated`, `unchanged`, `empty` or `failed`, and
  `ophan_discovery_endpoints{gateway,upstream,state}` gives the servers `active` and
  `draining` (see [Observability](/observability#exported-metrics)).

### Use cases

| Platform                    | `dns` value                                  |
| --------------------------- | -------------------------------------------- |
| Kubernetes headless Service | `"api.default.svc.cluster.local:8080"`       |
| Docker Swarm                | `"tasks.api:8080"` (one record per task)     |
| Docker Compose              | `"api:8080"` (the service name)              |

In Kubernetes, use a **headless** Service (`clusterIP: None`) so the name returns one record
per ready pod; a regular Service name returns only its ClusterIP. In Swarm, `tasks.<service>`
returns the task IPs, while `<service>` returns the virtual IP.

> **Service mesh:** with Linkerd, point a static server at the ClusterIP Service
> (`static_servers = ["api.default.svc.cluster.local:8080"]`) instead of using DNS discovery
> on a headless Service, so Linkerd keeps balancing the requests. See [Linkerd](/linkerd).

## Kubernetes & Consul Drivers <span class="status-badge badge-planned">Planned</span>

Drivers reading Kubernetes EndpointSlices and the Consul catalog directly are planned. Until
then, `driver = "kubernetes"` and `driver = "consul"` are rejected at load time.

## Passive Discovery <span class="status-badge badge-planned">Planned</span>

Servers register themselves with the gateway via a registry, optionally secured with mTLS or API keys:

```hcl
upstream "api" {
    registry {
        driver = "..."
        security "mtls" {
            cert = "/etc/certs/upstream/public.pem"
            key  = "/etc/certs/upstream/private.key"
            client_ca = "/etc/certs/upstream/ca.pem"
        }

        # security "api-key" {
        #     key  = "base64_secret_key"
        #     algo = "HMAC"   # RSA, Ed25519
        # }
    }
}
```

## Next Steps

- [Backend Pools & Load Balancing](/load-balancing)
- [Health Checks & Resiliency](/health-checks)
- [Configuration Reference](/configuration)