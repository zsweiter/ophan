---
title: Backend Pools & Load Balancing
description: Define upstream clusters and balance traffic across servers
tags: ["upstreams"]
order: 500
---

Ophan distributes traffic across backend servers using configurable load balancing algorithms. Load balancing is a property of the **upstream**, not the route.

> **⚠️ In development** — Balancing strategies are being implemented.

---

## Minimal Upstream

```hcl
upstreams {
    upstream "api" {
        static_servers = ["127.1.0.2:8080"]
    }
}
```

## Full Upstream

```hcl
upstreams {
    upstream "api" {
        balance_strategy = "round_robin"
        static_servers = [
            "api-1:8080",
            {
                address = "api-2:8080"
                weight  = 50
            }
        ]

        # TLS towards the servers (see Upstream TLS)
        tls {
            sni  = "api.internal"
            ca   = "/etc/ophan/certs/internal-ca.pem"
            cert = "/etc/ophan/certs/gateway.pem"     # client certificate (mTLS)
            key  = "/etc/ophan/certs/gateway-key.pem"
        }

        # Planned
        health_check {
            path                = "/health"
            interval            = "10s"
            timeout             = "2s"
            healthy_threshold   = 2
            unhealthy_threshold = 3
        }

        # Planned
        circuit_breaker {
            consecutive_failures   = 5
            ejection_time          = "30s"
            max_ejection_percent   = 50
        }
    }
}
```

## Balancing Strategies

| Strategy            | Description                                                 |
| ------------------- | ----------------------------------------------------------- |
| `round_robin`       | Distributes requests sequentially across servers (default)  |
| `ip_hash`           | Routes requests from the same client IP to the same server  |
| `least_connections` | Sends requests to the server with fewest active connections |

| Strategy            | Type    | Adapts to load |
| ------------------- | ------- | -------------- |
| `round_robin`       | Static  | No             |
| `ip_hash`           | Static  | No             |
| `least_connections` | Dynamic | Yes            |

- Use **static** strategies when servers are similar and traffic is predictable.
- Use **dynamic** (`least_connections`) when request cost varies or capacity is uneven.

## Weighted Balancing

Servers can carry a weight to control traffic distribution. Higher weights receive proportionally more traffic:

```hcl
static_servers = [
    "srv-1:8080",
    { address = "srv-2:8080", weight = 50 },
    { address = "srv-3:8080", weight = 100 }
]
```

## Server List

`static_servers` accepts a list of plain addresses and/or objects:

| Variant         | Example                                   |
| --------------- | ----------------------------------------- |
| Plain address   | `"api-1:8080"`                            |
| Weighted object | `{ address = "api-2:8080", weight = 50 }` |

## Simple Upstream

For a single backend server:

```hcl
upstream "example" {
    static_servers = ["localhost:4040"]
}
```

## Upstream TLS

A server address with `https://` is reached over TLS, verified against the system trust
store with its host name. The `tls` block turns TLS on for every server of the upstream and
configures it:

```hcl
upstream "payments" {
    static_servers = ["10.0.0.5:8443", "10.0.0.6:8443"]

    tls {
        sni      = "payments.internal"                 # name sent in SNI and verified
        ca       = "/etc/ophan/certs/internal-ca.pem"  # trust this CA instead of the system store
        cert     = "/etc/ophan/certs/gateway.pem"      # client certificate (mTLS)
        key      = "/etc/ophan/certs/gateway-key.pem"
        versions = ["TLS1.2", "TLS1.3"]                # ["TLS1.3"] requires TLS 1.3
        verify   = true                                # false: no certificate check (testing only)
    }
}
```

| Property   | Type      | Default                  | Description                                                    |
| ---------- | --------- | ------------------------ | -------------------------------------------------------------- |
| `sni`      | `String`  | Host of each address     | Server name sent in SNI and checked against the certificate    |
| `ca`       | `String`  | System trust store       | PEM bundle of the CAs that sign the server certificates        |
| `cert`     | `String`  | —                        | Client certificate chain presented to the servers (mTLS)       |
| `key`      | `String`  | —                        | Private key of `cert`; `cert` and `key` go together            |
| `versions` | `Array`   | `["TLS1.2", "TLS1.3"]`   | Lowest allowed version                                         |
| `verify`   | `Boolean` | `true`                   | Verify the certificate chain and the server name               |

- Servers given by IP need `sni` (the name in their certificate) unless `verify = false`.
- The files are loaded and checked when the configuration is loaded, also by `ophan -t`: an
  unreadable file, a malformed PEM or a key that does not belong to `cert` rejects it.
- A reload (`SIGHUP`) picks up renewed files even under the same name, without a new process.
- Health checks of TLS servers only check that the port accepts connections.
- `verify = false` logs a warning; use it only against test servers.

## Circuit Breaking <span class="status-badge badge-planned">Planned</span>

```hcl
circuit_breaker {
    consecutive_failures = 5
    ejection_time        = "30s"
    max_ejection_percent = 50
}
```

Failures eject the server from the pool temporarily, protecting the cluster during outages.

## Next Steps

- [Service Discovery](/service-discovery)
- [Health Checks & Resiliency](/health-checks)
- [Configuration Reference](/configuration)
