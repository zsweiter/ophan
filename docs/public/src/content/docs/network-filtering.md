---
title: Network Filtering (XDP & Software Mode)
description: Layer 4 traffic filtering with eBPF/XDP and a user-space fallback
tags: ["ingress"]
order: 201
---

Ophan filters traffic at **Layer 4** (before TLS termination and HTTP parsing) to drop malicious traffic as early and cheaply as possible.

> **⚠️ In development** — The XDP program and software-mode filter are actively being built.

---

## Two Execution Modes

| Mode              | Where it runs | When to use                                                             |
| ----------------- | ------------- | ----------------------------------------------------------------------- |
| **XDP / eBPF**    | In the kernel | Dedicated NICs, bare metal, privileged containers                       |
| **Software Mode** | User space    | Shared hosting, restricted containers, legacy kernels, unsupported NICs |

### XDP / eBPF

Enabled per listener with `firewall { iface = ... }` (see [XDP acceleration](#xdp-acceleration-iface)).
The preferred model executes directly inside the network driver:

- Zero socket allocation
- Zero context switches
- Zero user-space wakeups
- Predictable latency

Typical structures: `BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_LPM_TRIE`, LRU hash maps, per-CPU maps. Complexity stays constant for most operations.

### Software Mode

The listener `firewall` always runs in user space, after the connection is accepted and
before the TLS handshake. It is the only filter when `iface` is not set or XDP cannot be
attached, and it stays active behind XDP.

---

## Policy Model

Traffic targeting a monitored port is classified in three steps, all handled in-kernel:

1. **Listener lookup** — a map from destination port to its default `ListenerPolicy` (`ALLOW` pass / `DENY` drop).
2. **Per-port rule lookup** — LPM tries (`PORT_RULES_V4`, `PORT_RULES_V6`) store explicit `PASS`/`DROP` rules keyed by `port + client_ip/CIDR`.
3. **Fallback** — an explicit rule wins; otherwise the listener's `default_action` decides. Ports without a listener entry are passed.

```hcl
Packet
  → classify EtherType (IPv4, IPv6, VLAN/QinQ unwrap, ARP)
  → listener lookup by dst port
  → explicit per-port rule? (LPM trie)
  → listener default (ALLOW | DENY)
  → XDP_PASS | XDP_DROP
```

### Ethernet Frame Handling

| EtherType       | Action                                                           |
| --------------- | ---------------------------------------------------------------- |
| `ARP`           | Always passed (required for L2 resolution)                       |
| `IPv4`          | Passed/dropped by `evaluate_ingress_v4`                          |
| `IPv6`          | Passed/dropped by `evaluate_ingress_v6`                          |
| `VLAN` / `QinQ` | Unwrapped (up to 2 nested tags) to find the real inner EtherType |
| Anything else   | Passed through unmodified                                        |

### Parse Safety

- Length checks on every header access
- IPv4: never assume `IHL = 20`, reject truncated headers, explicit fragment policy
- IPv6: walk extension headers with a hard hop limit (max 8); fragmented/ESP passed without port classification
- **Never treat "failed parsing" as an implicit allow**

---

## Configuration

Each listener has two independent blocks:

| Block             | Layer | Question it answers                        | Used by                       |
| ----------------- | ----- | ------------------------------------------ | ----------------------------- |
| `firewall`        | L4    | Who may open a connection to this listener | Connection acceptance         |
| `trusted_proxies` | L7    | Who the client is once connected           | Rate limiting, logs, upstream |

```hcl
listener "public" {
    address = "0.0.0.0:443"

    # Connection access control
    firewall {
        allow = []                     # empty = everyone
        deny  = ["203.0.113.0/24"]
    }

    # Original client address
    trusted_proxies {
        allowed_ips    = ["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"]
        real_ip_header = "CF-Connecting-IP"
        on_untrusted   = "degrade"     # degrade | reject
    }
}
```

### `firewall`

Evaluated against the socket address, never against a header:

1. an address in `deny` is rejected;
2. if `allow` is not empty, only its networks get in;
3. everyone else gets in.

### XDP acceleration (`iface`)

`iface` loads the `firewall` rules into an XDP program on the given network interfaces, so
rejected clients are dropped in the driver before the kernel allocates a socket for them:

```hcl
listener "public" {
    address = "0.0.0.0:443"

    firewall {
        allow = ["10.0.0.0/8"]
        deny  = ["10.0.0.66/32"]
        iface = "eth0"                 # or ["eth0", "eth1"]
    }
}
```

- `iface` names a network interface (`ip link` lists them), not an address: the listener still
  binds `address`. Use the interface the clients arrive on; `lo` only sees local traffic.
- It only applies to TCP listeners. A Unix socket has no network interface.
- It needs `allow` or `deny`; without rules nothing is attached.
- The program matches packets by **destination port**, on every address of the interface.
  Every TCP listener on that port must have the same `firewall` (`allow`, `deny` and `iface`),
  otherwise the configuration is rejected. TCP and UDP packets to the port are both filtered.
- Rules follow hot reloads. During a zero-downtime upgrade the old process detaches its
  program and the new one attaches its own; the software firewall covers the moment between.

#### Fallback to software

XDP is an accelerator, never the only check. When it cannot be attached, Ophan logs a warning
and the listener keeps the software firewall:

| Situation                                         | When                       | Warning                                                                                          |
| ------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------ |
| Not Linux (macOS, Windows)                        | Config load and `ophan -t` | `firewall.iface needs Linux (XDP), the firewall runs in software`                                |
| Binary built without XDP                          | Config load and `ophan -t` | ``firewall.iface needs a build with XDP support (feature `xdp`)``                                |
| Missing privileges, unknown interface, old kernel | Startup and reload         | `XDP firewall not attached to <iface>: <cause>; the listener firewall keeps running in software` |

The program is attached in the network driver (`native`) when the driver supports XDP, and
in the kernel network stack (`generic`) otherwise.

#### Requirements

- Linux; kernel 5.9 or newer is recommended.
- A binary built with XDP: `cargo build --release --features xdp`, which needs the nightly
  toolchain with `rust-src` and [`bpf-linker`](https://github.com/aya-rs/bpf-linker) to compile
  the eBPF program.
- `CAP_BPF` and `CAP_NET_ADMIN` (`CAP_SYS_ADMIN` on kernels before 5.8). Under systemd, add them
  with a drop-in, keeping the ones the unit already grants:

```bash
sudo systemctl edit ophan
```

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN
```

- In Docker: `--network host --cap-add BPF --cap-add NET_ADMIN`. On a bridge network the
  program only sees the container's own interface.

Check that it is attached with `ip link show dev eth0` (`xdp` or `xdpgeneric` in the output)
or `sudo bpftool net`.

#### Rule precedence

In the kernel the most specific network wins, so a `deny` inside an `allow` is dropped. When an
`allow` is inside a broader `deny`, XDP lets the packet through and the software firewall
rejects the connection, because `deny` always wins there.

### `trusted_proxies`

`real_ip_header` is read **only** from peers in `allowed_ips`. Multi-hop headers
(`X-Forwarded-For`, `Forwarded`) are read from the right: trusted hops are skipped and the
first untrusted address is the client. Entries a client adds on the left are ignored.

| `on_untrusted`      | Peer in `allowed_ips`         | Any other peer                                  |
| ------------------- | ----------------------------- | ----------------------------------------------- |
| `degrade` (default) | Address from `real_ip_header` | Its socket address; the header is ignored       |
| `reject`            | Address from `real_ip_header` | Connection rejected, with or without the header |

Use `degrade` when the listener is reachable from the internet as well as through the edge;
use `reject` when only the edge (Cloudflare, a load balancer) should reach it.

### Requiring a header from the edge

CDN egress ranges (CloudFront, Azure Front Door, Fastly, Cloudflare) are shared by every
customer of the CDN: anyone can create their own distribution pointing at your origin and get
through `allowed_ips`. `require_header` makes a peer trusted only on requests that also carry a
header with an exact value, such as the `X-Azure-FDID` of your Front Door profile or a secret
your CDN adds to every origin request:

```hcl
trusted_proxies {
    allowed_ips    = ["147.243.0.0/16"]      # AzureFrontDoor.Backend
    real_ip_header = "X-Forwarded-For"
    on_untrusted   = "reject"

    require_header {
        name  = "X-Azure-FDID"
        value = "a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1"
    }
}
```

The header must appear exactly once with that value; it is compared in constant time. A
request that fails the check is handled as one from an untrusted peer: with `reject` it gets
`403`, with `degrade` its socket address is the client and the forwarding headers are ignored.
On a Unix socket listener it gets `403`. The header is forwarded to the upstream unchanged.

### Scheme behind a TLS-terminating edge

When a load balancer or CDN terminates TLS and reaches ophan over plain HTTP, ophan sees
`http` unless the edge is a trusted proxy: `X-Forwarded-Proto` is read only from peers in
`allowed_ips`. Everything that depends on the scheme the client used then sees `http`:

- WebSocket handshakes from the same site get `403`: the browser sends
  `Origin: https://app.example.com`, and ophan compares it with `http://app.example.com`
  (see [Routing](/routing#websocket));
- DPoP proofs fail, because their `htu` names `https://` (see [DPoP](/dpop));
- the upstream receives `X-Forwarded-Proto: http`.

Declare the edge in `trusted_proxies` instead of relaxing these checks.

### Unix socket listeners

A Unix socket has no peer address. Access is restricted with the socket file mode, and the
client address always comes from the header:

```hcl
listener "tunnel" {
    address     = "unix:/run/ophan/edge.sock"
    permissions = "0660"

    trusted_proxies {
        real_ip_header = "CF-Connecting-IP"   # required
    }
}
```

A request without a valid `real_ip_header` gets `400`. `require_header` also applies here.

### Validation

These configurations are rejected when the configuration is loaded:

- `real_ip_header` without `allowed_ips` on a TCP listener (the header would never be read);
- `on_untrusted = "reject"` without `allowed_ips` (every connection would be rejected);
- `0.0.0.0/0` or `::/0` in `allowed_ips` (anyone could forge the client address);
- `require_header` without `allowed_ips` on a TCP listener, or without a `name` or a non-empty
  `value`;
- a Unix socket listener without `real_ip_header`, or with `firewall` or `allowed_ips`;
- an `iface` that is not a valid interface name, or two TCP listeners on the same port with a
  different `firewall` when one of them sets `iface`;
- `permissions` on a TCP listener;
- two listeners with the same `address`.

### Where the rules are enforced

| Listener     | `firewall` and `on_untrusted = "reject"`                           |
| ------------ | ------------------------------------------------------------------ |
| With `iface` | `firewall` also in the driver (XDP), before the TCP handshake      |
| TCP with TLS | After accept, before the TLS handshake (the connection is dropped) |
| Plain TCP    | When each request arrives (`403`)                                  |
| Unix socket  | Not applicable; use `permissions`                                  |

A listener is identified by its full `address`. A connection is matched to the listener bound
to its local address, or to the `0.0.0.0` / `[::]` listener on the same port. Rules follow
hot reloads.

### Headers sent to the upstream

| Header              | Value                                                                                                            |
| ------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `X-Forwarded-For`   | The peer address, appended to the received value only when the peer is a trusted proxy                           |
| `X-Real-IP`         | The resolved client address                                                                                      |
| `X-Forwarded-Proto` | `https` or `http` (kept from a trusted proxy)                                                                    |
| `X-Forwarded-Host`  | The original `Host` (kept from a trusted proxy)                                                                  |
| `X-Request-Id`      | The request id: kept from a trusted proxy, generated otherwise (see [Observability](/observability#request-ids)) |

### Deprecated `network_policy`

The previous `network_policy` block is still accepted with a warning and maps to the new blocks:

| `network_policy`                          | New                                    |
| ----------------------------------------- | -------------------------------------- |
| `allowed_ip_ranges` / `blocked_ip_ranges` | `firewall.allow` / `firewall.deny`     |
| `proxy_allowed_ips`                       | `trusted_proxies.allowed_ips`          |
| `real_ip_header`                          | `trusted_proxies.real_ip_header`       |
| `policy = "degrade" \| "deny"`            | `on_untrusted = "degrade" \| "reject"` |

It cannot be combined with `firewall` or `trusted_proxies` in the same listener, and it is
not accepted at gateway level.

---

## Adaptive Reputation <span class="status-badge badge-planned">Planned</span>

Layer 7 intelligence (WAF) will feed back into Layer 4: when a client exceeds a risk threshold, its IP is promoted into an XDP map with a TTL, so subsequent packets are dropped in-kernel before they ever reach user space.

```hcl
HTTP Request → L7 Inspection → Reputation Score ≥ threshold
        → insert IP into eBPF map → future packets XDP_DROP
```

## Next Steps

- [Listeners & TLS/mTLS](/listeners)
- [WAF](/waf)
- [Configuration Reference](/configuration)
