---
title: Deployment & Hot Reload
description: Deploy with Docker, Kubernetes, Docker Swarm or system services, and reload config atomically
tags: ["operations"]
order: 701
---

Ophan runs as a container (Docker, Docker Swarm, Kubernetes) or as a system service
(systemd, LaunchDaemon). Ready-to-use manifests live in the repository:

| Path                                                                                                 | Content                                                         |
| ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| [`deploy/helm/ophan`](https://github.com/zsweiter/ophan/tree/main/deploy/helm/ophan)                 | Helm chart                                                      |
| [`deploy/kubernetes`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes)                 | Plain manifests (Deployment, Service, ConfigMap)                |
| [`deploy/swarm`](https://github.com/zsweiter/ophan/tree/main/deploy/swarm)                           | Docker Swarm stack with rolling updates                         |
| [`deploy/kubernetes/cilium`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/cilium)   | Cilium network policies and LoadBalancer, see [Cilium](/cilium) |
| [`deploy/kubernetes/linkerd`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes/linkerd) | Linkerd mesh setup, see [Linkerd](/linkerd)                     |

## Docker

```bash
# Maps host port 8080 to the gateway's HTTP listener (port 80)
docker run -p 8080:80 -p 9090:9090 \
  --log-opt max-size=10m --log-opt max-file=3 \
  -v ophan-config:/etc/ophan \
  -v ophan-www:/var/www \
  -v ophan-run:/run/ophan \
  ghcr.io/zsweiter/ophan:latest
```

The image is distroless: the static binary, CA certificates and the default configuration,
running as uid `65532`. It exposes port 80 (gateway) and port 9090 (admin listener). The
default gateway serves `/var/www` on port 80 and on the unix socket
`/run/ophan/ophan_gateway.sock`, for a proxy in front such as cloudflared, which must send the
client address in `X-Forwarded-For` (see [Behind Cloudflare Tunnel](#behind-cloudflare-tunnel)).

| Volume       | Content                                               |
| ------------ | ----------------------------------------------------- |
| `/etc/ophan` | Configuration; filled with the defaults when empty    |
| `/var/www`   | Static content                                        |
| `/run/ophan` | Unix sockets shared with other containers or the host |

### Logs and disk

The image writes the access log to stdout, one line per request. Docker's default `json-file`
log driver keeps every line on the host's disk with **no rotation**: under load that is
gigabytes in minutes. Rotate it per container (`--log-opt max-size=10m --log-opt max-file=3`,
as above) or for every container in `/etc/docker/daemon.json`:

```json
{
    "log-driver": "json-file",
    "log-opts": { "max-size": "10m", "max-file": "3" }
}
```

Writing the log is also work for the Docker daemon, outside the container's CPU limit: at
about 90k requests per second `dockerd` used half a core. When you do not need per-request
logs in Docker, remove `access_log` from the `logging` block. Kubernetes rotates container
logs itself (`containerLogMaxSize`, 10 MiB by default).

### Published ports

A port published with `-p` goes through `docker-proxy` when the client connects from the
host itself, which cost about 20% of the throughput and doubled the p99 latency against the
same container reached at its own address or through the Unix socket, and hides the client
address (Ophan sees the bridge gateway). For high traffic on a single host, run with
`--network host`, set `"userland-proxy": false` in `daemon.json`, or have the proxy in front
connect through `/run/ophan/ophan_gateway.sock`.

### What the image changes

The image is built with `--no-default-features`, that is **without the `upgrade` feature**:

- No PID file, no upgrade socket and no in-place binary upgrade: a new version is a new
  container. `-s/--signal`, `--update`, `--upgrade`, `--rollback` and `--doctor` are not available.
- `SIGHUP` (`docker kill -s HUP <container>`) still reloads the configuration in place.
  Changes that need a new process (listeners, gateways, the `admin`, `logging` or `tracing`
  blocks, listener TLS files) are logged and need a container restart.

Its default configuration (`/etc/ophan/master.conf`) is tuned for containers:

```hcl
master "ophan" {
    workers  = "auto"
    includes = "/etc/ophan/gateways/*.conf"

    logging {
        format = "json"
        output = "stderr"
        access_log { output = "stdout" }
    }

    admin {
        listen = "0.0.0.0:9090"
    }

    shutdown {
        drain_delay = "2s"
        timeout     = "3s"
    }

    reload {
        watch = "10s"
    }
}
```

- Process logs are JSON on stderr and the access log is on stdout, collected by
  `docker logs` or the log driver; nothing is written to disk.
- Metrics are on `:9090/metrics` and the probes on `:9090/livez`, `/readyz` and `/startupz`.
- The shutdown sequence gives 2s of drain, 3s for in-flight requests and up to 5s for the
  runtime shutdown, which fits the default 10 second `docker stop` timeout; raise
  `docker stop -t` (or `stop_grace_period`) when you raise these values.
- Configuration files are checked every 10 seconds and applied without a signal.

The binary is at `/bin/ophan` and the image declares `HEALTHCHECK --interval=5m --timeout=3s
--start-period=30s --start-interval=1s CMD ["ophan", "--probe"]`: the same binary asks the
ready probe of the running instance, so the image needs no HTTP client. During the first 30 seconds it checks every second, so the
container is `healthy` about a second after it starts instead of after the first 5 minute
interval (`--start-interval` needs Docker Engine 25 or later; older engines wait for the
interval). See
[Container health checks](/observability#container-health-checks). If you replace the
configuration, keep an `admin` block on port 9090 with the health probes enabled, or override
the health check.

The root filesystem can be read-only (`docker run --read-only`): ophan writes nothing outside
the mounted volumes when logs go to stdout/stderr.

## Graceful Shutdown

```hcl
master "ophan" {
    shutdown {
        drain_delay = "5s"    # default 0s
        timeout     = "20s"   # default 3s
    }
}
```

| Property      | Type       | Default | Description                                                                             |
| ------------- | ---------- | ------- | --------------------------------------------------------------------------------------- |
| `drain_delay` | `Duration` | `0s`    | Time ophan keeps serving after `SIGTERM` while reporting not ready                      |
| `timeout`     | `Duration` | `3s`    | Time in-flight requests get once the listeners are closed (rounded up to whole seconds) |

On `SIGTERM` or `SIGINT`:

1. The ready probe turns `503` and ophan keeps accepting connections for `drain_delay`,
   answering with `Connection: close` so keep-alive clients reconnect elsewhere. This covers
   the time the orchestrator or load balancer needs to stop routing to the instance. A second
   signal skips the rest of the delay.
2. The listeners close and in-flight requests get `timeout` to finish. The runtime waits for
   this full time.
3. The runtime shuts down, which takes up to 5 more seconds.

Termination therefore takes up to `drain_delay + timeout + 5s`. The grace period of the
orchestrator must be longer, or the process is killed mid-drain:

| Platform     | Setting                         |
| ------------ | ------------------------------- |
| Kubernetes   | `terminationGracePeriodSeconds` |
| Docker Swarm | `stop_grace_period`             |
| Docker       | `docker stop -t`                |
| systemd      | `TimeoutStopSec`                |

Long-lived connections (WebSocket, gRPC streams, server-sent events) are cut when the grace
period ends; clients must reconnect.

## Kubernetes

See [`deploy/kubernetes/ophan.yaml`](https://github.com/zsweiter/ophan/tree/main/deploy/kubernetes)
for a complete example and [`deploy/helm/ophan`](https://github.com/zsweiter/ophan/tree/main/deploy/helm/ophan)
for a Helm chart. The essentials:

```yaml
spec:
    terminationGracePeriodSeconds: 45 # > drain_delay + timeout + 5s
    securityContext:
        runAsNonRoot: true
        runAsUser: 65532
    containers:
        - name: ophan
          image: ghcr.io/zsweiter/ophan:0.2.1
          args: ["-c", "/etc/ophan/master.conf"]
          ports:
              - { name: http, containerPort: 8080 }
              - { name: admin, containerPort: 9090 }
          startupProbe:
              httpGet: { path: /startupz, port: admin }
              periodSeconds: 1
              failureThreshold: 30
          readinessProbe:
              httpGet: { path: /readyz, port: admin }
              periodSeconds: 2
              failureThreshold: 1
          livenessProbe:
              httpGet: { path: /livez, port: admin }
              periodSeconds: 10
          securityContext:
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              capabilities: { drop: ["ALL"] }
```

- **Probes** use the admin listener (see [Observability](/observability#health-probes)).
  They never depend on upstream health, so a failing backend does not restart the gateway
  pods.
- **Drain:** when a pod is deleted, Kubernetes sends `SIGTERM` and removes it from the
  Service endpoints at the same time. The `drain_delay` keeps the pod serving while kube-proxy,
  ingress controllers and cloud load balancers catch up; `/readyz` already reports
  `503`. A few seconds (`5s`) is typical.
- **Non-root ports:** with `capabilities: { drop: ["ALL"] }` the process cannot bind ports
  below 1024; listen on a port such as `8080` and map it in the Service.
- **ConfigMap reload:** mount the configuration as a directory (not with `subPath`, whose
  files are never updated) and enable `reload { watch = "10s" }`. Kubernetes swaps ConfigMap
  files through a symlink; the watcher compares modification time and content, so the swap
  is detected and applied like a `SIGHUP`. Changes that need a restart are logged once; roll
  the Deployment to apply them.
- **Backends:** use [DNS discovery](/service-discovery) on a headless Service
  (`api.default.svc.cluster.local:8080`) to balance across pods directly.

## Docker Swarm

Zero-downtime rolling updates need the new task healthy before the old one stops, and the
old one to drain. See
[`deploy/swarm/docker-stack.yml`](https://github.com/zsweiter/ophan/tree/main/deploy/swarm):

```yaml
services:
    ophan:
        image: ghcr.io/zsweiter/ophan:0.2.1
        ports:
            - { target: 8080, published: 80, protocol: tcp, mode: ingress }
        healthcheck:
            test: ["CMD", "ophan", "--probe"]
            interval: 5s
            timeout: 3s
            retries: 3
            start_period: 5s
        stop_grace_period: 35s # > drain_delay (5s) + timeout (20s) + 5s
        read_only: true
        logging:
            driver: json-file
            options: { max-size: 10m, max-file: "3" }
        deploy:
            replicas: 2
            update_config:
                order: start-first
                parallelism: 1
                delay: 5s
                monitor: 15s
                failure_action: rollback
            rollback_config:
                order: start-first
                parallelism: 1
```

- `order: start-first` starts the new task and waits for its health check before stopping
  an old one; `parallelism: 1` replaces one task at a time; `failure_action: rollback`
  returns to the previous version when the new task never becomes healthy.
- `start-first` needs ports in **ingress** mode (the routing mesh). With `mode: host` two
  tasks cannot bind the same port on one node: use `order: stop-first` and more than one
  node.
- `stop_grace_period` must exceed `drain_delay + timeout + 5s`. Long-lived WebSocket and gRPC
  streams are cut at the end of the grace period.
- Swarm configs are immutable: give a changed config a new name and redeploy, which rolls
  the tasks.
- Use `tasks.<service>:port` with [DNS discovery](/service-discovery) to reach every task of
  a backend service.

## Behind Cloudflare Tunnel

[cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)
opens an outbound tunnel to Cloudflare and forwards each request to Ophan, so the gateway
publishes no port. cloudflared reaches Ophan through a **Unix socket**, when both run on the
same host or share a volume, or through **TCP** otherwise.

|                 | Unix socket                                      | TCP                                                   |
| --------------- | ------------------------------------------------ | ----------------------------------------------------- |
| Where           | Same host, or containers sharing a volume        | Any network cloudflared can reach                     |
| Who can connect | Whoever can open the socket file (`permissions`) | Whoever reaches the port: restrict with `allowed_ips` |
| Client address  | Always taken from `real_ip_header`               | Taken from `real_ip_header` only for `allowed_ips`    |
| Overhead        | No TCP stack, no `docker-proxy`                  | A loopback or bridge connection per keep-alive        |

Cloudflare sends the client address in `CF-Connecting-IP`, a single address it overwrites on
every request, and also appends it to `X-Forwarded-For`; either works as `real_ip_header`.
`X-Forwarded-Proto` carries the scheme the client used.

### Unix socket

```hcl
listeners {
    listener "tunnel" {
        address     = "unix:/run/ophan/ophan_gateway.sock"
        protocols   = ["http1"]
        permissions = "0660"

        trusted_proxies {
            real_ip_header = "CF-Connecting-IP"
        }
    }
}
```

A Unix socket has no peer address, so `real_ip_header` is required and always read: a
request without it gets `400`. `permissions` is the mode of the socket file. Without it the socket is
`0600`: only the user ophan runs as can connect. `0660` also lets its group
connect, for a proxy like `cloudflared` that runs as another user of that group. `firewall` does not apply to sockets.

`/etc/cloudflared/config.yml`:

```yaml
tunnel: <TUNNEL-ID>
credentials-file: /etc/cloudflared/<TUNNEL-ID>.json

ingress:
    - hostname: api.example.com
      service: unix:/run/ophan/ophan_gateway.sock
    - service: http_status:404
```

With Docker, both containers mount the same volume at `/run/ophan`. The Ophan image and the
`cloudflare/cloudflared` image both run as uid `65532`, so `0660` is enough:

```yaml
services:
    ophan:
        image: ghcr.io/zsweiter/ophan:latest
        volumes:
            - ./ophan:/etc/ophan
            - ophan-run:/run/ophan

    cloudflared:
        image: cloudflare/cloudflared:latest
        command: tunnel --no-autoupdate --config /etc/cloudflared/config.yml run
        volumes:
            - ./cloudflared:/etc/cloudflared:ro
            - ophan-run:/run/ophan
        depends_on: [ophan]

volumes:
    ophan-run:
```

No `ports` are published: the only way in is the tunnel. On Kubernetes, run cloudflared as a
sidecar in the Ophan pod and share an `emptyDir` mounted at `/run/ophan` in both containers.

### TCP

On the same host, Ophan listens on loopback and trusts only cloudflared:

```hcl
listeners {
    listener "tunnel" {
        address   = "127.0.0.1:8080"
        protocols = ["http1"]

        trusted_proxies {
            allowed_ips    = ["127.0.0.1/32", "::1/128"]
            real_ip_header = "CF-Connecting-IP"
            on_untrusted   = "reject"
        }
    }
}
```

```yaml
ingress:
    - hostname: api.example.com
      service: http://127.0.0.1:8080
    - service: http_status:404
```

When cloudflared runs in another container or machine, Ophan listens on `0.0.0.0` and
`allowed_ips` is the network cloudflared connects from, such as a Compose network with a fixed
subnet:

```yaml
services:
    ophan:
        image: ghcr.io/zsweiter/ophan:latest
        volumes:
            - ./ophan:/etc/ophan
        networks: [tunnel]

    cloudflared:
        image: cloudflare/cloudflared:latest
        command: tunnel --no-autoupdate --config /etc/cloudflared/config.yml run
        volumes:
            - ./cloudflared:/etc/cloudflared:ro
        networks: [tunnel]

networks:
    tunnel:
        ipam:
            config:
                - subnet: 172.30.0.0/24
```

```hcl
listener "tunnel" {
    address = "0.0.0.0:80"

    trusted_proxies {
        allowed_ips    = ["172.30.0.0/24"]
        real_ip_header = "CF-Connecting-IP"
        on_untrusted   = "reject"
    }
}
```

with `service: http://ophan:80` in the cloudflared ingress.

Every container on that network passes `allowed_ips`. To trust only requests that went
through your Cloudflare zone, add a request header with a
[Transform Rule](https://developers.cloudflare.com/rules/transform/request-header-modification/)
(for example `X-Origin-Secret`) and require it:

```hcl
trusted_proxies {
    allowed_ips    = ["172.30.0.0/24"]
    real_ip_header = "CF-Connecting-IP"
    on_untrusted   = "reject"

    require_header {
        name  = "X-Origin-Secret"
        value = env("ORIGIN_SECRET")
    }
}
```

With `on_untrusted = "reject"`, a request without the header, or with another value, is
rejected. The value accepts `env()` and `file()` like any
[secret](/authentication#secret-values).

### Bare metal

On a host where Ophan runs as the [systemd service](#linux-service-systemd), install
cloudflared from Cloudflare's packages and create the tunnel once:

```bash
cloudflared tunnel login                              # authorizes the zone in the browser
cloudflared tunnel create ophan                       # writes ~/.cloudflared/<TUNNEL-ID>.json
cloudflared tunnel route dns ophan api.example.com    # CNAME api.example.com to the tunnel

sudo mkdir -p /etc/cloudflared
sudo cp ~/.cloudflared/<TUNNEL-ID>.json /etc/cloudflared/
```

**Through the Unix socket.** systemd creates `/run/ophan` for the `ophan` user, so the socket
goes there. Add the listener to a gateway file, such as `/etc/ophan/gateways/api.conf`:

```hcl
listener "tunnel" {
    address     = "unix:/run/ophan/ophan_gateway.sock"
    protocols   = ["http1"]
    permissions = "0660"

    trusted_proxies {
        real_ip_header = "CF-Connecting-IP"
    }
}
```

The socket belongs to `ophan:ophan` with mode `0660`. The unit that
`cloudflared service install` creates runs as root, which can open it; when cloudflared runs
as its own user, add that user to the `ophan` group:

```bash
sudo usermod -aG ophan cloudflared
```

`/etc/cloudflared/config.yml`:

```yaml
tunnel: <TUNNEL-ID>
credentials-file: /etc/cloudflared/<TUNNEL-ID>.json

ingress:
    - hostname: api.example.com
      service: unix:/run/ophan/ophan_gateway.sock
    - service: http_status:404
```

**Through TCP.** Ophan listens on loopback only, so nothing but local processes reaches it,
and trusts the address header only from there:

```hcl
listener "tunnel" {
    address   = "127.0.0.1:8080"
    protocols = ["http1"]

    trusted_proxies {
        allowed_ips    = ["127.0.0.1/32", "::1/128"]
        real_ip_header = "CF-Connecting-IP"
        on_untrusted   = "reject"
    }
}
```

```yaml
ingress:
    - hostname: api.example.com
      service: http://127.0.0.1:8080
    - service: http_status:404
```

When cloudflared runs on another machine of the private network, Ophan listens on that
network's address and `allowed_ips` holds only the cloudflared host, such as
`["10.0.0.5/32"]`, with `require_header` as above if other hosts share that network.

Then apply both:

```bash
ophan -t -c /etc/ophan/master.conf     # validate
sudo systemctl reload ophan            # new listener, no dropped connections
sudo cloudflared service install       # runs the tunnel with /etc/cloudflared/config.yml
sudo systemctl enable --now cloudflared
```

Port `80` and `443` can stay closed in the host firewall: every request arrives through the
tunnel.

## Multiple Replicas

<span class="status-badge badge-dev">In development</span>

Ophan runs with several replicas today, but each replica keeps its own in-memory state, so
some features still have limitations across replicas. Shared state between replicas is in
development; until it lands, with more than one replica:

- **Rate limiting:** counters are per replica, so the effective limit is about
  `replicas × rate`, and counters reset on restart.
- **DPoP replay detection:** the replay cache is per replica. A DPoP proof replayed against
  another replica is **not** detected. For security-sensitive setups, route DPoP-protected
  routes to a single replica or use sticky routing until replicas share their state.
- **JWKS and static file caches** are filled independently by each replica.
- **Upstream health** is checked by each replica on its own; replicas may briefly disagree on
  which backends are healthy.

Sharing this state is in development, with no external store: the replicas keep it in
memory and synchronize it among themselves, with a consensus protocol (Raft) or a gossip
protocol of their own. The limiter counters and the DPoP replay cache come first. An external
store (Redis/Valkey) is planned for later, not for this first version; see the
[roadmap](/roadmap).

To be ready for it, a limiter policy can already set a [`key_seed`](/rate-limiting#key_seed)
shared by every replica, so all of them derive the same key for the same client. The
limiter's windows and the circuit breaker's ejection times are kept in milliseconds since
the UNIX epoch, which mean the same on every replica.

## Bare Metal & Virtual Machines

The packages and release archives are built with the default `upgrade` feature, which
provides the PID file, `ophan -s <signal>`, `ophan --update`/`--upgrade`/`--rollback`, `ophan --doctor`, systemd
notify and the zero-downtime binary upgrade described below.

### Debian / Ubuntu (.deb)

```bash
VERSION=0.1.32
ARCH=$(dpkg --print-architecture)      # amd64 or arm64
curl -fLO "https://github.com/zsweiter/ophan/releases/download/v${VERSION}/ophan_${VERSION}_${ARCH}.deb"
sudo apt install "./ophan_${VERSION}_${ARCH}.deb"
sudo systemctl start ophan
```

The package (glibc 2.28 or newer: Debian 10+, Ubuntu 18.10+) installs the binary in `/usr/bin`,
the configuration in `/etc/ophan` (kept on upgrades) and an enabled `ophan` systemd unit.
Installing a newer package reloads the service, which hands its listeners over to the new
binary without downtime.

### Linux Service (systemd)

```bash
# The stub contains @SBINDIR@/@CONFIGDIR@ placeholders — substitute them first
sudo sed -e 's|@SBINDIR@|/usr/local/bin|g' -e 's|@CONFIGDIR@|/etc/ophan|g' \
    ophan-*/stubs/systemd.service | \
    sudo tee /etc/systemd/system/ophan.service > /dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now ophan
```

#### Service user

The systemd unit runs the gateway as the system user `ophan`, created by the package and by
the install script, with `CAP_NET_BIND_SERVICE` as its only privilege (ports 80/443) and
`NoNewPrivileges`. systemd creates `/run/ophan` and `/var/log/ophan` for it, and `/etc/ophan`
is readable by the `ophan` group. Files the gateway must read, such as TLS keys, need that
group too:

```bash
sudo chown root:ophan /etc/ophan/certs/key.pem
sudo chmod 640 /etc/ophan/certs/key.pem
```

### macOS Service (LaunchDaemon)

```bash
sudo sed -e 's|@SBINDIR@|/usr/local/bin|g' -e 's|@CONFIGDIR@|/etc/ophan|g' \
    ophan-*/stubs/io.ophan.ophan.plist | \
    sudo tee /Library/LaunchDaemons/io.ophan.ophan.plist > /dev/null
sudo launchctl bootstrap system /Library/LaunchDaemons/io.ophan.ophan.plist
```

## Configuration Layout

```
/etc/ophan/
├── master.conf            # Main configuration
├── certs/
│   ├── cert.pem
│   └── key.pem
└── gateways/
    └── *.conf             # Included configurations
```

The main `master` block supports `includes` for splitting configuration into multiple files:

```text
master "ophan-01" {
    workers  = "auto"
    pid      = "/var/run/ophan/ophan.pid"
    includes = "/etc/ophan/gateways/*.conf"

    logging {
        output = "/var/log/ophan/error.log"
    }
}
```

### Secrets

Keep secrets out of the configuration files with `env("NAME")` or `file("path")`. When `NAME` is not set, Ophan reads the file named by `NAME_FILE`, so Docker secrets (`/run/secrets/...`) and Kubernetes Secrets mounted as volumes work without wrapper scripts. Both take an optional format: `utf8` (default), `base64` or `base64url`. Secrets are read when the configuration loads, so a secret file rotated in place takes effect on the next reload. See [Secret values](/authentication#secret-values).

## Hot Reload

Ophan supports atomic configuration reload without dropping connections. Send a SIGHUP signal to trigger a reload:

```bash
sudo systemctl reload ophan      # or: kill -HUP $(cat /var/run/ophan/ophan.pid)
```

Routes, upstreams and policies are swapped in place; in-flight requests finish on the old
configuration. Backends that did not change keep their health state and rate-limit counters
of unchanged policies are kept.

When listeners, gateways, the `admin`, `logging` or `tracing` blocks change, a TLS certificate,
key or client CA file changed on disk, or the binary was replaced, the reload hands over to a
new process instead (see below). Builds without the `upgrade` feature, such as the container
image, cannot hand over: they log the reason and keep the current configuration until
restarted. A renewed certificate written over the same file name is picked up by a
plain reload:

```bash
sudo certbot renew --deploy-hook "systemctl reload ophan"
```

To hand everything over to a new process even when nothing changed:

```bash
sudo ophan -s reload --all       # or: kill -USR2 $(cat /var/run/ophan/ophan.pid)
```

### Watching the configuration files

```hcl
master "ophan" {
    reload {
        watch = "10s"     # or false (default)
    }
}
```

With `watch`, ophan checks its configuration files (the master file and every included
file) at that interval and applies changes like a `SIGHUP`. A file counts as changed when its
modification time **or** its content changed, so the symlink swap of a Kubernetes ConfigMap
is detected. A change that cannot be applied in place is logged once (it is not handed over
to a new process, even with the `upgrade` feature; send `SIGHUP` or restart). An invalid file
is logged and the running configuration is kept.

The last applied reload is exported as `ophan_config_last_reload_success_timestamp_seconds`.

## Upgrade

```bash
sudo ophan --update              # newest release without breaking changes
sudo ophan --upgrade             # newest release; asks before breaking changes
sudo ophan --upgrade 0.1.32      # a given version
sudo ophan --rollback            # back to the binary the last update replaced
ophan --update --check           # only report; exit 1 when there is a release to install
```

| Command              | Installs                                                                                                                             |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `--update`           | The newest release compatible with the installed one: the same minor while ophan is 0.x (`0.2.3` → `0.2.9`), the same major from 1.0 |
| `--upgrade [latest]` | The newest release, even with breaking changes                                                                                       |
| `--upgrade X.Y.Z`    | That release, also an older one or a pre-release                                                                                     |
| `--rollback`         | The binary the last install replaced                                                                                                 |

Drafts and pre-releases are never picked by `--update` or `--upgrade latest`. `--update`
also tells when a newer release with breaking changes is available.

Before installing a release with breaking changes (another minor while 0.x, another major
from 1.0, in either direction), `--upgrade` shows the link to its release notes and asks.
Without a terminal, as in a script or a timer, it refuses unless `--yes` is passed.

Each install downloads the release for this platform, verifies its SHA-256, checks that the
new binary reports the expected version and accepts the current configuration, and replaces
the binary atomically, keeping the previous one as `ophan.old`. Then it reloads the running
instance (`SIGHUP`). `--rollback` swaps `ophan.old` back the same way, after checking that it
accepts the current configuration; the replaced binary becomes `ophan.old`, so a second
rollback undoes the first.

`--check` only reports what `--update` or `--upgrade` would install and exits `1` when there
is something, `0` when ophan is up to date, so a monitoring check or a timer can use it.

Installations managed by dpkg, Homebrew or a container are left to those tools.

## Zero-downtime Upgrade

A reload (`SIGHUP`, `systemctl reload ophan` or `ophan -s reload`) hands the listeners over
to a new process when the binary on disk was replaced (by `ophan --update`, `--upgrade`, `--rollback`, a package or a
copy), when listeners, gateways or the `admin`, `logging` or `tracing` blocks changed, or when the TLS files of a
listener changed; `ophan -s reload --all` (`SIGUSR2`) always does. The new binary first has
to accept the current configuration; if it does not, the running process keeps serving and
logs the reason. The new process receives the listening sockets, and the old one stops
accepting and drains its in-flight requests. For a few seconds both accept connections, so a
client may still get the previous certificate right after a renewal.

Under systemd the unit runs with `Type=notify`: the new process reports itself as the main
process, so systemd follows the upgrade instead of restarting the service.

## Shutdown

`SIGTERM` and `SIGINT` drain and stop the gateway as described in
[Graceful Shutdown](#graceful-shutdown). With the defaults (`drain_delay = "0s"`,
`timeout = "3s"`) the listeners close immediately and in-flight requests get 3 seconds.

## Directory Layout

```
/var/log/ophan/        # Logs, when `logging { output }` points there (owned by ophan)
/var/www/html/         # Static file root (index.html + favicon.svg)
/run/ophan/            # PID file and upgrade socket (created by systemd for ophan)
```

## Next Steps

- [Observability](/observability)
- [Configuration Reference](/configuration)
