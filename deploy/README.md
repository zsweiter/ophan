# Deploying Ophan

| Directory              | Target                                                            |
| ---------------------- | ----------------------------------------------------------------- |
| `kubernetes/`          | Plain manifests for Kubernetes and K3s (`kubectl apply -f`)       |
| `helm/ophan/`          | Helm chart with the same defaults, configurable through values    |
| `swarm/`               | Docker Swarm stack with zero-downtime rolling updates             |
| `kubernetes/cilium/`   | Cilium network policies and a LoadBalancer from Cilium LB IPAM    |
| `kubernetes/linkerd/`  | Linkerd mesh: pod annotations and a mesh-balanced upstream        |

All of them use the container image, built without the `upgrade` feature: there is no PID
file and no in-place binary upgrade, a new version is a new container. Logs go to
stderr (JSON) and the access log to stdout.

## What every target relies on

- **Admin listener on port 9090**: `/metrics` and the `/livez`, `/readyz` and
  `/startupz` probes. The probes report the process, never the upstreams.
- **Drain on termination**: on `SIGTERM` ophan reports not ready, keeps serving for
  `shutdown { drain_delay }` with `Connection: close`, then gives in-flight requests
  `shutdown { timeout }`. The orchestrator grace period (`terminationGracePeriodSeconds`,
  `stop_grace_period`) must exceed `drain_delay + timeout + 5s`.
- **DNS discovery**: upstreams find their servers with `discovery { driver = "dns" }`, a
  headless Service in Kubernetes (`api.default.svc.cluster.local:8080`) or
  `tasks.<service>` in Swarm. With Linkerd, point a static server at the ClusterIP Service
  instead, so Linkerd keeps balancing.
- **Port 8080 for traffic**: the pods drop every capability, so the listener uses a port
  above 1024.

## Kubernetes

```sh
kubectl apply -f deploy/kubernetes/example-api.yaml   # optional backend
kubectl apply -f deploy/kubernetes/ophan.yaml
```

Gateway files are mounted as a directory, so ConfigMap updates reach the pods and
`reload { watch = "10s" }` applies them without a restart. The master file is mounted with
`subPath`: changing it needs a rollout (`kubectl rollout restart deployment/ophan`).

## Helm

```sh
helm install edge deploy/helm/ophan -f my-values.yaml
```

Put the gateway files under `gateways:` in the values. Changes to `master:` roll the pods
(the master file checksum is a pod annotation); changes to `gateways:` are reloaded in place.

## Docker Swarm

```sh
cd deploy/swarm && docker stack deploy -c docker-stack.yml edge
```

Rolling updates start the new task before stopping the old one (`order: start-first`),
wait for the health check (`ophan --probe` on `/readyz`), and roll back on failure. This needs the published port in
`ingress` mode; with `mode: host` use `order: stop-first` and spread the replicas over
several nodes behind an external load balancer. Long-lived WebSocket or gRPC streams are
closed at the end of the grace period and must reconnect.

## State kept per replica

Rate limiter counters, the DPoP replay cache, the JWKS and static file caches and the
backend health state live in each process. With several replicas the effective rate limit
is about `replicas × limit`, and a DPoP proof replayed against another replica is not
detected: use sticky routing or a single replica for DPoP routes until replicas share their
state. Synchronizing it in memory between replicas, with no external store, is in
development; an external store (Redis/Valkey) is planned for later.
