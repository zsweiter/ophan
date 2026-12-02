//! DNS discovery: keeps the servers of an upstream equal to the A and AAAA records of a name.

use std::collections::BTreeSet;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::balancer::{Backend, BackendAddr, LoadBalancer, Upstream};
use crate::config::{DiscoveryConfig, DiscoveryDriver, NetworkProtocol, UpstreamTlsConfig};
use crate::metrics::{DISCOVERY_ENDPOINTS, DISCOVERY_REFRESHES};
use prometheus::{IntCounter, IntGauge};

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// First retry after a failed or empty lookup, doubled on each failure up to the refresh interval.
const RETRY_BASE: Duration = Duration::from_secs(1);
/// Longest a removed server is tracked while it still has requests in flight.
const DRAIN_MAX: Duration = Duration::from_secs(600);

#[derive(Debug)]
pub struct Discovery {
    pub config: DiscoveryConfig,
    protocol: NetworkProtocol,
    tls: Option<Arc<UpstreamTlsConfig>>,
    next_refresh_ms: AtomicU64,
    failures: AtomicU32,
    refreshing: AtomicBool,
    /// Servers the name stopped resolving to. New requests no longer reach them; they are kept
    /// while their requests finish, and reused with their health if the address comes back.
    draining: Mutex<Vec<Draining>>,
    metrics: DiscoveryMetrics,
}

#[derive(Debug)]
struct DiscoveryMetrics {
    updated: IntCounter,
    unchanged: IntCounter,
    empty: IntCounter,
    failed: IntCounter,
    active: IntGauge,
    draining: IntGauge,
}

impl DiscoveryMetrics {
    fn new(gateway: &str, upstream: &str) -> Self {
        let refreshes = |outcome: RefreshOutcome| DISCOVERY_REFRESHES.with_label_values(&[gateway, upstream, outcome.label()]);
        Self {
            updated: refreshes(RefreshOutcome::Updated),
            unchanged: refreshes(RefreshOutcome::Unchanged),
            empty: refreshes(RefreshOutcome::Empty),
            failed: refreshes(RefreshOutcome::Failed),
            active: DISCOVERY_ENDPOINTS.with_label_values(&[gateway, upstream, "active"]),
            draining: DISCOVERY_ENDPOINTS.with_label_values(&[gateway, upstream, "draining"]),
        }
    }

    fn record(&self, outcome: RefreshOutcome, active: usize, draining: usize) {
        match outcome {
            RefreshOutcome::Updated => &self.updated,
            RefreshOutcome::Unchanged => &self.unchanged,
            RefreshOutcome::Empty => &self.empty,
            RefreshOutcome::Failed => &self.failed,
        }
        .inc();
        self.active.set(active as i64);
        self.draining.set(draining as i64);
    }
}

#[derive(Debug, Clone)]
struct Draining {
    backend: Arc<Backend>,
    since_ms: u64,
}

/// Result of one refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    Updated,
    Unchanged,
    /// The name resolved to no address: the current servers are kept.
    Empty,
    /// The lookup failed or timed out: the current servers are kept.
    Failed,
}

impl RefreshOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::Empty => "empty",
            Self::Failed => "failed",
        }
    }
}

impl Discovery {
    pub fn new(
        config: DiscoveryConfig,
        protocol: NetworkProtocol,
        tls: Option<Arc<UpstreamTlsConfig>>,
        gateway: &str,
        upstream: &str,
    ) -> Self {
        Self {
            config,
            protocol,
            tls,
            next_refresh_ms: AtomicU64::new(0),
            failures: AtomicU32::new(0),
            refreshing: AtomicBool::new(false),
            draining: Mutex::new(Vec::new()),
            metrics: DiscoveryMetrics::new(gateway, upstream),
        }
    }

    /// Takes over the draining servers of the discovery this one replaces on a reload.
    pub fn carry_over(&self, previous: &Discovery) {
        let previous = previous.draining.lock().unwrap_or_else(|e| e.into_inner()).clone();
        *self.draining.lock().unwrap_or_else(|e| e.into_inner()) = previous;
    }

    pub fn draining_len(&self) -> usize {
        self.draining.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether `other` discovers the same servers, so they can be carried over a reload.
    pub fn same_source(&self, other: &Discovery) -> bool {
        self.config.driver == other.config.driver && self.protocol == other.protocol && self.tls == other.tls
    }

    pub fn target(&self) -> String {
        match &self.config.driver {
            DiscoveryDriver::Dns { host, port, .. } => format!("{host}:{port}"),
            DiscoveryDriver::Consul { endpoint, .. } => endpoint.clone(),
            DiscoveryDriver::Etcd { endpoints } => endpoints.join(","),
            DiscoveryDriver::Custom(name) => name.to_string(),
        }
    }

    fn server_name(&self) -> Option<&str> {
        match &self.config.driver {
            DiscoveryDriver::Dns { host, .. } => Some(host),
            _ => None,
        }
    }

    /// Every address of the name, sorted and without duplicates. Blocks on the system resolver.
    pub fn resolve_blocking(&self) -> std::io::Result<Vec<SocketAddr>> {
        match &self.config.driver {
            DiscoveryDriver::Dns { host, port, .. } => {
                let addrs: BTreeSet<SocketAddr> = (host.as_str(), *port).to_socket_addrs()?.collect();
                Ok(addrs.into_iter().collect())
            },
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "only the dns discovery driver is implemented",
            )),
        }
    }

    async fn resolve(self: &Arc<Self>) -> std::io::Result<Vec<SocketAddr>> {
        let discovery = Arc::clone(self);
        let lookup = tokio::task::spawn_blocking(move || discovery.resolve_blocking());

        match tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => Err(std::io::Error::other(e)),
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS lookup timed out")),
        }
    }

    /// Servers for `addrs`, reusing the backends of `current` or the draining ones with the same
    /// address so their health and counters survive.
    pub fn backends(&self, addrs: &[SocketAddr], current: &[Arc<Backend>]) -> Vec<Arc<Backend>> {
        let draining = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        addrs
            .iter()
            .map(|addr| {
                let existing = current
                    .iter()
                    .chain(draining.iter().map(|d| &d.backend))
                    .find(|b| matches!(b.addr, BackendAddr::Tcp(a) if a == *addr));
                existing.cloned().unwrap_or_else(|| {
                    let mut backend = Backend::from_tcp(*addr, 1);
                    backend.set_protocol(self.protocol.clone());
                    backend.set_tls(self.tls.clone());
                    backend.server_name = self.server_name().map(str::to_string);
                    Arc::new(backend)
                })
            })
            .collect()
    }

    /// Initial servers, resolved before the gateway starts serving.
    pub fn initial_backends(&self, upstream: &str) -> Vec<Arc<Backend>> {
        match self.resolve_blocking() {
            Ok(addrs) if !addrs.is_empty() => self.backends(&addrs, &[]),
            Ok(_) => {
                tracing::error!("upstream '{upstream}': {} resolved to no address, retrying", self.target());
                Vec::new()
            },
            Err(e) => {
                tracing::error!("upstream '{upstream}': failed to resolve {}: {e}, retrying", self.target());
                Vec::new()
            },
        }
    }

    fn is_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_refresh_ms.load(Ordering::Relaxed)
    }

    /// Delay before the next lookup: the refresh interval, or an exponential backoff from
    /// [`RETRY_BASE`] while lookups fail, so an upstream left without servers recovers quickly.
    fn next_delay(&self, outcome: RefreshOutcome) -> Duration {
        let interval = self.config.refresh_interval;
        match outcome {
            RefreshOutcome::Failed | RefreshOutcome::Empty => {
                let failures = self.failures.fetch_add(1, Ordering::Relaxed).min(16);
                RETRY_BASE.saturating_mul(1 << failures).min(interval)
            },
            RefreshOutcome::Updated | RefreshOutcome::Unchanged => {
                self.failures.store(0, Ordering::Relaxed);
                interval
            },
        }
    }

    /// Moves the servers that left `current` to the draining list and forgets the draining ones
    /// that are back, finished their requests after a grace of two refreshes, or hit [`DRAIN_MAX`].
    fn track_draining(&self, current: &[Arc<Backend>], next: &[Arc<Backend>], now_ms: u64) {
        let grace_ms = 2 * self.config.refresh_interval.as_millis() as u64;
        let max_ms = DRAIN_MAX.as_millis() as u64;
        let mut draining = self.draining.lock().unwrap_or_else(|e| e.into_inner());

        for backend in current {
            if !next.iter().any(|b| Arc::ptr_eq(b, backend)) && !draining.iter().any(|d| Arc::ptr_eq(&d.backend, backend)) {
                draining.push(Draining { backend: Arc::clone(backend), since_ms: now_ms });
            }
        }

        draining.retain(|d| {
            if next.iter().any(|b| Arc::ptr_eq(b, &d.backend)) {
                return false;
            }
            let age = now_ms.saturating_sub(d.since_ms);
            let keep = age < grace_ms || (d.backend.active_conns() > 0 && age < max_ms);
            if !keep {
                tracing::debug!(
                    "server {} drained with {} requests in flight",
                    d.backend.addr,
                    d.backend.active_conns()
                );
            }
            keep
        });
    }

    async fn refresh(self: &Arc<Self>, upstream: &Upstream, now_ms: u64) -> RefreshOutcome {
        let current = upstream.servers.load_full();

        let addrs = match self.resolve().await {
            Ok(addrs) if !addrs.is_empty() => addrs,
            result => {
                let (outcome, reason) = match result {
                    Err(e) => (RefreshOutcome::Failed, e.to_string()),
                    Ok(_) => (RefreshOutcome::Empty, "no address".to_string()),
                };
                tracing::warn!(
                    "upstream '{}': lookup of {} failed, keeping its {} servers: {reason}",
                    upstream.name,
                    self.target(),
                    current.len()
                );
                self.track_draining(&current, &current, now_ms);
                return outcome;
            },
        };

        let unchanged = current.len() == addrs.len()
            && current.iter().zip(&addrs).all(|(b, addr)| matches!(b.addr, BackendAddr::Tcp(a) if a == *addr));

        if unchanged {
            self.track_draining(&current, &current, now_ms);
            return RefreshOutcome::Unchanged;
        }

        let next = self.backends(&addrs, &current);
        self.track_draining(&current, &next, now_ms);
        upstream.update_backends(next);
        tracing::info!(
            "upstream '{}': {} now resolves to {} servers",
            upstream.name,
            self.target(),
            addrs.len()
        );
        RefreshOutcome::Updated
    }

    /// Starts the refreshes of every discovered upstream of `context` that is due.
    pub fn refresh_due(balancer: &LoadBalancer, now_ms: u64) {
        let upstreams = Arc::clone(&balancer.upstreams());

        for (idx, upstream) in upstreams.iter().enumerate() {
            let Some(discovery) = upstream.discovery.as_ref() else {
                continue;
            };

            if !discovery.is_due(now_ms) || discovery.refreshing.swap(true, Ordering::AcqRel) {
                continue;
            }

            let upstreams = Arc::clone(&upstreams);
            let discovery = Arc::clone(discovery);
            tokio::spawn(async move {
                let upstream = &upstreams[idx];

                let outcome = discovery.refresh(upstream, now_ms).await;
                let delay = discovery.next_delay(outcome).as_millis() as u64;
                discovery.next_refresh_ms.store(now_ms + delay, Ordering::Relaxed);
                discovery.metrics.record(outcome, upstream.servers.load().len(), discovery.draining_len());

                discovery.refreshing.store(false, Ordering::Release);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovery(host: &str) -> Discovery {
        Discovery::new(
            DiscoveryConfig {
                driver: DiscoveryDriver::Dns { host: host.into(), port: 8080, nameserver: None },
                refresh_interval: Duration::from_secs(10),
                security: None,
            },
            NetworkProtocol::default(),
            None,
            "gateway",
            "api",
        )
    }

    #[test]
    fn resolves_localhost() {
        let addrs = discovery("localhost").resolve_blocking().unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.port() == 8080 && a.ip().is_loopback()));
    }

    #[test]
    fn reuses_backends_with_the_same_address() {
        let d = discovery("api.internal");
        let a: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:8080".parse().unwrap();

        let first = d.backends(&[a, b], &[]);
        first[0].set_healthy(false);

        let second = d.backends(&[b, "10.0.0.3:8080".parse().unwrap()], &first);
        assert!(Arc::ptr_eq(&second[0], &first[1]));
        assert_eq!(second[1].server_name.as_deref(), Some("api.internal"));

        let third = d.backends(&[a], &first);
        assert!(Arc::ptr_eq(&third[0], &first[0]));
        assert!(!third[0].is_healthy());
    }

    #[test]
    fn due_at_the_scheduled_time() {
        let d = discovery("api.internal");
        assert!(d.is_due(5));
        d.next_refresh_ms.store(11_000, Ordering::Relaxed);
        assert!(!d.is_due(5_000));
        assert!(d.is_due(11_000));
    }

    #[test]
    fn failures_back_off_up_to_the_interval() {
        let d = discovery("api.internal");
        let delays: Vec<u64> = (0..6).map(|_| d.next_delay(RefreshOutcome::Failed).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 10, 10]);

        assert_eq!(d.next_delay(RefreshOutcome::Unchanged), Duration::from_secs(10));
        assert_eq!(d.next_delay(RefreshOutcome::Empty), Duration::from_secs(1));
    }

    #[test]
    fn removed_servers_drain_and_come_back_with_their_health() {
        let d = discovery("api.internal");
        let a: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:8080".parse().unwrap();

        let first = d.backends(&[a, b], &[]);
        first[1].set_healthy(false);
        first[1].acquire();

        let second = d.backends(&[a], &first);
        d.track_draining(&first, &second, 1_000);
        assert_eq!(d.draining_len(), 1);

        d.track_draining(&second, &second, 1_000 + 25_000);
        assert_eq!(d.draining_len(), 1, "kept while a request is in flight");

        let third = d.backends(&[a, b], &second);
        assert!(Arc::ptr_eq(&third[1], &first[1]));
        assert!(!third[1].is_healthy());
        d.track_draining(&second, &third, 30_000);
        assert_eq!(d.draining_len(), 0, "back in service");

        let fourth = d.backends(&[a], &third);
        d.track_draining(&third, &fourth, 40_000);
        first[1].release();
        d.track_draining(&fourth, &fourth, 50_000);
        assert_eq!(d.draining_len(), 1, "kept for two refreshes");
        d.track_draining(&fourth, &fourth, 60_000);
        assert_eq!(d.draining_len(), 0, "forgotten once idle and past the grace");
    }

    #[test]
    fn reload_carries_the_draining_servers() {
        let old = discovery("api.internal");
        let first = old.backends(&["10.0.0.1:8080".parse().unwrap()], &[]);
        old.track_draining(&first, &[], 0);

        let new = discovery("api.internal");
        new.carry_over(&old);
        assert_eq!(new.draining_len(), 1);
    }

    #[tokio::test]
    async fn failed_lookup_keeps_the_servers() {
        let d = Arc::new(discovery("does-not-exist.invalid"));
        let backend = Arc::new(Backend::from_tcp("10.0.0.1:8080".parse().unwrap(), 1));
        let upstream = Upstream::new(0, "api".into(), vec![Arc::clone(&backend)], Default::default());

        let outcome = d.refresh(&upstream, 1).await;
        assert!(matches!(outcome, RefreshOutcome::Failed | RefreshOutcome::Empty));
        assert_eq!(upstream.servers.load().len(), 1);
        assert_eq!(d.draining_len(), 0);
    }
}
