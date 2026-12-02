mod backend;
pub mod circuit;
mod discovery;
mod errors;
mod healthcheck;
mod upstream;

use arc_swap::ArcSwap;
use std::{net::IpAddr, str::FromStr, sync::Arc};

pub use backend::{Backend, BackendAddr, PeerTemplate};
pub use discovery::{Discovery, RefreshOutcome};
pub use errors::BalancerError;
pub use healthcheck::HealthChecker;
pub use upstream::{Upstream, UpstreamId};

/// Load balancing strategy for upstream server selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Copy)]
pub enum BalanceStrategy {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
    IpHash,
}

impl FromStr for BalanceStrategy {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "round_robin" | "round-robin" => Ok(Self::RoundRobin),
            "weighted_round_robin" | "weighted-round-robin" => Ok(Self::WeightedRoundRobin),
            "least_connections" | "least-connections" => Ok(Self::LeastConnections),
            "ip_hash" | "ip-hash" => Ok(Self::IpHash),
            _ => Err(format!(
                "invalid load_balance strategy '{value}', expected one of: round_robin, weighted_round_robin, least_connections, ip_hash"
            )),
        }
    }
}

impl TryFrom<&str> for BalanceStrategy {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<BalanceStrategy> for &'static str {
    fn from(value: BalanceStrategy) -> Self {
        match value {
            BalanceStrategy::RoundRobin => "round_robin",
            BalanceStrategy::WeightedRoundRobin => "weighted_round_robin",
            BalanceStrategy::LeastConnections => "least_connections",
            BalanceStrategy::IpHash => "ip_hash",
        }
    }
}

#[derive(Debug)]
pub struct LoadBalancer {
    upstreams: ArcSwap<Vec<Upstream>>,
}

impl LoadBalancer {
    pub fn new(upstreams: Vec<Upstream>) -> Self {
        Self { upstreams: ArcSwap::new(Arc::new(upstreams)) }
    }

    // Updates the list of upstreams in the load balancer.
    // This method replaces the entire list of upstreams with a new one.
    // It is expected to be called when the configuration changes, and it should be called
    // infrequently, as it may be a relatively expensive operation.
    pub fn update_upstreams(&self, new_upstreams: Vec<Upstream>) {
        self.upstreams.store(Arc::new(new_upstreams));
    }

    pub fn upstreams(&self) -> arc_swap::Guard<Arc<Vec<Upstream>>> {
        self.upstreams.load()
    }

    /// Records the outcome of a request to `backend` for the circuit breaker of its upstream.
    pub fn report_outcome(&self, upstream_id: usize, backend: &Backend, ok: bool) {
        if ok && backend.circuit.is_settled() {
            return;
        }

        let upstreams = self.upstreams.load();
        let Some(upstream) = upstreams.get(upstream_id) else {
            return;
        };
        let Some(config) = upstream.circuit.as_ref() else {
            return;
        };

        let now = crate::clock::now_ms();
        if ok {
            backend.circuit.record_success(now);
            return;
        }

        let ejected = backend.circuit.record_failure(config, now, |eject| {
            upstream.exclusive_ejection(|| {
                circuit::may_eject(&upstream.servers.load(), backend, now, config.max_ejection_percent) && eject()
            })
        });

        if let Some(duration) = ejected {
            tracing::warn!(
                "upstream '{}': server {} ejected for {}s after {} consecutive failures",
                upstream.name,
                backend.addr,
                duration.as_secs(),
                config.consecutive_failures
            );
        }
    }

    #[inline]
    pub fn select_backend(&self, upstream_id: usize, client_ip: IpAddr) -> Result<Arc<Backend>, BalancerError> {
        let snapshot = self.upstreams.load();

        let Some(upstream) = snapshot.get(upstream_id) else {
            return Err(BalancerError::UpstreamNotFound);
        };
        let backends = upstream.servers.load();

        if backends.is_empty() {
            return Err(match upstream.discovery {
                Some(_) => BalancerError::NoServersDiscovered,
                None => BalancerError::UpstreamEmpty,
            });
        }

        let selected = match &upstream.circuit {
            None => Self::next_backend(upstream, &backends, client_ip, Backend::is_healthy),
            Some(circuit) => {
                let limit = circuit.max_requests.map_or(usize::MAX, |max| max as usize);
                let below_limit = |b: &Backend| b.is_healthy() && b.active_conns() < limit;

                // Ejected servers are used again when nothing else is left, rather than failing.
                let selected = Self::next_backend(upstream, &backends, client_ip, |b| below_limit(b) && b.circuit.is_closed())
                    .or_else(|| Self::next_backend(upstream, &backends, client_ip, below_limit));

                if selected.is_none() && circuit.max_requests.is_some() && backends.iter().any(|b| b.is_healthy()) {
                    return Err(BalancerError::AtCapacity);
                }
                selected
            },
        };

        match selected {
            None => Err(BalancerError::AllServersUnhealthy),
            Some(backend) => {
                backend.acquire();
                backend.record_request();

                Ok(backend)
            },
        }
    }

    #[inline]
    fn next_backend(
        upstream: &Upstream,
        backends: &[Arc<Backend>],
        client_ip: IpAddr,
        usable: impl Fn(&Backend) -> bool,
    ) -> Option<Arc<Backend>> {
        let backend_len = backends.len();

        // Short circuit when there is only one backend, to avoid unnecessary hashing or iteration.
        if backend_len == 1 {
            let backend = &backends[0];
            if usable(backend) {
                return Some(Arc::clone(backend));
            } else {
                return None;
            }
        }

        match upstream.balance_strategy {
            // Static loand balacing
            BalanceStrategy::IpHash => {
                let mut hash = flatkit::net::hash_ip(client_ip);

                for _ in 0..backend_len {
                    let idx = hash % backend_len;

                    // SAFETY: `idx` is guaranteed to be within bounds because the modulo
                    // operation limits its value to the range `0..backend_len`.
                    let candidate = unsafe { backends.get_unchecked(idx) };
                    if usable(candidate) {
                        return Some(Arc::clone(candidate));
                    }

                    hash = hash.wrapping_add(1);
                }

                None
            },

            BalanceStrategy::RoundRobin => {
                let ticket = upstream.next_ticket();
                let start_idx = ticket % backend_len;

                // SAFETY: `start_idx` is guaranteed to be within bounds because it is
                // the result of a modulo operation by `backend_len`, which is strictly greater than 0.
                let candidate = unsafe { backends.get_unchecked(start_idx) };
                if usable(candidate) {
                    return Some(Arc::clone(candidate));
                }

                for i in 1..backend_len {
                    let next_idx = (start_idx + i) % backend_len;

                    // SAFETY: `next_idx` is guaranteed to be within bounds because it is
                    // constrained by the modulo operation `% backend_len`.
                    let candidate = unsafe { backends.get_unchecked(next_idx) };
                    if usable(candidate) {
                        return Some(Arc::clone(candidate));
                    }
                }

                None
            },

            BalanceStrategy::WeightedRoundRobin => {
                let total: u64 = backends.iter().filter(|b| usable(b)).map(|b| u64::from(b.weight())).sum();
                if total == 0 {
                    return None;
                }

                let ticket = upstream.next_ticket() as u64 % total;
                let mut slot = (u128::from(ticket) * u128::from(weighted_stride(total)) % u128::from(total)) as u64;

                for backend in backends.iter().filter(|b| usable(b)) {
                    let weight = u64::from(backend.weight());
                    if slot < weight {
                        return Some(Arc::clone(backend));
                    }
                    slot -= weight;
                }

                backends.iter().find(|b| usable(b)).map(Arc::clone)
            },

            // Dynamic load balancing
            BalanceStrategy::LeastConnections => {
                let ticket = upstream.next_ticket();

                // Both idx1 and idx2 are strictly bounded by modulo `len`.
                let idx1 = ticket % backend_len;
                let idx2 = (ticket + (backend_len / 2)) % backend_len;

                // SAFETY: We just enforced that idx1 and idx2 are strictly less than `backends.len()`
                // via the modulo operator.
                let (b1, b2) = unsafe { (backends.get_unchecked(idx1), backends.get_unchecked(idx2)) };

                let h1 = usable(b1);
                let h2 = usable(b2);

                match (h1, h2) {
                    (true, true) => {
                        if b1.active_conns() <= b2.active_conns() {
                            Some(Arc::clone(b1))
                        } else {
                            Some(Arc::clone(b2))
                        }
                    },
                    (true, false) => Some(Arc::clone(b1)),
                    (false, true) => Some(Arc::clone(b2)),
                    (false, false) => {
                        // Degraded Path: Iterators inherently skip bounds checks in Rust
                        backends.iter().find(|b| usable(b)).map(Arc::clone)
                    },
                }
            },
        }
    }
}

/// Step between consecutive weighted slots: coprime with `total` so every slot is visited once
/// per `total` requests, and near `total * 5 / 8` so the servers are interleaved instead of
/// receiving their whole weight in a row.
fn weighted_stride(total: u64) -> u64 {
    thread_local! {
        static CACHED: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 1)) };
    }

    CACHED.with(|cached| {
        let (cached_total, cached_stride) = cached.get();
        if cached_total == total {
            return cached_stride;
        }

        let mut stride = (total / 8 * 5 + total % 8 * 5 / 8).max(1);
        while gcd(stride, total) != 1 {
            stride += 1;
        }
        cached.set((total, stride));
        stride
    })
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

#[cfg(test)]
mod lb_tests {
    use super::*;

    #[test]
    fn test_balance_strategy_round_robin() {
        for s in &["round_robin", "round-robin"] {
            assert_eq!(BalanceStrategy::from_str(s).unwrap(), BalanceStrategy::RoundRobin);
        }
    }

    #[test]
    fn test_balance_strategy_least_connections() {
        for s in &["least_connections", "least-connections"] {
            assert_eq!(BalanceStrategy::from_str(s).unwrap(), BalanceStrategy::LeastConnections);
        }
    }

    #[test]
    fn test_balance_strategy_weighted_round_robin() {
        for s in &["weighted_round_robin", "weighted-round-robin"] {
            assert_eq!(BalanceStrategy::from_str(s).unwrap(), BalanceStrategy::WeightedRoundRobin);
        }
        let s: &'static str = BalanceStrategy::WeightedRoundRobin.into();
        assert_eq!(s, "weighted_round_robin");
    }

    fn weighted(weights: &[u32]) -> (LoadBalancer, Vec<Arc<Backend>>) {
        let backends: Vec<Arc<Backend>> = weights
            .iter()
            .enumerate()
            .map(|(i, w)| Arc::new(Backend::from_tcp(format!("10.0.0.{}:80", i + 1).parse().unwrap(), *w)))
            .collect();
        let upstream = Upstream::new(0, "api".into(), backends.clone(), BalanceStrategy::WeightedRoundRobin);
        (LoadBalancer::new(vec![upstream]), backends)
    }

    fn picks(lb: &LoadBalancer, backends: &[Arc<Backend>], requests: usize) -> Vec<usize> {
        (0..requests)
            .map(|_| {
                let chosen = lb.select_backend(0, IpAddr::from([127, 0, 0, 1])).unwrap();
                chosen.release();
                backends.iter().position(|b| Arc::ptr_eq(b, &chosen)).unwrap()
            })
            .collect()
    }

    #[test]
    fn weighted_round_robin_follows_the_weights() {
        let (lb, backends) = weighted(&[5, 3, 1, 1]);
        let mut counts = [0; 4];
        for i in picks(&lb, &backends, 1_000) {
            counts[i] += 1;
        }
        assert_eq!(counts, [500, 300, 100, 100]);
    }

    #[test]
    fn weighted_round_robin_interleaves() {
        let (lb, backends) = weighted(&[5, 5]);
        let sequence = picks(&lb, &backends, 40);
        let longest_run = sequence.chunk_by(|a, b| a == b).map(<[usize]>::len).max().unwrap();
        assert!(longest_run <= 2, "{sequence:?}");
    }

    #[test]
    fn weighted_round_robin_skips_unhealthy_servers() {
        let (lb, backends) = weighted(&[5, 1, 2]);
        backends[0].set_healthy(false);
        let mut counts = [0; 3];
        for i in picks(&lb, &backends, 300) {
            counts[i] += 1;
        }
        assert_eq!(counts, [0, 100, 200]);

        backends[1].set_healthy(false);
        backends[2].set_healthy(false);
        assert!(matches!(
            lb.select_backend(0, IpAddr::from([127, 0, 0, 1])),
            Err(BalancerError::AllServersUnhealthy)
        ));
    }

    #[test]
    fn weighted_stride_is_coprime() {
        for total in 1..2_000 {
            assert_eq!(gcd(weighted_stride(total), total), 1, "total {total}");
        }
    }

    #[test]
    fn test_balance_strategy_ip_hash() {
        for s in &["ip_hash", "ip-hash"] {
            assert_eq!(BalanceStrategy::from_str(s).unwrap(), BalanceStrategy::IpHash);
        }
    }

    #[test]
    fn test_balance_strategy_invalid() {
        let err = BalanceStrategy::from_str("random").unwrap_err();
        assert!(err.contains("invalid load_balance strategy"));
    }

    #[test]
    fn test_balance_strategy_into_static_str() {
        let s: &'static str = BalanceStrategy::RoundRobin.into();
        assert_eq!(s, "round_robin");
        let s: &'static str = BalanceStrategy::LeastConnections.into();
        assert_eq!(s, "least_connections");
        let s: &'static str = BalanceStrategy::IpHash.into();
        assert_eq!(s, "ip_hash");
    }

    fn breaker(servers: usize, config: crate::config::CircuitBreakerConfig) -> (LoadBalancer, Vec<Arc<Backend>>) {
        let backends: Vec<Arc<Backend>> = (0..servers)
            .map(|i| Arc::new(Backend::from_tcp(format!("10.0.1.{}:80", i + 1).parse().unwrap(), 1)))
            .collect();
        let mut upstream = Upstream::new(0, "api".into(), backends.clone(), BalanceStrategy::RoundRobin);
        upstream.circuit = Some(config);
        (LoadBalancer::new(vec![upstream]), backends)
    }

    fn eject_after_two() -> crate::config::CircuitBreakerConfig {
        crate::config::CircuitBreakerConfig { consecutive_failures: 2, ..Default::default() }
    }

    #[test]
    fn ejected_servers_are_skipped() {
        let (lb, backends) = breaker(3, eject_after_two());
        lb.report_outcome(0, &backends[0], false);
        lb.report_outcome(0, &backends[0], false);
        assert!(!backends[0].circuit.is_closed());

        let chosen = picks(&lb, &backends, 30);
        assert!(!chosen.contains(&0), "{chosen:?}");
        assert!(chosen.contains(&1) && chosen.contains(&2));
    }

    #[test]
    fn ejections_respect_the_percent() {
        let (lb, backends) = breaker(2, eject_after_two());
        for backend in &backends {
            lb.report_outcome(0, backend, false);
            lb.report_outcome(0, backend, false);
        }
        assert!(!backends[0].circuit.is_closed());
        assert!(backends[1].circuit.is_closed(), "50% of 2 servers allows one ejection");
    }

    #[test]
    fn ejected_servers_are_used_when_nothing_else_is_left() {
        let config = crate::config::CircuitBreakerConfig { max_ejection_percent: 100, ..eject_after_two() };
        let (lb, backends) = breaker(2, config);
        for backend in &backends {
            lb.report_outcome(0, backend, false);
            lb.report_outcome(0, backend, false);
        }
        assert!(backends.iter().all(|b| !b.circuit.is_closed()));
        assert_eq!(picks(&lb, &backends, 4).len(), 4);
    }

    #[test]
    fn servers_at_max_requests_are_skipped() {
        let config = crate::config::CircuitBreakerConfig { max_requests: Some(1), ..Default::default() };
        let (lb, _) = breaker(2, config);
        let client = IpAddr::from([127, 0, 0, 1]);

        let first = lb.select_backend(0, client).unwrap();
        let second = lb.select_backend(0, client).unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(matches!(lb.select_backend(0, client), Err(BalancerError::AtCapacity)));

        first.release();
        assert!(Arc::ptr_eq(&lb.select_backend(0, client).unwrap(), &first));
    }

    #[test]
    fn successes_close_the_circuit() {
        let (lb, backends) = breaker(3, eject_after_two());
        lb.report_outcome(0, &backends[0], false);
        lb.report_outcome(0, &backends[0], true);
        lb.report_outcome(0, &backends[0], false);
        assert!(backends[0].circuit.is_closed());
    }

    #[test]
    fn weighted_round_robin_handles_weights_beyond_u32() {
        let (lb, backends) = weighted(&[u32::MAX, u32::MAX, u32::MAX]);
        let mut counts = [0; 3];
        for i in picks(&lb, &backends, 300) {
            counts[i] += 1;
        }
        assert!(counts.iter().all(|&count| count > 0), "{counts:?}");
    }

    #[test]
    fn concurrent_ejections_respect_the_percent() {
        for _ in 0..200 {
            let config = crate::config::CircuitBreakerConfig {
                consecutive_failures: 1,
                max_ejection_percent: 50,
                ..Default::default()
            };
            let (lb, backends) = breaker(2, config);
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                for backend in &backends {
                    let (lb, barrier) = (&lb, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        lb.report_outcome(0, backend, false);
                    });
                }
            });
            let ejected = backends.iter().filter(|b| !b.circuit.is_closed()).count();
            assert_eq!(ejected, 1, "50% of 2 servers is 1");
        }
    }

    #[test]
    fn discovery_without_servers_is_not_a_configuration_error() {
        let mut upstream = Upstream::new(0, "api".into(), Vec::new(), BalanceStrategy::RoundRobin);
        let lb = LoadBalancer::new(vec![Upstream::new(0, "api".into(), Vec::new(), BalanceStrategy::RoundRobin)]);
        assert_eq!(
            lb.select_backend(0, IpAddr::from([127, 0, 0, 1])).unwrap_err(),
            BalancerError::UpstreamEmpty
        );

        let config = crate::config::DiscoveryConfig {
            driver: crate::config::DiscoveryDriver::Dns { host: "api.internal".into(), port: 80, nameserver: None },
            refresh_interval: std::time::Duration::from_secs(10),
            security: None,
        };
        upstream.discovery = Some(Arc::new(Discovery::new(config, Default::default(), None, "gateway", "api")));
        let lb = LoadBalancer::new(vec![upstream]);
        assert_eq!(
            lb.select_backend(0, IpAddr::from([127, 0, 0, 1])).unwrap_err(),
            BalancerError::NoServersDiscovered
        );
    }
}
