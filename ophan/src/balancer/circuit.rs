//! Passive circuit breaker: a server that fails several requests in a row leaves the balancing
//! for a while, and for longer each time it is ejected again.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use crate::balancer::Backend;

use crate::config::CircuitBreakerConfig;

/// Doublings of the ejection time are capped here; `max_ejection_time` is the real limit.
const MAX_BACKOFF_SHIFT: u32 = 16;

/// Breaker state of one server. `ejected_until_ms` is read on every pick and changes on
/// ejections only; the counters change on every failure and sit on a cache line of their
/// own, so failures do not invalidate what the other workers read to pick.
#[derive(Debug, Default)]
pub struct CircuitState {
    /// End of the current ejection; 0 while the server is in service.
    ejected_until_ms: AtomicU64,
    counters: CircuitCounters,
}

#[derive(Debug, Default)]
#[repr(align(64))]
struct CircuitCounters {
    failures: AtomicU32,
    /// Ejections since the server last stayed in service for `max_ejection_time`.
    ejections: AtomicU32,
    /// When the server last returned to service after an ejection.
    returned_ms: AtomicU64,
    ejections_total: AtomicU64,
}

impl CircuitState {
    /// Whether the server may be selected. Reads the clock only while an ejection is recorded.
    #[inline]
    pub fn is_closed(&self) -> bool {
        let until = self.ejected_until_ms.load(Ordering::Relaxed);
        until == 0 || crate::clock::now_ms() >= until
    }

    /// No failure counted and no ejection recorded: a success changes nothing.
    #[inline]
    pub fn is_settled(&self) -> bool {
        self.ejected_until_ms.load(Ordering::Relaxed) == 0 && self.counters.failures.load(Ordering::Relaxed) == 0
    }

    pub fn is_ejected_at(&self, now_ms: u64) -> bool {
        now_ms < self.ejected_until_ms.load(Ordering::Relaxed)
    }

    pub fn ejections_total(&self) -> u64 {
        self.counters.ejections_total.load(Ordering::Relaxed)
    }

    pub fn record_success(&self, now_ms: u64) {
        if self.counters.failures.load(Ordering::Relaxed) != 0 {
            self.counters.failures.store(0, Ordering::Relaxed);
        }

        let until = self.ejected_until_ms.load(Ordering::Relaxed);
        if until != 0
            && now_ms >= until
            && self.ejected_until_ms.compare_exchange(until, 0, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            self.counters.returned_ms.store(now_ms, Ordering::Relaxed);
        }
    }

    /// Counts a failure. Returns the ejection time when this failure ejects the server.
    ///
    /// The ejection goes through `admit`, which receives the ejection itself: it decides
    /// whether `max_ejection_percent` allows one more and, if so, ejects. Running both
    /// steps under one lock of the upstream keeps two servers from being ejected at once
    /// past the limit.
    pub fn record_failure(
        &self,
        config: &CircuitBreakerConfig,
        now_ms: u64,
        admit: impl FnOnce(&mut dyn FnMut() -> bool) -> bool,
    ) -> Option<Duration> {
        let until = self.ejected_until_ms.load(Ordering::Relaxed);
        if now_ms < until {
            return None;
        }

        let failures = self.counters.failures.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if failures < config.consecutive_failures {
            return None;
        }

        let returned = self.counters.returned_ms.load(Ordering::Relaxed);
        let stayed_in_service =
            until == 0 && returned != 0 && now_ms.saturating_sub(returned) >= config.max_ejection_time.as_millis() as u64;
        let ejections = if stayed_in_service {
            0
        } else {
            self.counters.ejections.load(Ordering::Relaxed)
        };

        let duration = config
            .ejection_time
            .saturating_mul(1 << ejections.min(MAX_BACKOFF_SHIFT))
            .min(config.max_ejection_time);
        let ejected_until = now_ms + duration.as_millis() as u64;

        let mut ejected = false;
        let admitted = admit(&mut || {
            ejected = self
                .ejected_until_ms
                .compare_exchange(until, ejected_until, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
            ejected
        });

        if !admitted && !ejected {
            self.counters.failures.store(0, Ordering::Relaxed);
            return None;
        }
        if !ejected {
            return None;
        }

        self.counters.failures.store(0, Ordering::Relaxed);
        self.counters.ejections.store(ejections.saturating_add(1), Ordering::Relaxed);
        self.counters.ejections_total.fetch_add(1, Ordering::Relaxed);
        Some(duration)
    }
}

/// Whether ejecting `backend` keeps the ejected servers of `servers` within `percent`.
pub fn may_eject(servers: &[Arc<Backend>], backend: &Backend, now_ms: u64, percent: u32) -> bool {
    let others = servers
        .iter()
        .filter(|other| !std::ptr::eq(other.as_ref(), backend) && other.circuit.is_ejected_at(now_ms))
        .count();
    within_ejection_percent(others, servers.len(), percent)
}

/// Whether one more server of `total`, with `ejected` already out, may be ejected.
fn within_ejection_percent(ejected: usize, total: usize, percent: u32) -> bool {
    (ejected + 1) * 100 <= total * percent as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            consecutive_failures: 3,
            ejection_time: Duration::from_secs(10),
            max_ejection_time: Duration::from_secs(35),
            ..Default::default()
        }
    }

    fn fail(state: &CircuitState, config: &CircuitBreakerConfig, now: u64, times: u32) -> Option<Duration> {
        (0..times).filter_map(|_| state.record_failure(config, now, |eject| eject())).last()
    }

    #[test]
    fn consecutive_failures_eject() {
        let (state, config) = (CircuitState::default(), config());

        assert_eq!(fail(&state, &config, 1_000, 2), None);
        assert!(!state.is_ejected_at(1_000));

        assert_eq!(fail(&state, &config, 1_000, 1), Some(Duration::from_secs(10)));
        assert!(state.is_ejected_at(1_000));
        assert!(state.is_ejected_at(10_999));
        assert!(!state.is_ejected_at(11_000));
        assert_eq!(state.ejections_total(), 1);
    }

    #[test]
    fn a_success_resets_the_count() {
        let (state, config) = (CircuitState::default(), config());

        fail(&state, &config, 1_000, 2);
        state.record_success(1_000);
        assert_eq!(fail(&state, &config, 1_000, 2), None);
        assert!(!state.is_ejected_at(1_000));
    }

    #[test]
    fn failures_while_ejected_are_ignored() {
        let (state, config) = (CircuitState::default(), config());

        fail(&state, &config, 1_000, 3);
        assert_eq!(fail(&state, &config, 2_000, 10), None);
        assert_eq!(state.ejections_total(), 1);
    }

    #[test]
    fn ejections_double_up_to_the_maximum() {
        let (state, config) = (CircuitState::default(), config());

        let mut now = 1_000;
        let mut times = Vec::new();
        for _ in 0..4 {
            let duration = fail(&state, &config, now, 3).unwrap();
            times.push(duration.as_secs());
            now += duration.as_millis() as u64;
        }
        assert_eq!(times, [10, 20, 35, 35]);
    }

    #[test]
    fn staying_in_service_resets_the_backoff() {
        let (state, config) = (CircuitState::default(), config());

        fail(&state, &config, 1_000, 3);
        state.record_success(11_000);
        assert_eq!(fail(&state, &config, 12_000, 3), Some(Duration::from_secs(20)));

        state.record_success(32_000);
        assert_eq!(fail(&state, &config, 32_000 + 35_000, 3), Some(Duration::from_secs(10)));
    }

    #[test]
    fn refused_ejections_start_counting_again() {
        let (state, config) = (CircuitState::default(), config());

        for _ in 0..3 {
            assert_eq!(state.record_failure(&config, 1_000, |_| false), None);
        }
        assert!(!state.is_ejected_at(1_000));
        assert_eq!(fail(&state, &config, 1_000, 2), None);
        assert_eq!(fail(&state, &config, 1_000, 1), Some(Duration::from_secs(10)));
    }

    #[test]
    fn ejection_percent() {
        assert!(within_ejection_percent(0, 2, 50));
        assert!(!within_ejection_percent(1, 2, 50));
        assert!(!within_ejection_percent(0, 1, 50));
        assert!(within_ejection_percent(0, 1, 100));
        assert!(!within_ejection_percent(0, 10, 0));
        assert!(within_ejection_percent(2, 10, 30));
        assert!(!within_ejection_percent(3, 10, 30));
    }
}
