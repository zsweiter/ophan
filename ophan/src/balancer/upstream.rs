use std::cell::Cell;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use arc_swap::ArcSwap;
use flatkit::str::ImmerStr;

use crate::balancer::{Backend, BalanceStrategy, Discovery};
use crate::config::{CircuitBreakerConfig, HealthCheckConfig};

#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub struct UpstreamId(pub usize);

#[derive(Debug)]
pub struct Upstream {
    pub id: UpstreamId,
    pub name: ImmerStr,
    pub health: Option<HealthCheckConfig>,
    pub servers: ArcSwap<Vec<Arc<Backend>>>,
    pub balance_strategy: BalanceStrategy,
    /// Keeps `servers` up to date when the upstream uses a `discovery` block.
    pub discovery: Option<Arc<Discovery>>,
    pub circuit: Option<CircuitBreakerConfig>,
    /// Held while deciding and applying an ejection, so `max_ejection_percent` holds when
    /// several workers eject servers at once.
    ejection_lock: Mutex<()>,

    last_check_ms: AtomicU64,
    pub checking: AtomicBool,
}

thread_local! {
    /// Per-thread selection ticket, each thread starting at its own offset.
    static TICKET: Cell<usize> = Cell::new(NEXT_THREAD_OFFSET.fetch_add(1, Ordering::Relaxed));
}

static NEXT_THREAD_OFFSET: AtomicUsize = AtomicUsize::new(0);

impl Upstream {
    pub fn new(id: usize, name: ImmerStr, backends: Vec<Arc<Backend>>, lb: BalanceStrategy) -> Self {
        Self {
            id: UpstreamId(id),
            name,
            health: None,
            last_check_ms: AtomicU64::new(0),
            checking: AtomicBool::new(false),
            servers: ArcSwap::new(Arc::new(backends)),
            balance_strategy: lb,
            discovery: None,
            circuit: None,
            ejection_lock: Mutex::new(()),
        }
    }

    /// Runs `eject` while no other server of this upstream is being ejected.
    pub fn exclusive_ejection<T>(&self, eject: impl FnOnce() -> T) -> T {
        let _guard = self.ejection_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        eject()
    }

    pub fn update_balance_strategy(&mut self, strategy: BalanceStrategy) {
        self.balance_strategy = strategy;
    }

    pub fn update_backends(&self, backends: Vec<Arc<Backend>>) {
        self.servers.store(Arc::new(backends));
    }

    pub fn update_health_config(&mut self, health: Option<HealthCheckConfig>) {
        self.health = health;
    }

    pub fn is_due(&self, now_ms: u64) -> bool {
        let Some(health) = &self.health else {
            return false;
        };

        let last = self.last_check_ms.load(Ordering::Relaxed);
        last == 0 || now_ms.saturating_sub(last) >= health.interval.as_millis() as u64
    }

    pub fn mark_checked(&self, now_ms: u64) {
        self.last_check_ms.store(now_ms, Ordering::Relaxed);
    }

    #[inline]
    pub fn next_ticket(&self) -> usize {
        match self.balance_strategy {
            BalanceStrategy::RoundRobin | BalanceStrategy::WeightedRoundRobin | BalanceStrategy::LeastConnections => {
                TICKET.with(|ticket| {
                    let value = ticket.get();
                    ticket.set(value.wrapping_add(1));
                    value
                })
            },
            BalanceStrategy::IpHash => 0,
        }
    }
}
