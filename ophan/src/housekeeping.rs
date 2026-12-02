use arc_swap::ArcSwap;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use prometheus::IntGauge;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::balancer::{Discovery, HealthChecker};
use crate::metrics::RATE_LIMIT_ENTRIES;
use crate::middlewares::limiter::MemoryRateLimiter;
use crate::state::{AppContext, AppState, ReloadOutcome};

/// A gateway whose periodic tasks run in [`Housekeeping`].
pub struct WatchedGateway {
    pub name: Box<str>,
    pub context: Arc<ArcSwap<AppContext>>,
    limiter: Arc<MemoryRateLimiter>,
    limiter_entries: IntGauge,
}

impl WatchedGateway {
    pub fn new(name: &str, context: Arc<ArcSwap<AppContext>>, limiter: Arc<MemoryRateLimiter>) -> Self {
        Self {
            name: name.into(),
            context,
            limiter,
            limiter_entries: RATE_LIMIT_ENTRIES.with_label_values(&[name]),
        }
    }

    /// Starts the health checks and discovery refreshes that are due.
    fn run_due(&self, now_ms: u64) {
        let context = self.context.load();
        HealthChecker::check_due(&context.load_balancer, now_ms);
        Discovery::refresh_due(&context.load_balancer, now_ms);
    }

    fn evict_limiter(&self) {
        let remaining = self.limiter.evict_idle();
        self.limiter_entries.set(remaining as i64);
    }
}

/// Background service that schedules the periodic tasks of every gateway: upstream health
/// checks and service discovery every tick, rate limiter eviction every few ticks.
pub struct Housekeeping {
    gateways: Vec<WatchedGateway>,
}

impl Housekeeping {
    const TICK: Duration = Duration::from_secs(1);
    const LIMITER_EVICTION_EVERY: u32 = 10;

    pub fn new(gateways: Vec<WatchedGateway>) -> Self {
        Self { gateways }
    }

    fn tick(&self, now_ms: u64, evict_limiters: bool) {
        for gateway in &self.gateways {
            gateway.run_due(now_ms);

            if evict_limiters {
                gateway.evict_limiter();
            }
        }
    }
}

#[async_trait::async_trait]
impl BackgroundService for Housekeeping {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut interval = tokio::time::interval(Self::TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut ticks: u32 = 0;

        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = interval.tick() => {
                    ticks = ticks.wrapping_add(1);
                    self.tick(crate::clock::now_ms(), ticks.is_multiple_of(Self::LIMITER_EVICTION_EVERY));
                }
            }
        }
    }
}

/// Reloads the configuration when its files change, at the `reload { watch = ... }` interval.
/// The interval is read on every tick, so a reload can turn the watch on or off.
pub struct ConfigWatcher {
    state: Arc<AppState>,
}

impl ConfigWatcher {
    const TICK: Duration = Duration::from_secs(1);

    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    /// Applies changed files; a change that needs a restart is reported once.
    async fn reload(&self, reported: &mut bool) {
        let state = Arc::clone(&self.state);
        let outcome = tokio::task::spawn_blocking(move || state.reload()).await;

        match outcome {
            Ok(ReloadOutcome::Swapped) => {
                *reported = false;
                tracing::info!("config files changed, reloaded");
            },
            Ok(ReloadOutcome::NeedsUpgrade(reason)) if !*reported => {
                *reported = true;
                tracing::warn!("config files changed but {reason}: restart ophan to apply them");
            },
            Ok(_) => {},
            Err(e) => tracing::error!("config reload task failed: {e}"),
        }
    }
}

#[async_trait::async_trait]
impl BackgroundService for ConfigWatcher {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut interval = tokio::time::interval(Self::TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_check = Instant::now();
        let mut reported = false;

        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = interval.tick() => {
                    let Some(watch) = self.state.config.load().master.reload.watch else {
                        continue;
                    };

                    if last_check.elapsed() >= watch {
                        last_check = Instant::now();
                        self.reload(&mut reported).await;
                    }
                }
            }
        }
    }
}
