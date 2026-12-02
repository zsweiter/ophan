//! Process lifecycle as reported by the health probes of the admin listener.

use std::sync::atomic::{AtomicBool, Ordering};

static STARTED: AtomicBool = AtomicBool::new(false);
static DRAINING: AtomicBool = AtomicBool::new(false);

/// The gateways are built and their services are about to accept traffic.
pub fn mark_started() {
    STARTED.store(true, Ordering::Release);
}

/// Termination began: the process stops reporting ready and closes keep-alive connections.
pub fn start_draining() {
    DRAINING.store(true, Ordering::Release);
}

pub fn is_started() -> bool {
    STARTED.load(Ordering::Acquire)
}

#[inline]
pub fn is_draining() -> bool {
    DRAINING.load(Ordering::Relaxed)
}

pub fn is_ready() -> bool {
    is_started() && !is_draining()
}
