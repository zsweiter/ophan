//! The one clock of the gateway: milliseconds since the UNIX epoch, read from the monotonic
//! clock. It is the wall clock at startup and never goes back afterwards, so durations stay
//! exact while time stamps keep a meaning shared with other processes and replicas.

use std::sync::LazyLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Anchor {
    instant: Instant,
    epoch_ms: u64,
}

static ANCHOR: LazyLock<Anchor> = LazyLock::new(|| Anchor {
    instant: Instant::now(),
    epoch_ms: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64),
});

/// Milliseconds since the UNIX epoch; never 0 and never decreasing.
#[inline]
pub fn now_ms() -> u64 {
    let anchor = &*ANCHOR;
    anchor.epoch_ms.saturating_add(anchor.instant.elapsed().as_millis() as u64).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_wall_clock_and_never_goes_back() {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
        let first = now_ms();
        assert!(first.abs_diff(wall) < 5_000, "{first} vs {wall}");

        let mut previous = first;
        for _ in 0..1_000 {
            let now = now_ms();
            assert!(now >= previous);
            previous = now;
        }
    }
}
