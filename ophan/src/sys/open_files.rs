//! The open file limit of the process. Every client connection takes a descriptor and a
//! proxied request a second one towards its upstream; at the limit `accept()` fails and the
//! gateway stops taking connections.

use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit, setrlimit};

/// Below this limit the gateway warns at startup.
pub const LOW_OPEN_FILES: u64 = 4096;

/// Soft limit requested when the hard limit is unlimited, which some systems do not accept
/// as a soft limit.
const UNLIMITED_CEILING: u64 = 1 << 20;

/// Largest soft limit macOS accepts (`OPEN_MAX`), tried when a higher one is refused.
const FALLBACK_CEILING: u64 = 10_240;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFiles {
    /// Soft limit inherited from the parent process.
    pub inherited: u64,
    /// Soft limit in effect.
    pub soft: u64,
    pub hard: u64,
}

/// Soft limit to ask for: `wanted` when configured, otherwise as high as `hard` allows and
/// never lower than what was inherited.
fn target(inherited: u64, hard: u64, wanted: Option<u64>) -> u64 {
    let ceiling = if hard == RLIM_INFINITY { UNLIMITED_CEILING } else { hard };
    wanted.unwrap_or_else(|| ceiling.max(inherited))
}

/// Raises the soft limit to the hard limit, or sets `wanted`. A `wanted` above the hard limit
/// raises the hard limit too, which needs root or `CAP_SYS_RESOURCE`; without them the soft
/// limit goes as high as the hard one allows.
pub fn raise(wanted: Option<u64>) -> nix::Result<OpenFiles> {
    let (inherited, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    let target = target(inherited, hard, wanted);

    let attempts = [(target, hard.max(target)), (target.min(hard), hard), (FALLBACK_CEILING.min(target), hard)];
    for (soft, hard) in attempts {
        if setrlimit(Resource::RLIMIT_NOFILE, soft, hard).is_ok() {
            break;
        }
    }

    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    Ok(OpenFiles { inherited, soft, hard })
}

/// Applies `max_open_files`, or the highest limit allowed, and reports a limit that stays low.
pub fn apply(wanted: Option<u64>) {
    let limits = match raise(wanted) {
        Ok(limits) => limits,
        Err(e) => {
            tracing::warn!("could not read or raise the open file limit: {e}");
            return;
        },
    };

    if limits.soft != limits.inherited {
        tracing::info!("open file limit set to {} (was {})", limits.soft, limits.inherited);
    }

    if let Some(wanted) = wanted
        && limits.soft < wanted
    {
        tracing::warn!(
            "max_open_files = {wanted} is above the hard limit of {}: the limit stays at {}",
            limits.hard,
            limits.soft
        );
    }

    if limits.soft < LOW_OPEN_FILES {
        tracing::warn!(
            "the open file limit is {}: new connections are refused once it is reached, at about {} \
             proxied connections. Raise the hard limit: `ulimit -Hn`, `LimitNOFILE=` in systemd, \
             `--ulimit nofile=` in Docker, or `max_open_files` in the master block when running as root",
            limits.soft,
            limits.soft / 2
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raises_to_the_hard_limit_by_default() {
        assert_eq!(target(1024, 524_288, None), 524_288);
        assert_eq!(target(1024, RLIM_INFINITY, None), UNLIMITED_CEILING);
        assert_eq!(
            target(2_000_000, RLIM_INFINITY, None),
            2_000_000,
            "never below the inherited limit"
        );
    }

    #[test]
    fn a_configured_limit_wins() {
        assert_eq!(target(1024, 524_288, Some(65_536)), 65_536);
        assert_eq!(target(1_048_576, 1_048_576, Some(4096)), 4096, "a lower limit is honored");
        assert_eq!(target(1024, 4096, Some(65_536)), 65_536, "above the hard limit is attempted");
    }

    #[test]
    fn raising_keeps_a_usable_limit() {
        let limits = raise(None).unwrap();
        assert!(limits.soft >= limits.inherited);
        assert!(limits.soft <= limits.hard || limits.hard == RLIM_INFINITY);
    }
}
