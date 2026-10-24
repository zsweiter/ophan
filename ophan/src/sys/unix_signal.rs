use pingora::server::{ShutdownSignal, ShutdownSignalWatch};
use std::sync::Arc;
use tokio::signal::unix;

use crate::state::AppState;
use crate::state::ReloadOutcome;
use crate::sys::systemd::Systemd;
use crate::sys::upgrade::Upgrade;

/// A Unix shutdown watcher that awaits for Unix signals.
///
/// - `SIGHUP`: reload. When the binary on disk was replaced, or the listeners or their TLS
///   files changed, a new process takes over the listeners (zero-downtime upgrade); otherwise
///   the configuration is swapped in place.
/// - `SIGUSR2`: reload everything: a new process always takes over (`ophan -s reload --all`).
/// - `SIGTERM`, `SIGINT`: graceful terminate
/// - `SIGQUIT`: hand the listeners over to a process already started in upgrade mode
pub struct UnixShutdownSignalWatch {
    pub state: Arc<AppState>,
}

impl UnixShutdownSignalWatch {
    /// Starts a new process that takes over from this one. `false` when it could not start and
    /// this process keeps serving.
    async fn hand_over(&self, reason: &str) -> bool {
        let config = crate::config::get_config_path();
        let started = tokio::task::spawn_blocking(move || Upgrade::respawn_self(config))
            .await
            .map_err(|e| e.to_string())
            .and_then(|result| result);

        match started {
            Ok(()) => {
                tracing::warn!("{reason}, handing over to a new process");
                self.state.xdp.detach();
                true
            },
            Err(e) => {
                tracing::error!("{reason} but the new process could not start, keeping the current one: {e}");
                false
            },
        }
    }

    /// Why a reload must hand over to a new process, or `None` once it reloaded in place.
    fn upgrade_reason(&self) -> Option<&'static str> {
        if Upgrade::binary_replaced() {
            return Some("the binary was replaced");
        }

        match self.state.reload() {
            ReloadOutcome::NeedsUpgrade(reason) => Some(reason),
            ReloadOutcome::Swapped => {
                tracing::info!("config reloaded");
                None
            },
            ReloadOutcome::NoChange => None,
        }
    }
}

#[async_trait::async_trait]
impl ShutdownSignalWatch for UnixShutdownSignalWatch {
    async fn recv(&self) -> ShutdownSignal {
        let mut sigquit = unix::signal(unix::SignalKind::quit()).unwrap();
        let mut sighup = unix::signal(unix::SignalKind::hangup()).unwrap();
        let mut sigterm = unix::signal(unix::SignalKind::terminate()).unwrap();
        let mut sigint = unix::signal(unix::SignalKind::interrupt()).unwrap();
        let mut sigusr2 = unix::signal(unix::SignalKind::user_defined2()).unwrap();

        loop {
            tokio::select! {
                _ = sigquit.recv() => {
                    self.state.xdp.detach();
                    return ShutdownSignal::GracefulUpgrade
                },
                _ = sighup.recv() => {
                    Systemd::reloading();

                    if let Some(reason) = self.upgrade_reason()
                        && self.hand_over(reason).await
                    {
                        return ShutdownSignal::GracefulUpgrade;
                    }

                    Systemd::ready();
                },
                _ = sigusr2.recv() => {
                    Systemd::reloading();

                    if self.hand_over("full reload requested").await {
                        return ShutdownSignal::GracefulUpgrade;
                    }

                    Systemd::ready();
                },
                _ = sigterm.recv() => {
                    Systemd::stopping();
                    self.state.xdp.detach();
                    return ShutdownSignal::GracefulTerminate
                },
                _ = sigint.recv() => {
                    Systemd::stopping();
                    self.state.xdp.detach();
                    return ShutdownSignal::GracefulTerminate
                },
            }
        }
    }
}
