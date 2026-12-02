use pingora::server::{ShutdownSignal, ShutdownSignalWatch};
use std::sync::Arc;
use tokio::signal::unix;

use crate::lifecycle;
use crate::state::AppState;
use crate::state::ReloadOutcome;
#[cfg(feature = "upgrade")]
use crate::sys::systemd::Systemd;
#[cfg(feature = "upgrade")]
use crate::sys::upgrade::Upgrade;

/// A Unix shutdown watcher that awaits for Unix signals.
///
/// - `SIGHUP`: reload. With zero-downtime upgrade, when the binary on disk was replaced, or the
///   listeners or their TLS files changed, a new process takes over the listeners; otherwise
///   the configuration is swapped in place.
/// - `SIGUSR2`: reload everything: a new process always takes over (`ophan -s reload --all`).
/// - `SIGTERM`, `SIGINT`: graceful terminate, after the `shutdown { drain_delay }`; a second
///   signal skips the rest of the delay.
/// - `SIGQUIT`: hand the listeners over to a process already started in upgrade mode
pub struct UnixShutdownSignalWatch {
    pub state: Arc<AppState>,
}

impl UnixShutdownSignalWatch {
    /// Starts a new process that takes over from this one. `false` when it could not start and
    /// this process keeps serving.
    #[cfg(feature = "upgrade")]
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
    /// The reload runs off the runtime: it may resolve the names of new `discovery` blocks.
    async fn upgrade_reason(&self) -> Option<&'static str> {
        #[cfg(feature = "upgrade")]
        if Upgrade::binary_replaced() {
            return Some("the binary was replaced");
        }

        let state = Arc::clone(&self.state);
        match tokio::task::spawn_blocking(move || state.reload()).await {
            Ok(ReloadOutcome::NeedsUpgrade(reason)) => Some(reason),
            Ok(ReloadOutcome::Swapped) => {
                tracing::info!("config reloaded");
                None
            },
            Ok(ReloadOutcome::NoChange) => None,
            Err(e) => {
                tracing::error!("config reload failed: {e}");
                None
            },
        }
    }

    /// `SIGHUP`. Returns `true` when a new process took over.
    async fn reload(&self) -> bool {
        #[cfg(feature = "upgrade")]
        {
            Systemd::reloading();

            if let Some(reason) = self.upgrade_reason().await
                && self.hand_over(reason).await
            {
                return true;
            }

            Systemd::ready();
            false
        }

        #[cfg(not(feature = "upgrade"))]
        {
            if let Some(reason) = self.upgrade_reason().await {
                tracing::warn!("config reload skipped, {reason}: restart ophan to apply it");
            }
            false
        }
    }

    /// Stops reporting ready, keeps serving for the drain delay, then lets pingora close the
    /// listeners and wait for in-flight requests.
    async fn terminate(&self, sigterm: &mut unix::Signal, sigint: &mut unix::Signal) -> ShutdownSignal {
        lifecycle::start_draining();
        #[cfg(feature = "upgrade")]
        Systemd::stopping();

        let delay = self.state.config.load().master.shutdown.drain_delay;
        if !delay.is_zero() {
            tracing::info!("draining for {}ms before closing the listeners", delay.as_millis());
            tokio::select! {
                _ = tokio::time::sleep(delay) => {},
                _ = sigterm.recv() => tracing::warn!("second termination signal, closing the listeners now"),
                _ = sigint.recv() => tracing::warn!("second termination signal, closing the listeners now"),
            }
        }

        self.state.xdp.detach();
        ShutdownSignal::GracefulTerminate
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
                    if cfg!(feature = "upgrade") {
                        self.state.xdp.detach();
                        return ShutdownSignal::GracefulUpgrade;
                    }
                    tracing::warn!("SIGQUIT ignored: this build has no zero-downtime upgrade");
                },
                _ = sighup.recv() => {
                    if self.reload().await {
                        return ShutdownSignal::GracefulUpgrade;
                    }
                },
                _ = sigusr2.recv() => {
                    #[cfg(feature = "upgrade")]
                    {
                        Systemd::reloading();

                        if self.hand_over("full reload requested").await {
                            return ShutdownSignal::GracefulUpgrade;
                        }

                        Systemd::ready();
                    }

                    #[cfg(not(feature = "upgrade"))]
                    tracing::warn!("SIGUSR2 ignored: this build has no zero-downtime upgrade");
                },
                _ = sigterm.recv() => return self.terminate(&mut sigterm, &mut sigint).await,
                _ = sigint.recv() => return self.terminate(&mut sigterm, &mut sigint).await,
            }
        }
    }
}
