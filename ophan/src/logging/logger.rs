use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;

use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

use crate::config::{LogConfig, LogFormat, LogOutput};
use crate::logging::access::{AccessLog, AccessLogGuard};
use crate::sys::error::ExitCode;

/// Process-wide logging and the access log.
///
/// Every sink is written by a background thread; keep the value alive until shutdown so
/// buffered lines are flushed.
pub struct Logger {
    _access_log: Option<AccessLogGuard>,
    _guard: WorkerGuard,
}

impl Logger {
    /// Log lines buffered per sink before new lines are dropped.
    const BUFFERED_LINES: usize = 16 * 1024;

    /// `OPHAN_LOG_FORMAT` and `OPHAN_LOG_LEVEL` override the `logging` block, and `RUST_LOG`
    /// overrides the level per target.
    pub fn init(config: &LogConfig) -> Result<Self, ExitCode> {
        let format = Self::env_override("OPHAN_LOG_FORMAT", config.format)?;
        let level = Self::env_override("OPHAN_LOG_LEVEL", config.level)?;

        let (writer, guard) = Self::sink(&config.output)?;

        let level_filter = LevelFilter::from_str(level.as_str()).unwrap_or(LevelFilter::WARN);
        let filter = EnvFilter::builder().with_default_directive(level_filter.into()).from_env_lossy();
        let ansi = Self::is_terminal(&config.output);

        let layer = match format {
            LogFormat::Text => fmt::layer()
                .with_writer(writer)
                .with_ansi(ansi)
                .with_thread_ids(true)
                .with_thread_names(true)
                .with_target(false)
                .boxed(),
            LogFormat::Json => fmt::layer()
                .json()
                .with_writer(writer)
                .with_current_span(false)
                .with_span_list(false)
                .with_target(false)
                .boxed(),
        };

        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(filter).with(layer)).map_err(|e| {
            eprintln!("failed to initialize tracing subscriber: {e}");
            ExitCode::Software
        })?;

        let access_log = match &config.access_log {
            Some(LogOutput::Stderr) => AccessLog::install(std::io::stderr(), format),
            Some(LogOutput::Stdout) => AccessLog::install(std::io::stdout(), format),
            Some(LogOutput::File(path)) => AccessLog::install(Self::open(path)?, format),
            None => None,
        };

        Ok(Self { _access_log: access_log, _guard: guard })
    }

    fn env_override<T: FromStr<Err = String>>(var: &str, configured: T) -> Result<T, ExitCode> {
        match std::env::var(var) {
            Ok(value) if !value.trim().is_empty() => T::from_str(value.trim()).map_err(|e| {
                eprintln!("{var}: {e}");
                ExitCode::Config
            }),
            _ => Ok(configured),
        }
    }

    fn is_terminal(output: &LogOutput) -> bool {
        use std::io::IsTerminal;
        match output {
            LogOutput::Stderr => std::io::stderr().is_terminal(),
            LogOutput::Stdout => std::io::stdout().is_terminal(),
            LogOutput::File(_) => false,
        }
    }

    fn sink(output: &LogOutput) -> Result<(NonBlocking, WorkerGuard), ExitCode> {
        Ok(match output {
            LogOutput::Stderr => Self::non_blocking(std::io::stderr()),
            LogOutput::Stdout => Self::non_blocking(std::io::stdout()),
            LogOutput::File(path) => Self::non_blocking(Self::open(path)?),
        })
    }

    fn open(path: &str) -> Result<std::fs::File, ExitCode> {
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                eprintln!("failed to create log directory '{}': {e}", parent.display());
                ExitCode::Config
            })?;
        }

        OpenOptions::new().create(true).append(true).open(path).map_err(|e| {
            eprintln!("failed to open log file '{path}': {e}");
            ExitCode::Config
        })
    }

    fn non_blocking<W>(writer: W) -> (NonBlocking, WorkerGuard)
    where
        W: Write + Send + 'static,
    {
        NonBlockingBuilder::default().buffered_lines_limit(Self::BUFFERED_LINES).finish(writer)
    }
}
