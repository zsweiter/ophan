use ophan::cli::{CliApp, Command};
use ophan::config;
use ophan::sys::error::ExitCode;

#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(windows)]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    if let Err(code) = main_entry() {
        return code;
    }

    ExitCode::Ok
}

fn apply_config_path(path: &str) -> Result<(), ExitCode> {
    config::set_config_path(path).map_err(|_| {
        eprintln!(
            "Error: config path already initialized to '{}', cannot use '{path}'",
            config::get_config_path().display()
        );
        ExitCode::Software
    })
}

fn main_entry() -> Result<(), ExitCode> {
    let app = CliApp::parse();

    if let Err(e) = app.validate() {
        eprintln!("Error: {e}");
        return Err(ExitCode::Usage);
    }

    match app.cmd {
        None => {
            if let Some(ref cfg) = app.config {
                apply_config_path(cfg)?;
            }

            let config_path = config::get_config_path();
            match config::ConfigSeed::apply(config_path) {
                Ok(true) => eprintln!("No configuration at {}, copied the defaults", config_path.display()),
                Ok(false) => {},
                Err(e) => eprintln!(
                    "Warning: cannot copy the default configuration to {}: {e}",
                    config_path.display()
                ),
            }
            ophan::bootstrap(app.pid_file.clone())
        },

        Some(Command::Probe(probe)) => {
            use ophan::admin::Probe;
            use ophan::sys::probe::{PROBE_TIMEOUT, ProbeTarget};

            if let Some(ref cfg) = app.config {
                apply_config_path(cfg)?;
            }

            let admin = config::load_admin().map_err(|e| {
                eprintln!("{e}");
                ExitCode::Unhealthy
            })?;
            let target = ProbeTarget::new(admin.as_ref(), probe.unwrap_or(Probe::Ready)).map_err(|e| {
                eprintln!("Error: {e}");
                ExitCode::Unhealthy
            })?;

            if target.passes(PROBE_TIMEOUT) {
                Ok(())
            } else {
                Err(ExitCode::Unhealthy)
            }
        },

        Some(Command::Version) => {
            println!("ophan {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        },

        Some(Command::Test) => {
            let path = app.config.unwrap_or_default();
            apply_config_path(&path)?;

            match config::load_config() {
                Ok(_) => {
                    println!("✔ Configuration is valid");
                    Ok(())
                },
                Err(e) => {
                    eprintln!("{e}");
                    Err(ExitCode::Config)
                },
            }
        },

        #[cfg(all(unix, feature = "upgrade"))]
        Some(Command::Signal(signal)) => {
            use nix::sys::signal::kill;
            use nix::unistd::Pid;

            use ophan::sys::pid::read_pid;
            use ophan::sys::{OsSignal, Signal};

            let config_path = app.config.as_ref().map(std::path::PathBuf::from);
            let (pid, _) = read_pid(app.pid_file.as_deref(), config_path.as_ref())?;

            let os_signal = match signal {
                Signal::Reload if app.all => OsSignal::SIGUSR2,
                signal => signal.into(),
            };
            if let Err(e) = kill(Pid::from_raw(pid), os_signal) {
                eprintln!("Error: failed to send signal to PID {pid}: {e}");
                return Err(ExitCode::OsErr);
            }

            println!("Signal sent to PID {pid} ({os_signal})");
            Ok(())
        },

        #[cfg(all(unix, feature = "upgrade"))]
        Some(Command::Update) => release::install(&app, ophan::sys::release::ReleaseTarget::Compatible),

        #[cfg(all(unix, feature = "upgrade"))]
        Some(Command::Upgrade(ref target)) => {
            release::install(&app, target.clone().unwrap_or(ophan::sys::release::ReleaseTarget::Latest))
        },

        #[cfg(all(unix, feature = "upgrade"))]
        Some(Command::Rollback) => release::rollback(&app),

        #[cfg(all(unix, feature = "upgrade"))]
        Some(Command::Doctor) => {
            use nix::sys::signal::kill;
            use nix::unistd::Pid;
            use ophan::config::get_config_path;
            use ophan::sys::pid::read_pid;

            let mut all_ok = true;

            if let Some(ref path) = app.config {
                apply_config_path(path)?;
            }

            let (pid, pid_path) = read_pid(app.pid_file.as_deref(), Some(get_config_path()))?;

            match kill(Pid::from_raw(pid), None) {
                Ok(_) => println!("PID file:      ✔ {} running (PID {})", pid_path.display(), pid),
                Err(_) => {
                    println!(
                        "PID file:      ⚠ {} exists but process {} not running",
                        pid_path.display(),
                        pid
                    );
                },
            };

            if let Ok(config) = config::load_config()
                && let ophan::config::LogOutput::File(ref log_file) = config.master.log.output
            {
                let log_path = std::path::Path::new(log_file);
                if let Some(parent) = log_path.parent() {
                    if parent.exists() {
                        println!("Error log:     ✔ {} writable", parent.display());
                    } else {
                        println!("Error log:     ✘ parent directory '{}' does not exist", parent.display());
                        all_ok = false;
                    }
                }
            }

            if all_ok { Ok(()) } else { Err(ExitCode::Config) }
        },

        #[cfg(target_os = "linux")]
        Some(Command::SystemdSetup) => {
            eprintln!("Error: 'systemd-setup' is not implemented yet");
            Err(ExitCode::Unavailable)
        },
    }
}

#[cfg(all(unix, feature = "upgrade"))]
mod release {
    use std::io::{BufRead, IsTerminal, Write};
    use std::path::Path;

    use ophan::cli::CliApp;
    use ophan::config;
    use ophan::sys::error::ExitCode;
    use ophan::sys::release::{Plan, Release, ReleaseTarget};

    use super::apply_config_path;

    /// `--update` and `--upgrade`.
    pub fn install(app: &CliApp, target: ReleaseTarget) -> Result<(), ExitCode> {
        let config_path = config_path(app)?;
        let release = Release::new(target).map_err(fail(ExitCode::OsErr))?;
        let resolution = release.resolve().map_err(fail(ExitCode::Unavailable))?;

        if let Some(ref skipped) = resolution.skipped {
            println!("ophan {skipped} is available with breaking changes: install it with --upgrade");
        }

        let Some(plan) = resolution.plan else {
            println!("ophan {} is up to date", release.current());
            return Ok(());
        };

        let breaking = if plan.is_breaking() { " (breaking changes)" } else { "" };
        if app.check {
            println!("ophan {} → {}{breaking}: {}", plan.from, plan.to, plan.notes_url());
            return Err(ExitCode::Unhealthy);
        }

        if plan.is_breaking() && !app.yes && !confirm(&plan)? {
            println!("Nothing installed");
            return Ok(());
        }
        if plan.is_downgrade() {
            println!("Installing {}, older than the installed {}", plan.to, plan.from);
        }

        release.install(&plan, config_path).map_err(fail(ExitCode::Unavailable))?;
        println!("Installed ophan {} at {}", plan.to, release.exe().display());

        reload(app, config_path, &plan.to.to_string())
    }

    /// `--rollback`.
    pub fn rollback(app: &CliApp) -> Result<(), ExitCode> {
        let config_path = config_path(app)?;
        let release = Release::new(ReleaseTarget::Latest).map_err(fail(ExitCode::OsErr))?;

        let version = release.rollback(config_path).map_err(fail(ExitCode::Unavailable))?;
        let version = version.unwrap_or_else(|| "the previous version".into());
        println!(
            "Restored ophan {version} at {}; ophan {} is kept as the previous binary",
            release.exe().display(),
            release.current()
        );

        reload(app, config_path, &version)
    }

    fn config_path(app: &CliApp) -> Result<&'static Path, ExitCode> {
        if let Some(ref path) = app.config {
            apply_config_path(path)?;
        }
        Ok(config::get_config_path())
    }

    /// Asks before installing a release with breaking changes. Without a terminal it refuses:
    /// scripts pass `--yes`.
    fn confirm(plan: &Plan) -> Result<bool, ExitCode> {
        let notice = format!(
            "ophan {} → {} has breaking changes; read {} first",
            plan.from,
            plan.to,
            plan.notes_url()
        );

        if !std::io::stdin().is_terminal() {
            eprintln!("Error: {notice}, then pass --yes to install it");
            return Err(ExitCode::Usage);
        }

        print!("{notice}.\nInstall it? [y/N] ");
        let _ = std::io::stdout().flush();

        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer).map_err(fail(ExitCode::OsErr))?;

        Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
    }

    fn reload(app: &CliApp, config_path: &Path, version: &str) -> Result<(), ExitCode> {
        match Release::reload_running(app.pid_file.as_deref(), config_path) {
            Ok(Some(pid)) => println!("PID {pid} is handing its listeners over to ophan {version}"),
            Ok(None) => println!("No running instance found; start ophan to use ophan {version}"),
            Err(e) => {
                eprintln!("Error: the binary is installed but the running instance was not reloaded: {e}");
                return Err(ExitCode::OsErr);
            },
        }
        Ok(())
    }

    fn fail<E: std::fmt::Display>(code: ExitCode) -> impl Fn(E) -> ExitCode {
        move |e| {
            eprintln!("Error: {e}");
            code
        }
    }
}
