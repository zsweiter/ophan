use cli::{Parser, Subcommand};

use crate::admin::Probe;

#[cfg(all(unix, feature = "upgrade"))]
use crate::sys::Signal;
#[cfg(all(unix, feature = "upgrade"))]
use crate::sys::release::ReleaseTarget;

#[derive(Subcommand, Debug, PartialEq)]
pub enum Command {
    #[arg(short = "t", flag = "--test", help = "Validate configuration syntax")]
    Test,

    #[arg(short = "v", flag = "--version", help = "Print version and exit")]
    Version,

    #[arg(
        flag = "--probe",
        help = "Ask the admin listener for a probe ([ready], live or startup); exit 0 when it passes, 1 otherwise"
    )]
    Probe(Option<Probe>),

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(flag = "--doctor", help = "Run diagnostics and system health checks")]
    Doctor,

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(
        flag = "--update",
        help = "Install the newest release without breaking changes and hand the running instance over to it"
    )]
    Update,

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(
        flag = "--upgrade",
        help = "Install a release ([latest] or X.Y.Z), asking before breaking changes, and hand the running instance over to it"
    )]
    Upgrade(Option<ReleaseTarget>),

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(
        flag = "--rollback",
        help = "Put back the binary the last update replaced and hand the running instance over to it"
    )]
    Rollback,

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(short = "s", flag = "--signal", help = "Send control signal to running instance")]
    Signal(Signal),

    #[cfg(target_os = "linux")]
    #[arg(flag = "--systemd-setup", help = "Install systemd unit files (Linux only)")]
    SystemdSetup,
}

#[derive(Parser, Debug)]
pub struct CliApp {
    #[arg(short = "c", flag = "--config", help = "Path to the configuration file")]
    pub config: Option<String>,

    #[arg(short = "P", flag = "--pid-file", help = "Override default PID file path")]
    pub pid_file: Option<String>,

    #[arg(flag = "--all", help = "With '-s reload': hand every listener over to a new process")]
    pub all: bool,

    #[arg(
        flag = "--check",
        help = "With '--update' or '--upgrade': only report the release it would install; exit 1 when there is one"
    )]
    pub check: bool,

    #[arg(
        flag = "--yes",
        help = "With '--upgrade': install a release with breaking changes without asking"
    )]
    pub yes: bool,

    #[arg(subcommand)]
    pub cmd: Option<Command>,
}

impl CliApp {
    pub fn validate(&self) -> Result<(), String> {
        if matches!(self.cmd, Some(Command::Test)) && self.config.is_none() {
            return Err("The '--test' flag requires a configuration file via '-c' or '--config'.".into());
        }
        #[cfg(all(unix, feature = "upgrade"))]
        if self.all && !matches!(self.cmd, Some(Command::Signal(Signal::Reload))) {
            return Err("The '--all' flag only applies to '-s reload'.".into());
        }
        #[cfg(not(all(unix, feature = "upgrade")))]
        if self.all {
            return Err("The '--all' flag only applies to '-s reload'.".into());
        }

        #[cfg(all(unix, feature = "upgrade"))]
        let (installs, upgrades) = (
            matches!(self.cmd, Some(Command::Update | Command::Upgrade(_))),
            matches!(self.cmd, Some(Command::Upgrade(_))),
        );
        #[cfg(not(all(unix, feature = "upgrade")))]
        let (installs, upgrades) = (false, false);

        if self.check && !installs {
            return Err("The '--check' flag only applies to '--update' and '--upgrade'.".into());
        }
        if self.yes && !upgrades {
            return Err("The '--yes' flag only applies to '--upgrade'.".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliApp, String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        CliApp::parse_from(&args).and_then(|app| app.validate().map(|()| app))
    }

    #[cfg(all(unix, feature = "upgrade"))]
    #[test]
    fn reload_all() {
        let app = parse(&["-s", "reload", "--all", "-c", "/etc/ophan/master.conf"]).unwrap();
        assert!(app.all);
        assert_eq!(app.cmd, Some(Command::Signal(Signal::Reload)));

        assert!(!parse(&["-s", "reload"]).unwrap().all);
    }

    #[test]
    fn probe_defaults_to_ready() {
        assert_eq!(parse(&["--probe"]).unwrap().cmd, Some(Command::Probe(None)));
        assert_eq!(
            parse(&["--probe", "live"]).unwrap().cmd,
            Some(Command::Probe(Some(Probe::Live)))
        );
        assert_eq!(
            parse(&["--probe", "startup", "-c", "/etc/ophan/master.conf"]).unwrap().cmd,
            Some(Command::Probe(Some(Probe::Startup)))
        );
        assert!(parse(&["--probe", "healthy"]).is_err());
    }

    #[cfg(all(unix, feature = "upgrade"))]
    #[test]
    fn release_commands() {
        assert_eq!(parse(&["--update"]).unwrap().cmd, Some(Command::Update));
        assert_eq!(parse(&["--rollback"]).unwrap().cmd, Some(Command::Rollback));
        assert_eq!(parse(&["--upgrade"]).unwrap().cmd, Some(Command::Upgrade(None)));
        assert_eq!(
            parse(&["--upgrade", "latest", "--yes"]).unwrap().cmd,
            Some(Command::Upgrade(Some(ReleaseTarget::Latest)))
        );

        assert!(parse(&["--update", "--check"]).unwrap().check);
        assert!(parse(&["--check", "--upgrade", "0.3.0"]).unwrap().check);
        assert!(parse(&["--rollback", "--check"]).is_err());
        assert!(parse(&["--update", "--yes"]).is_err());
        assert!(parse(&["--check"]).is_err());
    }

    #[test]
    fn all_needs_reload() {
        assert!(parse(&["--all", "-t", "-c", "x"]).is_err());
    }
}
