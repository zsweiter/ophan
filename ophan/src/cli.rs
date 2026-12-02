use cli::{Parser, Subcommand};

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

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(flag = "--doctor", help = "Run diagnostics and system health checks")]
    Doctor,

    #[cfg(all(unix, feature = "upgrade"))]
    #[arg(
        flag = "--upgrade",
        help = "Install a release ([latest] or X.Y.Z) and hand the running instance over to it"
    )]
    Upgrade(Option<ReleaseTarget>),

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
    fn all_needs_reload() {
        assert!(parse(&["--all", "-t", "-c", "x"]).is_err());
    }
}
