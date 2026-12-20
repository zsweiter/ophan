//! `ophan --update`, `--upgrade` and `--rollback`: install a GitHub release over the installed
//! binary, or put the previous one back.
//!
//! `--update` installs the newest release compatible with the running one: the same minor
//! while ophan is 0.x, the same major from 1.0. `--upgrade` installs the newest release, or a
//! given one, and asks before crossing a breaking change. Drafts and pre-releases are never
//! picked; a pre-release is installed only by naming it.
//!
//! The release archive and its `.sha256` are downloaded with `curl`, the checksum is verified,
//! and the new binary must report the expected version and accept the current configuration
//! before it replaces the installed one. The previous binary is kept next to it as `ophan.old`,
//! which `--rollback` swaps back. The running instance then gets `SIGHUP` and hands its
//! listeners over to the new binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Release requested by `--update` or `--upgrade`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseTarget {
    /// The newest release without breaking changes (`--update`).
    Compatible,
    /// The newest release (`--upgrade`, `--upgrade latest`).
    Latest,
    /// A given release (`--upgrade X.Y.Z`).
    Version(Version),
}

impl FromStr for ReleaseTarget {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("latest") {
            return Ok(Self::Latest);
        }

        Version::parse(s.strip_prefix('v').unwrap_or(s))
            .map(Self::Version)
            .map_err(|_| "expected 'latest' or a version like 0.1.32")
    }
}

/// Move from the installed version to another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub from: Version,
    pub to: Version,
}

impl Plan {
    /// Whether `to` may need changes in the configuration: another minor while 0.x, another
    /// major from 1.0, in either direction.
    pub fn is_breaking(&self) -> bool {
        !Release::compatible(&self.from, &self.to)
    }

    pub fn is_downgrade(&self) -> bool {
        self.to < self.from
    }

    /// Release page with the notes of `to`.
    pub fn notes_url(&self) -> String {
        format!("https://github.com/{}/releases/tag/v{}", Release::REPO, self.to)
    }
}

/// What a target resolves to against the published releases.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Resolution {
    /// `None` when the installed version is already the one requested.
    pub plan: Option<Plan>,
    /// For [`ReleaseTarget::Compatible`]: a newer release that `--update` skips because it has
    /// breaking changes.
    pub skipped: Option<Version>,
}

/// Fields of a release in the GitHub releases API.
#[derive(Deserialize)]
struct PublishedRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

pub struct Release {
    exe: PathBuf,
    target: ReleaseTarget,
    current: Version,
}

impl Release {
    const REPO: &str = "zsweiter/ophan";

    pub fn new(target: ReleaseTarget) -> Result<Self, String> {
        let exe = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|e| format!("cannot locate the ophan binary: {e}"))?;
        let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| format!("invalid ophan version: {e}"))?;

        Ok(Self { exe, target, current })
    }

    pub fn exe(&self) -> &Path {
        &self.exe
    }

    pub fn current(&self) -> &Version {
        &self.current
    }

    /// Resolves the target. Only `Compatible` and `Latest` query GitHub.
    pub fn resolve(&self) -> Result<Resolution, String> {
        if let ReleaseTarget::Version(version) = &self.target {
            return Ok(Self::select(&[], &self.current, &ReleaseTarget::Version(version.clone())));
        }

        let published = Self::published()?;
        Ok(Self::select(&published, &self.current, &self.target))
    }

    /// Picks the release `target` names among the `published` stable releases.
    fn select(published: &[Version], current: &Version, target: &ReleaseTarget) -> Resolution {
        let newest = |compatible_only: bool| {
            published
                .iter()
                .filter(|v| *v > current && (!compatible_only || Self::compatible(current, v)))
                .max()
                .cloned()
        };

        let (to, skipped) = match target {
            ReleaseTarget::Version(version) => (Some(version.clone()).filter(|v| v != current), None),
            ReleaseTarget::Latest => (newest(false), None),
            ReleaseTarget::Compatible => {
                let to = newest(true);
                let skipped = newest(false).filter(|latest| Some(latest) != to.as_ref());
                (to, skipped)
            },
        };

        Resolution {
            plan: to.map(|to| Plan { from: current.clone(), to }),
            skipped,
        }
    }

    /// Whether `b` keeps the configuration of `a` working: the same minor while 0.x, the same
    /// major from 1.0.
    fn compatible(a: &Version, b: &Version) -> bool {
        if a.major == 0 || b.major == 0 {
            a.major == b.major && a.minor == b.minor
        } else {
            a.major == b.major
        }
    }

    /// Installs the release of `plan`.
    pub fn install(&self, plan: &Plan, config: &Path) -> Result<(), String> {
        self.ensure_self_managed()?;

        let version = plan.to.to_string();
        let package = Self::package_name(&version)?;
        let url = format!(
            "https://github.com/{}/releases/download/v{version}/{package}.tar.gz",
            Self::REPO
        );

        let work = WorkDir::create()?;
        let archive = work.path().join(format!("{package}.tar.gz"));
        let checksum = work.path().join(format!("{package}.tar.gz.sha256"));

        println!("Downloading {url}");
        Self::download(&url, &archive)?;
        Self::download(&format!("{url}.sha256"), &checksum)?;
        Self::verify_checksum(&archive, &checksum)?;

        Self::run(
            Command::new("tar").arg("-xzf").arg(&archive).arg("-C").arg(work.path()),
            "extract the release",
        )?;

        let binary = work.path().join(&package).join("ophan");
        Self::check_binary(&binary, Some(&version), config)?;
        self.replace_with(&binary)
    }

    /// Puts back the binary the last install replaced (`ophan.old`), which must accept
    /// `config`; the replaced one becomes `ophan.old`, so a second rollback undoes the first.
    /// Returns the version the restored binary reports.
    pub fn rollback(&self, config: &Path) -> Result<Option<String>, String> {
        self.ensure_self_managed()?;

        let backup = self.backup_path()?;
        if !backup.is_file() {
            return Err(format!("no previous binary at {}: nothing to roll back to", backup.display()));
        }

        let version = Self::check_binary(&backup, None, config)?;
        self.replace_with(&backup)?;

        Ok(version)
    }

    /// Sends `SIGHUP` to the instance recorded in the PID file, which hands its listeners
    /// over to the installed binary. Returns its PID, or `None` when no instance runs.
    pub fn reload_running(pid_file: Option<&str>, config: &Path) -> Result<Option<i32>, String> {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;

        let pid_path = crate::sys::pid::effective_pid_path(pid_file, Some(&config.to_path_buf()));
        let Some(pid) = fs::read_to_string(&pid_path).ok().and_then(|s| s.trim().parse::<i32>().ok()) else {
            return Ok(None);
        };

        if kill(Pid::from_raw(pid), None).is_err() {
            return Ok(None);
        }

        kill(Pid::from_raw(pid), Signal::SIGHUP).map_err(|e| format!("cannot signal PID {pid}: {e}"))?;
        Ok(Some(pid))
    }

    /// Refuses installations that another tool owns.
    fn ensure_self_managed(&self) -> Result<(), String> {
        if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
            return Err("running in a container: pull the new image instead".into());
        }

        let dpkg_owned = fs::read_to_string("/var/lib/dpkg/info/ophan.list")
            .is_ok_and(|files| files.lines().any(|line| Path::new(line) == self.exe));
        if dpkg_owned {
            return Err("installed with apt: install the new .deb with `apt install ./ophan_<version>_<arch>.deb`".into());
        }

        if self.exe.components().any(|c| c.as_os_str() == "Cellar") {
            return Err("installed with Homebrew: run `brew upgrade ophan`".into());
        }

        Ok(())
    }

    /// Stable releases published on GitHub (no drafts, no pre-releases), in any order.
    fn published() -> Result<Vec<Version>, String> {
        let url = format!("https://api.github.com/repos/{}/releases?per_page=100", Self::REPO);
        let output = Command::new("curl")
            .args(["-fsSL", "--proto", "=https", "--tlsv1.2", "-H", "Accept: application/vnd.github+json"])
            .arg(&url)
            .output()
            .map_err(|e| format!("cannot run curl: {e}"))?;

        if !output.status.success() {
            return Err(format!(
                "cannot list the releases: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }

        Self::stable_versions(&output.stdout)
    }

    /// Versions of the stable releases in a GitHub releases response. Tags that are not a
    /// version are skipped.
    fn stable_versions(body: &[u8]) -> Result<Vec<Version>, String> {
        let releases: Vec<PublishedRelease> =
            serde_json::from_slice(body).map_err(|e| format!("unexpected answer from GitHub: {e}"))?;

        Ok(releases
            .into_iter()
            .filter(|r| !r.draft && !r.prerelease)
            .filter_map(|r| Version::parse(r.tag_name.strip_prefix('v').unwrap_or(&r.tag_name)).ok())
            .filter(|v| v.pre.is_empty())
            .collect())
    }

    /// `ophan-{version}-{os}-{arch}`, the release package built for this platform.
    fn package_name(version: &str) -> Result<String, String> {
        let os = match std::env::consts::OS {
            "linux" => "linux",
            "macos" => "macos",
            other => return Err(format!("no release is published for {other}")),
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "aarch64",
            other => return Err(format!("no release is published for {other}")),
        };

        Ok(format!("ophan-{version}-{os}-{arch}"))
    }

    fn download(url: &str, to: &Path) -> Result<(), String> {
        Self::run(
            Command::new("curl")
                .args(["-fsSL", "--proto", "=https", "--tlsv1.2", "--retry", "2", "-o"])
                .arg(to)
                .arg(url),
            "download the release",
        )
    }

    fn verify_checksum(archive: &Path, checksum: &Path) -> Result<(), String> {
        let expected = fs::read_to_string(checksum).map_err(|e| format!("cannot read the checksum: {e}"))?;
        let expected = expected.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();

        let data = fs::read(archive).map_err(|e| format!("cannot read the archive: {e}"))?;
        let actual = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect::<String>();

        if expected != actual {
            return Err(format!("checksum mismatch: expected {expected}, got {actual}"));
        }

        Ok(())
    }

    /// The binary must run and accept the current configuration. A binary that reports its
    /// version must report `expected`; releases whose CLI lacks `--version` only get a warning.
    /// Returns the version it reports.
    fn check_binary(binary: &Path, expected: Option<&str>, config: &Path) -> Result<Option<String>, String> {
        let output = Command::new(binary)
            .arg("--version")
            .output()
            .map_err(|e| format!("{} does not run: {e}", binary.display()))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let reported = output.status.success().then(|| stdout.split_whitespace().nth(1)).flatten();
        match (reported, expected) {
            (Some(found), Some(expected)) if found != expected => {
                return Err(format!("the new binary reports ophan {found}, expected {expected}"));
            },
            (None, _) => eprintln!(
                "Warning: {} does not report its version; checking that it runs instead",
                binary.display()
            ),
            _ => {},
        }

        if config.exists() {
            Self::run(
                Command::new(binary).arg("-t").arg("-c").arg(config),
                &format!("validate {} with {}", config.display(), binary.display()),
            )?;
        } else {
            Self::run(Command::new(binary).arg("--help"), &format!("run {}", binary.display()))?;
        }

        Ok(reported.map(str::to_string))
    }

    /// `ophan.old` next to the installed binary.
    fn backup_path(&self) -> Result<PathBuf, String> {
        let dir = self.exe.parent().ok_or("the binary has no parent directory")?;
        let name = self.exe.file_name().ok_or("the binary has no file name")?.to_string_lossy();

        Ok(dir.join(format!("{name}.old")))
    }

    /// Swaps the installed binary atomically and keeps the previous one as `<name>.old`.
    fn replace_with(&self, binary: &Path) -> Result<(), String> {
        let dir = self.exe.parent().ok_or("the binary has no parent directory")?;
        let name = self.exe.file_name().ok_or("the binary has no file name")?.to_string_lossy().into_owned();

        let staged = dir.join(format!(".{name}.new"));
        let backup = self.backup_path()?;
        let capabilities = Self::capabilities(&self.exe);

        let mode = fs::metadata(&self.exe)
            .map_err(|e| format!("cannot read {}: {e}", self.exe.display()))?
            .permissions();
        fs::copy(binary, &staged).map_err(|e| format!("cannot write {}: {e}", staged.display()))?;
        fs::set_permissions(&staged, mode).map_err(|e| format!("cannot set permissions on {}: {e}", staged.display()))?;

        let _ = fs::remove_file(&backup);
        fs::hard_link(&self.exe, &backup)
            .or_else(|_| fs::copy(&self.exe, &backup).map(|_| ()))
            .map_err(|e| format!("cannot keep the previous binary as {}: {e}", backup.display()))?;

        if let Err(e) = fs::rename(&staged, &self.exe) {
            let _ = fs::remove_file(&staged);
            return Err(format!("cannot replace {}: {e}", self.exe.display()));
        }

        if let Some(caps) = capabilities
            && let Err(e) = Self::run(Command::new("setcap").arg(&caps).arg(&self.exe), "restore file capabilities")
        {
            eprintln!("Warning: {e}; the previous binary had '{caps}'");
        }

        Ok(())
    }

    /// File capabilities of `path` as `setcap` takes them, e.g. `cap_net_bind_service=ep`.
    fn capabilities(path: &Path) -> Option<String> {
        let output = Command::new("getcap").arg(path).output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let caps = text.trim().strip_prefix(path.to_str()?)?.trim().trim_start_matches('=').trim();

        caps.starts_with("cap_").then(|| caps.to_string())
    }

    fn run(command: &mut Command, action: &str) -> Result<(), String> {
        let output = command.output().map_err(|e| format!("cannot {action}: {e}"))?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if stderr.trim().is_empty() { stdout } else { stderr };
            Err(format!("cannot {action}: {}", detail.trim()))
        }
    }
}

/// Temporary download directory, removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("ophan-upgrade-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;

        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(version: &str) -> Version {
        Version::parse(version).unwrap()
    }

    fn plan(from: &str, to: &str) -> Option<Plan> {
        Some(Plan { from: v(from), to: v(to) })
    }

    #[test]
    fn parses_release_targets() {
        assert_eq!("latest".parse(), Ok(ReleaseTarget::Latest));
        assert_eq!("v0.1.32".parse(), Ok(ReleaseTarget::Version(v("0.1.32"))));
        assert_eq!("0.2.0-rc.1".parse(), Ok(ReleaseTarget::Version(v("0.2.0-rc.1"))));
        assert!("../../etc".parse::<ReleaseTarget>().is_err());
        assert!("1.0/x".parse::<ReleaseTarget>().is_err());
        assert!("0.2".parse::<ReleaseTarget>().is_err());
    }

    #[test]
    fn compatibility_follows_semver() {
        assert!(Release::compatible(&v("0.2.3"), &v("0.2.9")));
        assert!(!Release::compatible(&v("0.2.3"), &v("0.3.0")));
        assert!(!Release::compatible(&v("0.9.0"), &v("1.0.0")));
        assert!(Release::compatible(&v("1.2.0"), &v("1.9.4")));
        assert!(!Release::compatible(&v("1.9.4"), &v("2.0.0")));
        assert!(Plan { from: v("0.3.0"), to: v("0.2.9") }.is_breaking());
    }

    #[test]
    fn update_stays_on_the_compatible_line() {
        let published = [v("0.2.1"), v("0.2.5"), v("0.2.4"), v("0.3.0"), v("0.3.1")];

        let resolution = Release::select(&published, &v("0.2.3"), &ReleaseTarget::Compatible);
        assert_eq!(resolution.plan, plan("0.2.3", "0.2.5"));
        assert_eq!(resolution.skipped, Some(v("0.3.1")));

        let resolution = Release::select(&published, &v("0.2.5"), &ReleaseTarget::Compatible);
        assert_eq!(resolution.plan, None);
        assert_eq!(resolution.skipped, Some(v("0.3.1")));

        let resolution = Release::select(&published, &v("0.3.1"), &ReleaseTarget::Compatible);
        assert_eq!(resolution, Resolution::default());
    }

    #[test]
    fn upgrade_takes_the_newest_release() {
        let published = [v("0.2.5"), v("0.3.1"), v("0.3.0")];

        assert_eq!(
            Release::select(&published, &v("0.2.3"), &ReleaseTarget::Latest).plan,
            plan("0.2.3", "0.3.1")
        );
        assert_eq!(Release::select(&published, &v("0.3.1"), &ReleaseTarget::Latest).plan, None);
        assert_eq!(
            Release::select(&published, &v("0.4.0-dev"), &ReleaseTarget::Latest).plan,
            None
        );
        assert_eq!(
            Release::select(&published, &v("0.3.1-rc.2"), &ReleaseTarget::Latest).plan,
            plan("0.3.1-rc.2", "0.3.1")
        );
    }

    #[test]
    fn a_named_version_is_installed_as_is() {
        let target = ReleaseTarget::Version(v("0.2.1"));
        let resolution = Release::select(&[], &v("0.2.3"), &target);
        assert_eq!(resolution.plan, plan("0.2.3", "0.2.1"));
        assert!(resolution.plan.unwrap().is_downgrade());

        assert_eq!(Release::select(&[], &v("0.2.1"), &target).plan, None);
    }

    #[test]
    fn reads_stable_versions() {
        let body = br#"[
            {"tag_name": "v0.3.0", "draft": false, "prerelease": false},
            {"tag_name": "v0.3.1-rc.1", "draft": false, "prerelease": true},
            {"tag_name": "v0.3.1", "draft": true, "prerelease": false},
            {"tag_name": "0.2.5", "draft": false, "prerelease": false},
            {"tag_name": "v0.2.6-beta", "draft": false, "prerelease": false},
            {"tag_name": "nightly", "draft": false, "prerelease": false}
        ]"#;

        assert_eq!(Release::stable_versions(body), Ok(vec![v("0.3.0"), v("0.2.5")]));
        assert!(Release::stable_versions(b"{\"message\": \"rate limited\"}").is_err());
    }
}
