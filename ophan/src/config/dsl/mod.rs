mod blocks;
pub mod compile;
pub mod errors;
pub mod loader;
pub mod parser;

// pub use crate::config::domain::*;
pub use loader::*;

use std::{fs, io, path::PathBuf, sync::OnceLock, time::SystemTime};

use crate::config::dsl::errors::ConfigError;

pub const MAX_CONFIG_FILE_SIZE: u64 = 2 * 1024 * 1024; // 2MB
pub const MAX_ROUTES: usize = 5000;
pub const MAX_LISTENERS: usize = 100;
pub const MAX_UPSTREAMS: usize = 500;
pub const MAX_POLICIES: usize = 500;

static CONFIG_PATH_CELL: OnceLock<PathBuf> = OnceLock::new();

pub fn set_config_path(path: &str) -> Result<(), PathBuf> {
    CONFIG_PATH_CELL.set(PathBuf::from(path))
}

pub fn get_config_path() -> &'static PathBuf {
    CONFIG_PATH_CELL.get_or_init(|| {
        if let Ok(cfg) = std::env::var("CONFIG_PATH") {
            return PathBuf::from(cfg);
        }

        if cfg!(target_os = "windows") {
            PathBuf::from("C:\\ophan-gateway\\conf\\master.conf")
        } else if cfg!(debug_assertions) {
            PathBuf::from(".config/master.conf")
        } else if cfg!(target_os = "macos") {
            let homebrew = PathBuf::from("/opt/homebrew/etc/ophan/master.conf");
            if homebrew.exists() {
                homebrew
            } else {
                PathBuf::from("/usr/local/etc/ophan/master.conf")
            }
        } else {
            PathBuf::from("/etc/ophan/master.conf")
        }
    })
}

pub fn get_max_thread_size() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

fn read_config_file(path: &PathBuf) -> Result<String, ConfigError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_CONFIG_FILE_SIZE {
        let message = format!(
            "Config file too large: {} ({} bytes, max: {} bytes)",
            path.display(),
            metadata.len(),
            MAX_CONFIG_FILE_SIZE
        );

        return Err(ConfigError::Io {
            source: io::Error::from(io::ErrorKind::FileTooLarge),
            path: Some(path.into()),
            message: Some(message),
        });
    }

    fs::read_to_string(path).map_err(|e| ConfigError::from(e).with_file(path))
}

/// Notices when a configuration file changes, by modification time or by contents, so a
/// file replaced through a symlink (Kubernetes ConfigMaps) or restored with an older
/// timestamp is still seen as changed.
#[derive(Debug, Clone)]
pub struct ConfigFileTracker {
    pub path: PathBuf,
    pub last_mtime: SystemTime,
    pub fingerprint: u64,
}

impl ConfigFileTracker {
    pub fn new(path: PathBuf) -> Result<Self, ConfigError> {
        let (last_mtime, fingerprint) = Self::snapshot(&path)?;
        Ok(Self { path, last_mtime, fingerprint })
    }

    fn snapshot(path: &std::path::Path) -> Result<(SystemTime, u64), ConfigError> {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};

        let mtime = fs::metadata(path)?.modified()?;
        let contents = fs::read(path)?;
        Ok((mtime, BuildHasherDefault::<DefaultHasher>::default().hash_one(&contents)))
    }

    pub fn has_changed(&self) -> Result<bool, ConfigError> {
        let (mtime, fingerprint) = Self::snapshot(&self.path)?;
        Ok(mtime != self.last_mtime || fingerprint != self.fingerprint)
    }
}
