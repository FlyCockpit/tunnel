//! Follow a stable executable pathname across atomic package-manager upgrades.
use anyhow::{Context, bail};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn invoked_path() -> anyhow::Result<PathBuf> {
    std::env::args_os()
        .next()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map_or_else(|| std::env::current_exe().context("locating executable"), Ok)
}
/// Installation records the canonical executable (or Homebrew's opt link).
pub(crate) fn executable() -> anyhow::Result<PathBuf> {
    let canonical = std::fs::canonicalize(std::env::current_exe().context("locating executable")?)
        .context("resolving executable")?;
    Ok(homebrew_path(&canonical).filter(|p| p.exists()).unwrap_or(canonical))
}
/// The supervisor follows the pathname it was invoked through, including an
/// absolute symlink that a package manager may replace later.
pub(super) fn stable_executable() -> anyhow::Result<PathBuf> {
    let path = invoked_path()?;
    let canonical = std::fs::canonicalize(&path).context("resolving executable")?;
    Ok(homebrew_path(&canonical).filter(|p| p.exists()).unwrap_or(path))
}
pub(super) fn homebrew_path(path: &Path) -> Option<PathBuf> {
    let parts: Vec<_> = path.components().collect();
    let at = parts.iter().position(|c| c.as_os_str() == "Cellar")?;
    if parts.get(at + 1)?.as_os_str() != "tunnel"
        || parts.len() != at + 5
        || parts.get(at + 3)?.as_os_str() != "bin"
        || parts.get(at + 4)?.as_os_str() != "tunnel"
    {
        return None;
    }
    let prefix: PathBuf = parts[..at].iter().collect();
    Some(prefix.join("opt/tunnel/bin/tunnel"))
}
#[derive(Clone, PartialEq, Eq)]
struct Fingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    sec: i64,
    nsec: i64,
}
fn fingerprint(path: &Path) -> anyhow::Result<Fingerprint> {
    let m = std::fs::metadata(path)?;
    Ok(Fingerprint { dev: m.dev(), ino: m.ino(), size: m.size(), sec: m.mtime(), nsec: m.mtime_nsec() })
}
pub(super) struct Upgrade {
    initial: Fingerprint,
    seen: Option<Fingerprint>,
    checked: Instant,
    ready: bool,
}
impl Upgrade {
    pub(super) fn new(path: &Path) -> anyhow::Result<Self> {
        Ok(Self { initial: fingerprint(path)?, seen: None, checked: Instant::now(), ready: false })
    }
    pub(super) fn observe(&mut self, path: &Path) -> bool {
        if self.checked.elapsed() < Duration::from_secs(30) {
            return self.ready;
        }
        self.checked = Instant::now();
        let Ok(now) = fingerprint(path) else {
            self.ready = false;
            return false;
        };
        self.ready = now != self.initial && self.seen.as_ref() == Some(&now) && version(path).is_ok();
        self.seen = Some(now);
        self.ready
    }
}
pub(crate) fn version(path: &Path) -> anyhow::Result<String> {
    use super::super::runner::Runner;
    let mut runner = super::super::runner::System::new(None);
    let result = runner.run(path.to_str().context("binary path is not UTF-8")?, &["--version"])?;
    if !result.success() {
        bail!("binary --version failed");
    }
    let version = result.stdout.trim();
    if !version.starts_with("tunnel ") || version.len() > 200 {
        bail!("unexpected binary version");
    }
    Ok(version.to_string())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn service_upgrade_requires_two_stable_observations_and_a_runnable_version() {
        let dir = std::env::temp_dir().join(format!("tn-upgrade-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("tunnel");
        let write = |version: &str| {
            let next = dir.join("next");
            std::fs::write(&next, format!("#!/bin/sh\nprintf 'tunnel {version}\\n'\n")).unwrap();
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::rename(next, &path).unwrap();
        };
        write("1.0.0");
        let mut upgrade = Upgrade::new(&path).unwrap();
        write("1.1.0");
        upgrade.checked = Instant::now() - Duration::from_secs(31);
        assert!(!upgrade.observe(&path));
        upgrade.checked = Instant::now() - Duration::from_secs(31);
        assert!(upgrade.observe(&path));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        upgrade.checked = Instant::now() - Duration::from_secs(31);
        assert!(!upgrade.observe(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn service_homebrew_path_uses_opt_only_for_the_tunnel_formula() {
        assert_eq!(
            homebrew_path(Path::new("/opt/homebrew/Cellar/tunnel/1.1.0/bin/tunnel")),
            Some(PathBuf::from("/opt/homebrew/opt/tunnel/bin/tunnel"))
        );
        assert_eq!(
            homebrew_path(Path::new("/home/linuxbrew/.linuxbrew/Cellar/tunnel/1.1.0/bin/tunnel")),
            Some(PathBuf::from("/home/linuxbrew/.linuxbrew/opt/tunnel/bin/tunnel"))
        );
        assert!(homebrew_path(Path::new("/opt/Cellar/other/1/bin/tunnel")).is_none());
    }
}
