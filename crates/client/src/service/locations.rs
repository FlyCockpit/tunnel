//! Installation inputs are resolved before any service files are written.
use super::{
    files, render,
    runner::{Runner, require},
};
use anyhow::{Context as _, bail};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub(super) enum Installation {
    Tunnel,
    Homebrew,
}
impl Installation {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Tunnel => "com.flycockpit.tunnel",
            Self::Homebrew => "homebrew.mxcl.tunnel",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) enum Platform {
    Linux,
    Mac,
}
pub(super) struct Context {
    pub(super) platform: Platform,
    pub(super) uid: u32,
    pub(super) user: String,
    home: PathBuf,
    file: PathBuf,
    brew_file: PathBuf,
    logs: PathBuf,
    pub(super) runtime: Option<PathBuf>,
    config: Option<PathBuf>,
    state_override: bool,
}
impl Context {
    pub(super) fn resolve() -> anyhow::Result<Self> {
        let home =
            std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute()).context("HOME must be absolute")?;
        let platform = if cfg!(target_os = "macos") { Platform::Mac } else { Platform::Linux };
        let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
        let base = config.clone().unwrap_or_else(|| home.join(".config"));
        let (file, brew_file) = match platform {
            Platform::Linux => {
                (base.join("systemd/user/tunnel.service"), base.join("systemd/user/homebrew.tunnel.service"))
            }
            Platform::Mac => (
                home.join("Library/LaunchAgents/com.flycockpit.tunnel.plist"),
                home.join("Library/LaunchAgents/homebrew.mxcl.tunnel.plist"),
            ),
        };
        let state_override = crate::paths::explicit_state_dir()?.is_some()
            || std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .is_some_and(|p| p.is_absolute() && p != home.join(".local/state"));
        Ok(Self {
            platform,
            uid: crate::paths::uid(),
            user: account(),
            logs: home.join("Library/Logs/tunnel"),
            home,
            file,
            brew_file,
            runtime: runtime_dir()?,
            config,
            state_override,
        })
    }
    /// Summary discovery follows existing files, preferring our own service.
    pub(super) fn installed(&self) -> Option<Installation> {
        if self.file.exists() {
            Some(Installation::Tunnel)
        } else if self.brew_file.exists() {
            Some(Installation::Homebrew)
        } else {
            None
        }
    }
    /// Even a dangling symlink reserves Homebrew's service location.
    pub(super) fn brew_present(&self) -> bool {
        std::fs::symlink_metadata(&self.brew_file).is_ok()
    }
    pub(super) fn definition(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let bytes = files::read(&self.file, 128 * 1024)?;
        if bytes.as_ref().is_some_and(|b| !String::from_utf8_lossy(b).contains(render::MARKER)) {
            bail!("{} lacks our marker; refusing to overwrite or delete it", self.file.display());
        }
        Ok(bytes)
    }
    pub(super) fn installation_text(&self, force: bool) -> anyhow::Result<String> {
        self.validate()?;
        self.definition()?;
        let exe = super::supervisor::upgrade::executable()?;
        check_binary(&exe, force, std::env::var_os("TMPDIR").as_deref().map(Path::new))?;
        self.render(&exe)
    }
    fn render(&self, exe: &Path) -> anyhow::Result<String> {
        match self.platform {
            Platform::Linux => render::unit(exe, self.config.as_deref(), self.runtime.as_deref()),
            Platform::Mac => render::plist(exe, &self.logs, self.config.as_deref()),
        }
    }
    pub(super) fn publish(&self, rendered: &str) -> anyhow::Result<()> {
        if self.platform == Platform::Mac {
            self.prepare_logs()?;
        }
        let parent = self.file.parent().context("service file has no parent")?;
        // Existing config/Library ancestors are shared with other applications.
        if !parent.exists() {
            files::private_tree(parent)?;
        }
        self.definition()?;
        files::atomic(&self.file, rendered.as_bytes())
    }
    pub(super) fn remove_definition(&self) -> anyhow::Result<()> {
        self.definition()?;
        files::remove(&self.file)?;
        if self.platform == Platform::Mac {
            self.remove_logs()?;
        }
        Ok(())
    }
    pub(super) fn check_unit_search(&self, output: &str) -> anyhow::Result<()> {
        let parent = self.file.parent().context("unit has no parent")?;
        let searched =
            output.trim().strip_prefix("UnitPath=").context("systemd did not report UnitPath; nothing was written")?;
        anyhow::ensure!(
            searched.split([':', ' ']).any(|p| Path::new(p) == parent),
            "systemd user manager does not search {}; unset the shell-only XDG_CONFIG_HOME or configure the manager's UnitPath, then retry; nothing was written",
            parent.display()
        );
        Ok(())
    }
    pub(super) fn bootstrap(&self, r: &mut dyn Runner, domain: &str, service: Installation) -> anyhow::Result<()> {
        let file = match service {
            Installation::Tunnel => &self.file,
            Installation::Homebrew => &self.brew_file,
        };
        require(r, "launchctl", &["bootstrap", domain, render::path_text(file)?]).map(|_| ())
    }
    fn prepare_logs(&self) -> anyhow::Result<()> {
        files::private_tree(&self.logs)?;
        for name in ["service.log", "service.err.log"] {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(self.logs.join(name))?;
        }
        Ok(())
    }
    fn remove_logs(&self) -> anyhow::Result<()> {
        for name in ["service.log", "service.err.log"] {
            files::remove(&self.logs.join(name))?;
        }
        match std::fs::remove_dir(&self.logs) {
            Ok(()) => Ok(()),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty) => {
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
    fn validate(&self) -> anyhow::Result<()> {
        if self.uid == 0 {
            bail!("service install refuses root; run it as your ordinary user; nothing was written");
        }
        if self.state_override {
            bail!(
                "service install refuses --state-dir, TUNNEL_STATE_DIR or a custom XDG_STATE_HOME; unset them and run again; nothing was written"
            );
        }
        for path in [&self.home, &self.file, &self.logs] {
            super::render::path_text(path)?;
        }
        if let Some(config) = &self.config {
            super::render::path_text(config)?;
        }
        Ok(())
    }
}
fn runtime_dir() -> anyhow::Result<Option<PathBuf>> {
    Ok(crate::paths::runtime_dir().or_else(crate::paths::user_runtime_dir))
}
fn account() -> String {
    let mut buffer = vec![0u8; 16 * 1024];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes only to these owned buffers; strings are copied before return.
    unsafe {
        if libc::getpwuid_r(
            crate::paths::uid(),
            pwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        ) == 0
            && !result.is_null()
        {
            return std::ffi::CStr::from_ptr((*result).pw_name).to_string_lossy().into_owned();
        }
    }
    crate::paths::uid().to_string()
}
fn check_binary(path: &Path, force: bool, tmp: Option<&Path>) -> anyhow::Result<()> {
    super::render::path_text(path)?;
    anyhow::ensure!(path.is_absolute(), "binary path must be absolute");
    let canonical_tmp = tmp.and_then(|p| std::fs::canonicalize(p).ok());
    let temporary =
        ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders", "/dev/shm"]
            .iter()
            .any(|p| path.starts_with(p))
            || tmp.is_some_and(|p| p.is_absolute() && path.starts_with(p))
            || canonical_tmp.as_ref().is_some_and(|p| path.starts_with(p));
    let components: Vec<_> = path.components().collect();
    let build = components
        .windows(2)
        .any(|p| p[0].as_os_str() == "target" && (p[1].as_os_str() == "debug" || p[1].as_os_str() == "release"));
    if !force && (temporary || build) {
        bail!(
            "service binary is in a temporary or build directory; install tunnel in a stable location or use --force"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "manager/tests.rs"]
mod tests;
