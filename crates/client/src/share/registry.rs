//! Private share records, legacy discovery, and a single target selection policy.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::login::{Api, Login};
use crate::paths::{Paths, check_private_dir, ensure_private_dir, terminal_text};
use crate::state::{Persisted, write_atomic};

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Kind {
    #[default]
    Background,
    Foreground,
    For,
}

impl Kind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Foreground => "foreground",
            Self::For => "for",
        }
    }
}

/// Never contains the visitor password. Defaults read the 1.0 record in place.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Shared {
    pub(super) tunnel_id: String,
    pub(super) api: String,
    #[serde(default)]
    pub(super) token: Option<String>,
    #[serde(default)]
    pub(super) server: String,
    #[serde(default)]
    pub(super) ports: Vec<u16>,
    #[serde(default)]
    pub(super) target: Option<std::net::IpAddr>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) kind: Kind,
    #[serde(default)]
    pub(super) created_at: i64,
    #[serde(default = "unknown_expiry")]
    pub(super) expires_at: i64,
    #[serde(default)]
    pub(super) ending: bool,
}

fn unknown_expiry() -> i64 {
    super::output::NEVER_EXPIRES
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub(super) paths: Paths,
    pub(super) record: Shared,
    pub(super) legacy: bool,
}

impl Entry {
    pub(super) fn ended(&self) -> bool {
        self.record.expires_at <= crate::ice::unix_now() as i64
            || Persisted::load(&self.paths.state_file)
                .filter(|p| persisted_share_token(&self.record, Some(p.clone())).is_some())
                .is_some_and(|p| p.revoked)
    }
}

pub(super) fn valid_id(id: &str) -> bool {
    (3..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub(super) fn shared_path(paths: &Paths) -> PathBuf {
    paths.dir.join("share.json")
}

pub(super) fn load_shared(paths: &Paths) -> Option<Shared> {
    // Refuse symlinks, including records planted inside an otherwise private directory.
    let p = shared_path(paths);
    if !fs::symlink_metadata(&p).ok()?.file_type().is_file() {
        return None;
    }
    let mut shared: Shared = serde_json::from_slice(&fs::read(p).ok()?).ok()?;
    if !valid_id(&shared.tunnel_id) {
        return None;
    }
    if let Some(state) =
        Persisted::load(&paths.state_file).filter(|p| persisted_share_token(&shared, Some(p.clone())).is_some())
    {
        shared.ports = state.ports;
        shared.target = state.target;
        if shared.server.is_empty() {
            shared.server = state.server;
        }
    }
    Some(shared)
}

/// Short record transactions only: never hold this blocking lock across an await.
pub(super) fn share_lock(paths: &Paths) -> anyhow::Result<File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(paths.dir.join("share.lock"))?;
    // SAFETY: file owns the fd until the returned lock is dropped.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("locking share.lock");
    }
    Ok(file)
}

/// Serializes commands without blocking the runtime while another command is awaiting IO.
pub(super) async fn operation_lock(paths: &Paths) -> anyhow::Result<File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(paths.dir.join("operation.lock"))?;
    loop {
        // SAFETY: file owns the fd throughout the operation.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::WouldBlock {
            return Err(e.into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub(super) fn save_shared(paths: &Paths, shared: &Shared) -> anyhow::Result<()> {
    let _lock = share_lock(paths)?;
    let mut shared = shared.clone();
    if let Some(current) = load_shared(paths).filter(|s| s.tunnel_id == shared.tunnel_id) {
        shared.ending |= current.ending;
    }
    write_atomic(&shared_path(paths), &serde_json::to_vec_pretty(&shared)?, 0o600)?;
    Ok(())
}

/// Check identity and mark in the same record transaction, preserving any newer root record.
pub(super) fn mark_ending(paths: &Paths, tunnel_id: &str) -> anyhow::Result<()> {
    if !paths.dir.exists() {
        return Ok(());
    }
    let _lock = share_lock(paths)?;
    if let Some(mut shared) = load_shared(paths).filter(|s| s.tunnel_id == tunnel_id) {
        shared.ending = true;
        write_atomic(&shared_path(paths), &serde_json::to_vec_pretty(&shared)?, 0o600)?;
    }
    Ok(())
}

pub(super) fn forget_shared_if(paths: &Paths, tunnel_id: &str) {
    let Ok(_lock) = share_lock(paths) else { return };
    if load_shared(paths).is_some_and(|s| s.tunnel_id == tunnel_id) {
        let _ = fs::remove_file(shared_path(paths));
    }
}

pub(crate) fn entries(root: &Paths) -> anyhow::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    if let Some(record) = load_shared(root) {
        entries.push(Entry { paths: root.clone().for_share(), record, legacy: true });
    }
    // An explicit root can still host a legacy socket even when a nested share socket cannot fit.
    let Ok(shares) = root.shares_dir() else { return Ok(entries) };
    if shares.exists() {
        check_private_dir(&shares)?;
    }
    if let Ok(dirs) = fs::read_dir(&shares) {
        for dir in dirs.flatten() {
            let Ok(id) = dir.file_name().into_string() else { continue };
            if !valid_id(&id) || !dir.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            // Disappearing directories are ordinary during concurrent unshare.
            if !dir.path().exists() || check_private_dir(&dir.path()).is_err() {
                continue;
            }
            let paths = Paths::at(dir.path()).for_share();
            if let Some(record) = load_shared(&paths).filter(|s| s.tunnel_id == id) {
                entries.push(Entry { paths, record, legacy: false });
            }
        }
    }
    entries.sort_by(|a, b| a.record.tunnel_id.cmp(&b.record.tunnel_id));
    Ok(entries)
}

pub(super) fn create_paths(root: &Paths, id: &str) -> anyhow::Result<Paths> {
    if !valid_id(id) {
        bail!("invalid tunnel id from server: {}", terminal_text(id));
    }
    let shares = root.shares_dir()?;
    crate::paths::check_socket(&shares.join(id).join("daemon.sock"))?;
    if let Some(parent) = shares.parent() {
        ensure_private_dir(parent)?;
    }
    ensure_private_dir(&shares)?;
    let paths = Paths::at(shares.join(id)).for_share();
    // A server must not overwrite an existing local share.
    if paths.dir.exists() {
        bail!("share {} already has a local directory", terminal_text(id));
    }
    ensure_private_dir(&paths.dir)?;
    Ok(paths)
}

pub(super) fn candidates(entries: &[Entry]) -> String {
    entries
        .iter()
        .map(|e| {
            format!(
                "{}  {}  ports {:?}",
                terminal_text(&e.record.tunnel_id),
                terminal_text(e.record.name.as_deref().unwrap_or("(unnamed)")),
                e.record.ports
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn select(entries: &[Entry], target: Option<&str>) -> anyhow::Result<Entry> {
    if let Some(target) = target {
        // Exact ids win over names, including names that look like ids or ports.
        if let Some(e) = entries.iter().find(|e| e.record.tunnel_id == target) {
            return Ok(e.clone());
        }
        let named: Vec<_> = entries.iter().filter(|e| e.record.name.as_deref() == Some(target)).cloned().collect();
        match named.as_slice() {
            [e] => return Ok(e.clone()),
            [] => bail!("unknown share {}. Shares:\n{}", terminal_text(target), candidates(entries)),
            _ => bail!("ambiguous share name {}. Shares:\n{}", terminal_text(target), candidates(&named)),
        }
    }
    let live: Vec<_> = entries.iter().filter(|e| !e.ended()).cloned().collect();
    match live.as_slice() {
        [e] => Ok(e.clone()),
        [] => bail!("nothing shared from this machine; run `tunnel share <PORT>` first"),
        _ => bail!("several shares; specify an id or name:\n{}", candidates(&live)),
    }
}

pub(super) async fn resolve(root: &Paths, target: Option<&str>) -> anyhow::Result<Entry> {
    let mut entries = entries(root)?;
    if target.is_some_and(|t| !entries.iter().any(|e| e.record.tunnel_id == t)) {
        refresh_names(&mut entries).await;
    }
    let entry = select(&entries, target)?;
    if target.is_none() {
        announce(&entry);
    }
    Ok(entry)
}

pub(super) fn announce(entry: &Entry) {
    eprintln!(
        "Share {} ({})",
        terminal_text(&entry.record.tunnel_id),
        terminal_text(entry.record.name.as_deref().unwrap_or("unnamed"))
    );
}

async fn refresh_names(entries: &mut [Entry]) {
    let Some(login) = Login::load().ok().flatten() else { return };
    // Concurrent, bounded exchanges; a slow API does not multiply the timeout by the number of shares.
    let futures = entries.iter().map(|e| async {
        if e.record.api != login.api {
            return None;
        }
        let api = Api::new(&login).ok()?;
        tokio::time::timeout(Duration::from_secs(2), api.tunnel(&e.record.tunnel_id)).await.ok()?.ok()?
    });
    let infos = futures_util::future::join_all(futures).await;
    for (entry, info) in entries.iter_mut().zip(infos) {
        if let Some(info) = info {
            entry.record.name = info.name;
        }
    }
}

pub(super) fn prune(root: &Paths) -> anyhow::Result<()> {
    for entry in entries(root)?.into_iter().filter(|e| {
        !e.legacy
            && (e.record.expires_at <= crate::ice::unix_now() as i64
                || Persisted::load(&e.paths.state_file).is_some_and(|p| p.revoked))
    }) {
        let Ok(Some(_lock)) = crate::daemon::lock_daemon(&entry.paths) else { continue };
        let _ = fs::remove_dir_all(&entry.paths.dir);
    }
    Ok(())
}

pub(super) fn persisted_share_token(shared: &Shared, persisted: Option<Persisted>) -> Option<String> {
    persisted
        .filter(|p| match p.tunnel_id.as_deref() {
            Some(id) => id == shared.tunnel_id,
            None => shared.token.as_deref() == Some(p.token.as_str()),
        })
        .map(|p| p.token)
}
