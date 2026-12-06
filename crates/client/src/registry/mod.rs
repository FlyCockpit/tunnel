//! Durable background shares, independent of CLI IPC and service supervision.
//! Records contain tunnel credentials, never visitor passwords.
//!
//! Retained lock order: persistent reservation -> operation.lock -> daemon.lock
//! (try only) -> share.lock -> registry.lock. Selection probes daemon.lock and
//! drops it before taking operation.lock. Preparation releases daemon.lock before
//! IPC/startup; the reservation and operation lock remain held through mutation
//! or daemon handoff. Runtime-only commands take operation.lock first. Short
//! record transactions never hold share.lock or registry.lock across an await.
//! Reservation inodes are retained after deletion to prevent split locks.
mod reservation;
mod restore;
mod runtime;
#[cfg(test)]
mod tests;
use crate::paths::{Paths, check_private_dir};
use crate::storage as files;
use anyhow::{Context, bail};
pub(crate) use reservation::Reservation;
pub(crate) use restore::Deferred;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    #[default]
    Background,
    Foreground,
    For,
}
impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Foreground => "foreground",
            Self::For => "for",
        }
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Shared {
    pub(crate) tunnel_id: String,
    pub(crate) api: String,
    #[serde(default)]
    pub(crate) token: Option<String>,
    #[serde(default)]
    pub(crate) server: String,
    #[serde(default)]
    pub(crate) ports: Vec<u16>,
    #[serde(default)]
    pub(crate) target: Option<std::net::IpAddr>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) kind: Kind,
    #[serde(default)]
    pub(crate) created_at: i64,
    #[serde(default = "unknown_expiry")]
    pub(crate) expires_at: i64,
    #[serde(default)]
    pub(crate) ending: bool,
}
fn unknown_expiry() -> i64 {
    253_402_300_799
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    #[serde(flatten)]
    pub(crate) share: Shared,
    pub(crate) runtime_dir: PathBuf,
    #[serde(default)]
    pub(crate) removing: bool,
    #[serde(default)]
    pub(crate) replaced: bool,
    /// Adopted while a daemon without positive durable-persistence confirmation
    /// was still running. Losing runtime state before confirmation transitions
    /// this record to `replaced` instead of reconnecting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) legacy_unconfirmed: bool,
    /// `daemon.lock` start id of the daemon that positively claimed this record
    /// via `daemon_holds(..., Some(start_id))`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) confirmed_start_id: Option<String>,
}
impl Record {
    pub(crate) fn restorable(&self, now: i64) -> bool {
        self.share.kind == Kind::Background
            && !self.removing
            && !self.share.ending
            && !self.replaced
            && self.share.expires_at > now
    }
    /// Whether the currently held `daemon.lock` belongs to the daemon that
    /// positively claimed durable persistence for this record.
    pub(crate) fn daemon_confirmed(&self, lock_path: &std::path::Path) -> bool {
        let Some(expected) = self.confirmed_start_id.as_deref().filter(|id| !id.is_empty()) else {
            return false;
        };
        files::read(lock_path, 64).ok().flatten().is_some_and(|b| b == expected.as_bytes())
    }
}
#[derive(Clone)]
pub(crate) struct Registry {
    dir: PathBuf,
}
impl Registry {
    fn resolve() -> anyhow::Result<Self> {
        #[cfg(test)]
        {
            // Unit tests must never discover or modify the real user's registry.
            struct Temp(PathBuf);
            impl Drop for Temp {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            thread_local! { static DIR: Temp = Temp(std::env::temp_dir().join(format!("tn-unit-reg-{:x}",rand::random::<u64>()))); }
            Ok(DIR.with(|p| Self { dir: p.0.join("registry") }))
        }
        #[cfg(not(test))]
        Ok(Self {
            dir: registry_dir(
                crate::paths::explicit_state_dir()?,
                std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
                std::env::var_os("HOME").map(PathBuf::from),
            )?,
        })
    }
    /// Read before probing writes: an existing record must never silently fall
    /// back to runtime-only deletion when persistent storage becomes read-only.
    fn existing(id: &str) -> anyhow::Result<Option<Self>> {
        let Ok(registry) = Self::resolve() else { return Ok(None) };
        if !registry.dir.is_dir() {
            return Ok(None);
        }
        Ok(registry.get(id)?.map(|_| registry))
    }
    fn ensure(&self) -> anyhow::Result<()> {
        if let Some(parent) = self.dir.parent() {
            files::private_tree(parent)?;
        }
        files::private_tree(&self.dir)
    }
    fn check_available(&self) -> anyhow::Result<()> {
        self.ensure()?;
        std::fs::read_dir(&self.dir)?;
        let probe = self.dir.join(format!(".probe-{:x}", rand::random::<u64>()));
        files::atomic(&probe, b"")?;
        files::remove(&probe)
    }
    pub(crate) fn offered_marker() -> anyhow::Result<PathBuf> {
        let registry = Self::resolve()?;
        Ok(registry.dir.parent().expect("registry has a parent").join("service-offered"))
    }
    /// Discovery adopts missing legacy records, syncs runtime replacement state,
    /// and tolerates unavailable persistence. Mutations use reserved operations.
    pub(crate) fn discover(root: &Paths) -> Vec<Record> {
        Self::best_effort(|registry| {
            registry.ensure()?;
            registry.adopt_runtime(root)?;
            registry.list()
        })
        .unwrap_or_default()
    }
    /// Validate and lock the share's reservation inode without unlinking it.
    fn lock_share(&self, id: &str) -> anyhow::Result<files::Lock> {
        self.ensure()?;
        self.path(id)?;
        files::lock(&self.dir.join(format!("{id}.lock")), false)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::WouldBlock, "share reservation is busy").into())
    }
    fn path(&self, id: &str) -> anyhow::Result<PathBuf> {
        if !Shared::valid_id(id) {
            bail!("invalid registry tunnel id");
        }
        Ok(self.dir.join(format!("{id}.json")))
    }
    pub(crate) fn list(&self) -> anyhow::Result<Vec<Record>> {
        self.ensure()?;
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    crate::storage::diagnostics::warn(&self.dir, &error.into());
                    continue;
                }
            };
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".json")).filter(|s| Shared::valid_id(s)) else {
                continue;
            };
            match self.get(id) {
                Ok(record) => {
                    crate::storage::diagnostics::clear(&entry.path());
                    records.extend(record);
                }
                Err(error) => crate::storage::diagnostics::warn(&entry.path(), &error),
            }
        }
        records.sort_by(|a, b| a.share.tunnel_id.cmp(&b.share.tunnel_id));
        Ok(records)
    }
    fn get(&self, id: &str) -> anyhow::Result<Option<Record>> {
        self.ensure()?;
        let Some(bytes) = files::read(&self.path(id)?, 128 * 1024)? else { return Ok(None) };
        let record: Record = serde_json::from_slice(&bytes).context("malformed share registry record")?;
        if record.share.tunnel_id != id || record.share.kind != Kind::Background || !record.runtime_dir.is_absolute() {
            bail!("invalid share registry record");
        }
        crate::paths::validate_tunnel_token(record.share.token.as_deref().context("registry token missing")?)?;
        if let Some(ip) = record.share.target {
            crate::paths::validate_target(ip)?;
        }
        Ok(Some(record))
    }
    fn write(&self, share: &Shared, paths: &Paths) -> anyhow::Result<()> {
        self.write_record(share, paths, None)
    }
    /// `adopted`: only a missing record, with `(replaced, legacy_unconfirmed)`.
    fn write_record(&self, share: &Shared, paths: &Paths, adopted: Option<(bool, bool)>) -> anyhow::Result<()> {
        if share.kind != Kind::Background {
            return Ok(());
        }
        self.ensure()?;
        let _lock = files::lock(&self.dir.join("registry.lock"), false)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::WouldBlock, "registry is busy"))?;
        let old = self.get(&share.tunnel_id)?;
        if adopted.is_some() && old.is_some() {
            return Ok(());
        }
        let mut share = share.clone();
        // 1.0 wrote neither into `share.json`.
        if let Some(old) = &old {
            share.token = share.token.or_else(|| old.share.token.clone());
            if share.server.is_empty() {
                share.server = old.share.server.clone();
            }
        }
        if !share.token.as_deref().is_some_and(|t| t.starts_with("tntun_")) {
            return Ok(());
        }
        if share.server.is_empty()
            && let Some(login) = crate::login::Login::load().ok().flatten().filter(|l| l.api == share.api)
        {
            share.server = login.server;
        }
        let (adopted_replaced, adopted_legacy_unconfirmed) = adopted.unwrap_or((false, false));
        let record = Record {
            share: share.clone(),
            runtime_dir: paths.dir.clone(),
            removing: share.ending || old.as_ref().is_some_and(|r| r.removing),
            replaced: adopted_replaced || old.as_ref().is_some_and(|r| r.replaced),
            legacy_unconfirmed: adopted_legacy_unconfirmed || old.as_ref().is_some_and(|r| r.legacy_unconfirmed),
            confirmed_start_id: old.and_then(|r| r.confirmed_start_id),
        };
        files::atomic(&self.path(&share.tunnel_id)?, &serde_json::to_vec_pretty(&record)?)
    }
    fn update(&self, id: &str, change: impl FnOnce(&mut Record)) -> anyhow::Result<()> {
        self.ensure()?;
        let _lock = files::lock(&self.dir.join("registry.lock"), false)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::WouldBlock, "registry is busy"))?;
        if let Some(mut record) = self.get(id)? {
            change(&mut record);
            files::atomic(&self.path(id)?, &serde_json::to_vec_pretty(&record)?)?;
        }
        Ok(())
    }
    fn forget(&self, id: &str) -> anyhow::Result<()> {
        self.ensure()?;
        let _lock = files::lock(&self.dir.join("registry.lock"), false)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::WouldBlock, "registry is busy"))?;
        files::remove(&self.path(id)?)
    }
}
impl Shared {
    pub(crate) fn valid_id(id: &str) -> bool {
        (3..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    }
    /// Whether `state` is this share's: by id, or by token before the first Welcome.
    pub(crate) fn owns(&self, state: &crate::state::Persisted) -> bool {
        match state.tunnel_id.as_deref() {
            Some(id) => id == self.tunnel_id,
            None => self.token.as_deref() == Some(state.token.as_str()),
        }
    }
}
fn registry_dir(explicit: Option<PathBuf>, xdg: Option<PathBuf>, home: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir.join("registry"));
    }
    let base = match xdg.filter(|p| p.is_absolute()) {
        Some(p) => p,
        None => home.filter(|p| p.is_absolute()).context("HOME must be absolute")?.join(".local/state"),
    };
    Ok(base.join("tunnel/shares"))
}

fn warn_unavailable(error: &anyhow::Error) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "tunnel: warning: share registry unavailable; background shares will not survive a reboot: {}",
            crate::paths::terminal_text(&format!("{error:#}"))
        );
    }
}

/// Retry only lock contention; unusable storage and malformed records are not transient.
async fn retry<T>(mut operation: impl FnMut() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match operation() {
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            result => return result,
        }
    }
}

impl Registry {
    /// Registry persistence must never prevent runtime-only CLI operations.
    fn best_effort<T>(operation: impl FnOnce(&Registry) -> anyhow::Result<T>) -> Option<T> {
        let registry = match Self::resolve() {
            Ok(registry) => registry,
            Err(_)
                if crate::paths::explicit_state_dir().ok().flatten().is_none()
                    && std::env::var_os("HOME").is_none()
                    && !std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).is_some_and(|p| p.is_absolute()) =>
            {
                return None;
            }
            Err(error) => {
                warn_unavailable(&error);
                return None;
            }
        };
        match operation(&registry) {
            Ok(value) => Some(value),
            Err(error) if error.downcast_ref::<Deferred>().is_some() => None,
            Err(error) => {
                warn_unavailable(&error);
                None
            }
        }
    }

    /// An unavailable registry still permits runtime-only commands. Once usable,
    /// mutations of existing records must succeed before the command continues.
    fn usable() -> Option<Registry> {
        Self::best_effort(|registry| {
            registry.check_available()?;
            Ok(registry.clone())
        })
    }

    /// Discover pre-service records, including a 1.0 root share, without an API call.
    fn adopt_runtime(&self, root: &Paths) -> anyhow::Result<()> {
        let mut dirs = vec![root.dir.clone()];
        if let Ok(shares) = root.shares_dir()
            && shares.exists()
        {
            let collect = (|| -> anyhow::Result<()> {
                check_private_dir(&shares)?;
                for entry in std::fs::read_dir(&shares)? {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(error) => {
                            crate::storage::diagnostics::warn(&shares, &error.into());
                            continue;
                        }
                    };
                    match entry.file_type() {
                        Ok(kind) if kind.is_dir() && entry.file_name().to_str().is_some_and(Shared::valid_id) => {
                            dirs.push(entry.path())
                        }
                        Ok(_) => {}
                        Err(error) => crate::storage::diagnostics::warn(&entry.path(), &error.into()),
                    }
                }
                Ok(())
            })();
            if let Err(error) = collect {
                crate::storage::diagnostics::warn(&shares, &error);
            }
        }
        for dir in dirs {
            let paths = Paths::at(dir).for_share();
            match self.adopt_share(&paths) {
                Ok(()) => crate::storage::diagnostics::clear(&paths.dir.join("share.json")),
                Err(error) => crate::storage::diagnostics::warn(&paths.dir.join("share.json"), &error),
            }
        }
        // Also synchronize recorded runtime directories (for example, a live
        // legacy daemon still running under a previous XDG_RUNTIME_DIR).
        if let Ok(records) = self.list() {
            for record in records {
                if !record.runtime_dir.exists() {
                    continue;
                }
                let paths = Paths::at(record.runtime_dir.clone()).for_share();
                if check_private_dir(&paths.dir).is_err() {
                    continue;
                }
                if let Err(error) = self.sync_existing_runtime(&paths, &record) {
                    crate::storage::diagnostics::warn(&paths.dir.join("share.json"), &error);
                }
            }
        }
        Ok(())
    }

    /// Adoption and deletion share a lock; always re-read after acquiring it.
    /// Existing records also sync durable `replaced` / `legacy_unconfirmed` state
    /// from runtime files under the documented lock order.
    fn adopt_share(&self, paths: &Paths) -> anyhow::Result<()> {
        check_private_dir(&paths.dir)?;
        let Some(share) = runtime_share(paths)? else { return Ok(()) };
        self.ensure()?;
        match self.get(&share.tunnel_id) {
            Ok(Some(existing)) => return self.sync_existing_runtime(paths, &existing),
            Ok(None) => {}
            Err(error) => {
                crate::storage::diagnostics::warn(&self.path(&share.tunnel_id)?, &error);
                return Ok(());
            }
        }
        // Probe daemon.lock BEFORE share.lock (matching documented lock order:
        // daemon.lock -> share.lock -> registry.lock) and keep the lock held
        // while reading state.json so a concurrently exiting 1.0 daemon cannot
        // write replaced=true between the state read and the lock probe.
        let daemon = files::lock(&paths.lock_file, false)?;
        let _lock = files::lock(&paths.dir.join("share.lock"), false)?.ok_or(Deferred)?;
        let Some(mut share) = runtime_share(paths)? else { return Ok(()) };
        let mut replaced = false;
        if let Some(state) = crate::state::Persisted::load_bounded(&paths.state_file)?.filter(|p| {
            p.tunnel_id.as_deref() == Some(&share.tunnel_id)
                || (p.tunnel_id.is_none() && share.token.as_deref() == Some(&p.token))
        }) {
            replaced = state.replaced;
            share.token = Some(state.token);
            share.server = state.server;
            share.ports = state.ports;
            share.target = state.target;
            if state.revoked {
                return Ok(());
            }
        }
        // Any live daemon running before this record existed (whether 1.0 or an
        // unclaimed 1.1.0 daemon, with or without state.json) has not claimed
        // durable persistence and stays unconfirmed until proven otherwise.
        let legacy_unconfirmed = !replaced && daemon.is_none();
        self.write_record(&share, paths, Some((replaced, legacy_unconfirmed)))
    }

    /// Sync runtime `replaced` and `legacy_unconfirmed` transitions for an
    /// already-adopted share using the full lock order so concurrent `share --to`
    /// takeovers are never overwritten.
    fn sync_existing_runtime(&self, paths: &Paths, existing: &Record) -> anyhow::Result<()> {
        let id = &existing.share.tunnel_id;
        let pre_replaced = !existing.replaced
            && crate::state::Persisted::load_bounded(&paths.state_file)
                .ok()
                .flatten()
                .is_some_and(|s| existing.share.owns(&s) && s.replaced);
        let pre_unconfirmed_live = !existing.replaced
            && !existing.removing
            && !existing.legacy_unconfirmed
            && !existing.daemon_confirmed(&paths.lock_file);
        if !existing.legacy_unconfirmed && !pre_replaced && !pre_unconfirmed_live {
            return Ok(());
        }
        // Full lock order: reservation -> operation.lock -> daemon.lock -> share.lock -> registry.lock.
        let Ok(_reservation) = self.lock_share(id) else { return Ok(()) };
        let Some(_operation) = files::lock(&paths.dir.join("operation.lock"), false)? else { return Ok(()) };
        let daemon = files::lock(&paths.lock_file, false)?;
        let Some(_share) = files::lock(&paths.dir.join("share.lock"), false)? else { return Ok(()) };
        let Some(latest) = self.get(id)? else { return Ok(()) };
        let state = crate::state::Persisted::load_bounded(&paths.state_file)?;
        if state.as_ref().is_some_and(|s| !latest.share.owns(s)) {
            return Ok(());
        }
        if daemon.is_some() {
            match state {
                Some(ref s) if s.replaced => self.transition(id, Transition::Replaced)?,
                Some(ref s) if !s.revoked && latest.legacy_unconfirmed => self.transition(id, Transition::Confirm)?,
                None if latest.legacy_unconfirmed && latest.runtime_dir == paths.dir => {
                    self.transition(id, Transition::Replaced)?;
                }
                _ => {}
            }
        } else if !latest.replaced
            && !latest.removing
            && !latest.legacy_unconfirmed
            && !latest.daemon_confirmed(&paths.lock_file)
        {
            // A live daemon that never positively claimed this record (1.0 or an
            // unclaimed 1.1.0 daemon) cannot be trusted to persist exit 4.
            self.transition(id, Transition::MarkUnconfirmed)?;
        }
        Ok(())
    }

    /// Startup owns availability probing and legacy discovery as one operation.
    pub(crate) fn for_service(root: &Paths) -> anyhow::Result<Self> {
        let registry = Self::resolve()?;
        registry.check_available()?;
        if let Err(error) = registry.adopt_runtime(root) {
            crate::storage::diagnostics::warn(&root.dir.join("shares"), &error);
        }
        Ok(registry)
    }
    /// Persist lifecycle decisions under the registry lock, preserving the
    /// destination, desired ports and every unrelated terminal marker.
    pub(crate) fn transition(&self, id: &str, transition: Transition) -> anyhow::Result<()> {
        if matches!(transition, Transition::Forget) {
            return self.forget(id);
        }
        self.update(id, |record| match transition {
            Transition::Removing => record.removing = true,
            Transition::Replaced => {
                record.replaced = true;
                record.legacy_unconfirmed = false;
                record.confirmed_start_id = None;
            }
            Transition::MarkUnconfirmed => {
                record.legacy_unconfirmed = true;
                record.confirmed_start_id = None;
            }
            Transition::Confirm => {
                record.legacy_unconfirmed = false;
                record.confirmed_start_id = None;
            }
            Transition::Resume => {
                record.replaced = false;
                record.legacy_unconfirmed = false;
            }
            Transition::Forget => unreachable!(),
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Transition {
    Forget,
    Removing,
    Replaced,
    /// An already-adopted record was observed with a still-running pre-1.1 daemon.
    MarkUnconfirmed,
    /// An unconfirmed daemon exited without replacement.
    Confirm,
    /// A command serves the share again.
    Resume,
}
fn runtime_share(paths: &Paths) -> anyhow::Result<Option<Shared>> {
    let Some(bytes) = files::read(&paths.dir.join("share.json"), 128 * 1024)? else { return Ok(None) };
    let share: Shared = serde_json::from_slice(&bytes).context("malformed runtime share record")?;
    Ok((Shared::valid_id(&share.tunnel_id) && share.kind == Kind::Background && !share.ending).then_some(share))
}
