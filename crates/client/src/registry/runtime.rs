//! Runtime record transactions and durable lifecycle decisions.
use super::{Registry, Shared, Transition, files, retry};
use crate::paths::Paths;
use crate::state::Persisted;
use anyhow::Context;
use std::path::{Path, PathBuf};

impl Registry {
    /// Save both representations, preserving a concurrent durable deletion mark.
    pub(crate) async fn save_runtime(paths: &Paths, shared: &Shared) -> anyhow::Result<()> {
        let registry = Self::existing(&shared.tunnel_id)?.or_else(Self::usable);
        retry(|| {
            let _lock = files::lock(&paths.dir.join("share.lock"), true)?.context("share lock unavailable")?;
            let mut shared = shared.clone();
            if let Some(current) = runtime_record(paths)?.filter(|s| s.tunnel_id == shared.tunnel_id) {
                shared.ending |= current.ending;
            }
            files::atomic(&paths.dir.join("share.json"), &serde_json::to_vec_pretty(&shared)?)?;
            if let Some(registry) = &registry {
                registry.write(&shared, paths)?;
            }
            Ok(())
        })
        .await
    }

    /// Mark durably before the caller stops anything, or forget after successful
    /// server deletion. Existing readable records never use a write-probe fallback.
    pub(crate) async fn remove_runtime(paths: &Paths, id: &str, forget: bool) -> anyhow::Result<()> {
        let registry = Self::existing(id)?;
        retry(|| {
            let _lock = if paths.dir.exists() { files::lock(&paths.dir.join("share.lock"), true)? } else { None };
            if let Some(registry) = &registry {
                if forget {
                    registry.forget(id)?;
                } else {
                    registry
                        .transition(id, Transition::Removing)
                        .context("persistent removal mark could not be saved; no daemon stopped")?;
                }
            }
            if let Some(mut shared) = runtime_record(paths)?.filter(|s| s.tunnel_id == id) {
                if forget {
                    files::remove(&paths.dir.join("share.json"))?;
                } else {
                    shared.ending = true;
                    files::atomic(&paths.dir.join("share.json"), &serde_json::to_vec_pretty(&shared)?)?;
                }
            }
            Ok(())
        })
        .await
    }

    /// Remove an ended share's runtime files; the caller holds daemon.lock. A
    /// 1.0 record may point at the root, beside other shares and the registry.
    pub(crate) fn remove_files(paths: &Paths, id: &str) -> anyhow::Result<()> {
        if paths.is_folder_of(id) {
            std::fs::remove_dir_all(&paths.dir)?;
            return Ok(());
        }
        if Persisted::load_bounded(&paths.state_file)?.is_some_and(|s| s.tunnel_id.as_deref() == Some(id)) {
            files::remove(&paths.state_file)?;
        }
        if runtime_record(paths)?.is_some_and(|s| s.tunnel_id == id) {
            files::remove(&paths.dir.join("share.json"))?;
        }
        Ok(())
    }

    /// The record a daemon started for these paths keeps (see [`daemon_holds`](Self::daemon_holds)).
    pub(crate) fn record_for(paths: &Paths) -> Option<PathBuf> {
        let id = runtime_record(paths).ok()??.tunnel_id;
        Self::existing(&id).ok()??.path(&id).ok()
    }

    /// Written only by the daemon holding daemon.lock: whether another client
    /// took the tunnel from it. A start clears it. Lost runtime state must not
    /// bring a replaced share back, supervised or not.
    pub(crate) fn daemon_holds(record: &Path, state: &Persisted, holds: bool) -> anyhow::Result<()> {
        let id = record.file_stem().and_then(|s| s.to_str()).context("record has no id")?;
        let registry = Self { dir: record.parent().context("record has no directory")?.into() };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let result = registry.update(id, |record| {
                // An older command may have switched a 1.0 root to another tunnel.
                if record.share.owns(state) {
                    record.replaced = !holds;
                }
            });
            match result {
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                result => return result,
            }
        }
    }
}
fn runtime_record(paths: &Paths) -> anyhow::Result<Option<Shared>> {
    files::read(&paths.dir.join("share.json"), 128 * 1024)?
        .map(|bytes| serde_json::from_slice(&bytes).context("malformed runtime share record"))
        .transpose()
}
