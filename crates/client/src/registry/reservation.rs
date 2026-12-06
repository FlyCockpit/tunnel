use super::{Deferred, Kind, Record, Registry, Shared, files};
use crate::paths::{Paths, ensure_private_dir};
use crate::storage::Lock;
use anyhow::Context;
use std::sync::Mutex;

/// A share-wide reservation retains the runtime operation lock through mutation
/// or daemon handoff. Its inode is never unlinked, even after the record is gone.
pub(crate) struct Reservation {
    registry: Registry,
    id: String,
    operation: Mutex<Option<Lock>>,
    // Drop the runtime operation lock before releasing the common reservation.
    _file: Lock,
}
impl Reservation {
    pub(crate) fn try_acquire(registry: &Registry, id: &str) -> anyhow::Result<Self> {
        let file = registry.lock_share(id)?;
        Ok(Self { registry: registry.clone(), id: id.into(), _file: file, operation: Mutex::new(None) })
    }
    pub(super) async fn acquire(registry: &Registry, id: &str) -> anyhow::Result<Self> {
        super::retry(|| Self::try_acquire(registry, id)).await
    }
    fn record(&self) -> anyhow::Result<Record> {
        self.registry.get(&self.id)?.ok_or_else(|| Deferred.into())
    }
    pub(crate) async fn create(id: &str) -> anyhow::Result<Option<Self>> {
        match Registry::usable() {
            Some(registry) => Self::acquire(&registry, id).await.map(Some),
            None => Ok(None),
        }
    }
    pub(crate) async fn resume(&self) -> anyhow::Result<()> {
        super::retry(|| self.registry.transition(&self.id, super::Transition::Resume)).await
    }
    /// Existing readable records require persistence even when the registry's
    /// write probe fails. Only runtime-only shares may fall back to local locks.
    pub(crate) async fn for_share(paths: &Paths, shared: &Shared) -> anyhow::Result<Option<Self>> {
        if shared.kind != Kind::Background {
            return Ok(None);
        }
        let registry = if let Some(registry) = Registry::existing(&shared.tunnel_id)? {
            registry
        } else {
            let Some(registry) = Registry::usable() else { return Ok(None) };
            if paths.dir.exists() {
                registry.adopt_share(paths)?;
            }
            if registry.get(&shared.tunnel_id)?.is_none() {
                return Ok(None);
            }
            registry
        };
        Self::acquire(&registry, &shared.tunnel_id)
            .await
            .context("could not reserve persistent share; no daemon was stopped or ports changed")
            .map(Some)
    }
    pub(crate) async fn for_paths(paths: &Paths) -> anyhow::Result<Option<Self>> {
        if !paths.is_share() {
            return Ok(None);
        }
        let Some(bytes) = files::read(&paths.dir.join("share.json"), 128 * 1024)? else { return Ok(None) };
        let shared: Shared = serde_json::from_slice(&bytes).context("malformed runtime share record")?;
        Self::for_share(paths, &shared).await
    }

    /// Reread, select the live/recorded/current destination, validate ownership,
    /// and repair both runtime records while holding daemon.lock. The operation
    /// lock remains held by this reservation after this method returns.
    pub(crate) fn prepare(&self, root: &Paths, removing: bool) -> anyhow::Result<Paths> {
        let record = self.record()?;
        anyhow::ensure!(removing || (!record.removing && !record.share.ending), Deferred);
        let paths = if let Some(paths) = record.running_paths(root)? {
            paths
        } else if record.runtime_dir.exists() {
            Paths::at(record.runtime_dir.clone()).for_share()
        } else {
            let shares = root.shares_dir()?;
            if let Some(parent) = shares.parent() {
                ensure_private_dir(parent)?;
            }
            ensure_private_dir(&shares)?;
            Paths::at(shares.join(&record.share.tunnel_id)).for_share()
        };
        ensure_private_dir(&paths.dir)?;
        let operation = files::lock(&paths.dir.join("operation.lock"), false)?.ok_or(Deferred)?;
        let daemon = files::lock(&paths.lock_file, false)?;
        let _share = files::lock(&paths.dir.join("share.lock"), false)?.ok_or(Deferred)?;
        let mut latest = self.record()?;
        anyhow::ensure!(removing || (!latest.removing && !latest.share.ending), Deferred);
        let shared = files::read(&paths.dir.join("share.json"), 128 * 1024)?
            .map(|bytes| serde_json::from_slice::<Shared>(&bytes).context("malformed runtime share record"))
            .transpose()?;
        let state = crate::state::Persisted::load_bounded(&paths.state_file)?;
        let owns_state = state.as_ref().is_none_or(|state| {
            state.token == latest.share.token.as_deref().unwrap_or_default()
                && state.tunnel_id.as_deref().is_none_or(|id| id == latest.share.tunnel_id)
        });
        let owns_share = shared.as_ref().is_none_or(|shared| {
            shared.tunnel_id == latest.share.tunnel_id
                && (shared.token == latest.share.token
                    // 1.0 kept the token in state.json alone; missing, it is repaired below.
                    || (shared.token.is_none() && owns_state && (state.is_some() || (paths.dir == latest.runtime_dir && !paths.is_folder_of(&shared.tunnel_id)))))
        });
        if !owns_share || !owns_state {
            anyhow::ensure!(removing, "runtime ownership differs from persistent record; no files changed");
            // A legacy root may now serve an unrelated tunnel. Deletion still
            // marks the persistent record and sends an identity-checked Stop,
            // but must never reconstruct or overwrite that daemon's files.
            *self.operation.lock().unwrap() = Some(operation);
            return Ok(paths);
        }
        anyhow::ensure!(removing || shared.as_ref().is_none_or(|s| !s.ending), Deferred);
        if daemon.is_some() {
            if state.as_ref().is_some_and(|s| s.replaced) {
                if !latest.replaced || latest.legacy_unconfirmed {
                    self.registry.transition(&self.id, super::Transition::Replaced)?;
                    latest.replaced = true;
                    latest.legacy_unconfirmed = false;
                }
            } else if state.is_none() && latest.legacy_unconfirmed {
                // Runtime state disappeared while a pre-1.1 daemon's final
                // state was unobserved: refuse blind restoration (and never
                // fabricate a non-replaced state during removal preparation).
                self.registry.transition(&self.id, super::Transition::Replaced)?;
                latest.replaced = true;
                latest.legacy_unconfirmed = false;
            } else if !removing && state.as_ref().is_some_and(|s| !s.revoked) && latest.legacy_unconfirmed {
                self.registry.transition(&self.id, super::Transition::Confirm)?;
                latest.legacy_unconfirmed = false;
            }
        } else if !removing
            && !latest.replaced
            && !latest.legacy_unconfirmed
            && !latest.daemon_confirmed(&paths.lock_file)
        {
            self.registry.transition(&self.id, super::Transition::MarkUnconfirmed)?;
            latest.legacy_unconfirmed = true;
        }
        if daemon.is_some() {
            // Existing state contains the latest daemon port set. Repair only
            // missing files, so a snapshot never overwrites newer runtime state.
            if shared.is_none() {
                let mut share = latest.share.clone();
                share.ending |= latest.removing;
                if let Some(state) = &state {
                    share.ports = state.ports.clone();
                    share.target = state.target;
                }
                files::atomic(&paths.dir.join("share.json"), &serde_json::to_vec_pretty(&share)?)?;
            }
            if state.is_none() {
                crate::state::Persisted {
                    server: latest.share.server.clone(),
                    token: latest.share.token.clone().context("share token missing")?,
                    ports: latest.share.ports.clone(),
                    target: latest.share.target,
                    tunnel_id: Some(latest.share.tunnel_id.clone()),
                    replaced: latest.replaced || latest.legacy_unconfirmed,
                    ..Default::default()
                }
                .save(&paths.state_file)?;
            }
        }
        if paths.dir != latest.runtime_dir {
            self.registry.update(&self.id, |record| record.runtime_dir = paths.dir.clone())?;
        }
        *self.operation.lock().unwrap() = Some(operation);
        Ok(paths)
    }
}
