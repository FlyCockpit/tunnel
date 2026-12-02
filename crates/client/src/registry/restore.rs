use super::Record;
use crate::paths::{Paths, check_private_dir};

/// Concurrent commands may remove or mark a record between discovery and restore.
#[derive(Debug)]
pub(crate) struct Deferred;
impl std::fmt::Display for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("share is busy, removing, or already removed; retry restoration")
    }
}
impl std::error::Error for Deferred {}

impl Record {
    fn held(&self, paths: &Paths) -> anyhow::Result<bool> {
        if !paths.dir.exists() {
            return Ok(false);
        }
        check_private_dir(&paths.dir)?;
        if crate::storage::lock(&paths.lock_file, false)?.is_some() {
            return Ok(false);
        }
        Ok(crate::state::Persisted::load_bounded(&paths.state_file)?.is_none_or(|p| {
            p.tunnel_id.as_deref() == Some(&self.share.tunnel_id)
                || p.token == self.share.token.as_deref().unwrap_or_default()
        }))
    }

    /// Check both locations before migration. Never unlink a held lock inode.
    pub(super) fn running_paths(&self, root: &Paths) -> anyhow::Result<Option<Paths>> {
        let old = Paths::at(self.runtime_dir.clone()).for_share();
        if self.held(&old)? {
            return Ok(Some(old));
        }
        let current = Paths::at(root.shares_dir()?.join(&self.share.tunnel_id)).for_share();
        Ok(self.held(&current)?.then_some(current))
    }

    /// Listing may inspect locations but never materializes runtime files.
    pub(crate) fn paths(&self, root: &Paths) -> anyhow::Result<Paths> {
        Ok(self.running_paths(root)?.unwrap_or_else(|| Paths::at(self.runtime_dir.clone()).for_share()))
    }
}
