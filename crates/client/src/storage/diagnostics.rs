//! Repeated polling reports a failure only when its file or error changes.
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

type Stamp = (u64, u64, u64, i64, i64);
type Failure = (Option<Stamp>, String);
static FAILURES: OnceLock<Mutex<HashMap<PathBuf, Failure>>> = OnceLock::new();

pub(crate) fn warn(path: &Path, error: &anyhow::Error) {
    let stamp = std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()));
    let failure = (stamp, format!("{error:#}"));
    let mut failures = FAILURES.get_or_init(Default::default).lock().unwrap();
    if failures.get(path) != Some(&failure) {
        eprintln!(
            "tunnel: warning: skipping {}: {}",
            crate::paths::terminal_text(&path.display().to_string()),
            crate::paths::terminal_text(&failure.1)
        );
        failures.insert(path.to_path_buf(), failure);
    }
}

pub(crate) fn clear(path: &Path) {
    FAILURES.get_or_init(Default::default).lock().unwrap().remove(path);
}
