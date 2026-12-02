//! Private directories, durable atomic publication and nonblocking process locks.
pub(crate) mod diagnostics;
use anyhow::{Context, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(crate) fn private_tree(path: &Path) -> anyhow::Result<()> {
    if !path.exists() {
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            private_tree(parent)?;
        }
        crate::paths::ensure_private_dir(path)?;
    }
    crate::paths::check_private_dir(path)
}

pub(crate) fn atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().context("file has no parent")?;
    let tmp = parent.join(format!(".tunnel-{:016x}.tmp", rand::random::<u64>()));
    let result = (|| {
        let mut f =
            OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(parent)?.sync_all()
    })();
    let _ = fs::remove_file(tmp);
    result.with_context(|| format!("writing {}", path.display()))
}

pub(crate) fn read(path: &Path, limit: u64) -> anyhow::Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != crate::paths::uid() {
        bail!("{} is not our regular file", path.display());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("{} is too large", path.display());
    }
    Ok(Some(bytes))
}

/// Unlocks explicitly on drop: a child forked by another thread holds a
/// duplicate of the descriptor until it execs, and with it the lock.
pub(crate) struct Lock(File);
impl std::ops::Deref for Lock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: the file owns this descriptor.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

pub(crate) fn lock(path: &Path, blocking: bool) -> anyhow::Result<Option<Lock>> {
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != crate::paths::uid() {
        bail!("{} is not our regular lock file", path.display());
    }
    let flags = libc::LOCK_EX | if blocking { 0 } else { libc::LOCK_NB };
    // SAFETY: file owns the descriptor throughout the lock lifetime.
    if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
        return Ok(Some(Lock(file)));
    }
    let error = std::io::Error::last_os_error();
    if !blocking && error.kind() == std::io::ErrorKind::WouldBlock { Ok(None) } else { Err(error.into()) }
}

pub(crate) fn remove(path: &Path) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => File::open(path.parent().context("file has no parent")?)?.sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_locks_reject_nonregular_files_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("tn-lock-{:x}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("share.lock");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the temporary path is valid and NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(lock(&path, false).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
