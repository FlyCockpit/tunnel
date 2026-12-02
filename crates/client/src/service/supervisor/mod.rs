//! One supervisor per runtime root. Network liveness belongs to the daemons.
mod children;
pub(crate) mod control;
pub(crate) mod upgrade;
use super::files;
use crate::paths::Paths;
use crate::registry::Registry;
use anyhow::Context;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

/// Only startup failures that require user intervention prevent manager restarts.
#[derive(Debug)]
pub(super) struct Fatal;
impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("service setup is unusable")
    }
}
impl std::error::Error for Fatal {}

pub(super) async fn run() -> anyhow::Result<()> {
    let root = Paths::resolve().context(Fatal)?;
    let Some(lock) = files::lock(&root.dir.join("service.lock"), false).context(Fatal)? else {
        tracing::info!("another service supervisor holds the lock; exiting");
        return Ok(());
    };
    crate::login::Login::require().context(Fatal)?;
    let registry = Registry::for_service(&root).context(Fatal)?;
    let exe = upgrade::stable_executable()?;
    let mut upgrade = upgrade::Upgrade::new(&exe)?;
    let socket = root.dir.join("service.sock");
    files::remove(&socket).context(Fatal)?;
    let listener = tokio::net::UnixListener::bind(&socket).context("binding service.sock").context(Fatal)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).context(Fatal)?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let server = tokio::spawn(control::serve(listener, tx));
    let (mut term, mut int, _hup) =
        (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?, signal(SignalKind::hangup())?);
    let mut children = children::Children::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    cap_logs();
    let result = loop {
        tokio::select! {
            _ = term.recv() => break false,
            _ = int.recv() => break false,
            Some(work) = rx.recv() => {
                let response = match work.request {
                    control::Request::Status => registry.list().map(|records| control::Response::Status {
                        status: control::Status {
                            version: env!("CARGO_PKG_VERSION").into(), exe: exe.clone(), pid: std::process::id(),
                            shares: children.shares(records),
                        }
                    }),
                    control::Request::Start { tunnel_id } => (|| {
                        let record = registry.list()?.into_iter().find(|r| r.share.tunnel_id == tunnel_id).context("unknown background share")?;
                        anyhow::ensure!(record.restorable(crate::ice::unix_now() as i64), "share cannot be restored");
                        children::start(&root, &registry, &exe, &mut children, &record)?;
                        Ok(control::Response::Started)
                    })(),
                };
                let _ = work.reply.send(response.unwrap_or_else(|e| control::Response::Error { message: format!("{e:#}") }));
            }
            _ = tick.tick() => {
                cap_logs();
                children::reconcile(&root, &registry, &exe, &mut children);
                if upgrade.observe(&exe) && children.idle().await { break true; }
            }
        }
    };
    children::stop(&mut children).await;
    server.abort();
    let _ = files::remove(&socket);
    if result {
        tracing::info!("binary upgraded; re-executing idle supervisor");
        // Release the flock before exec (CLOEXEC also prevents child inheritance).
        drop(lock);
        let error = std::process::Command::new(&exe).args(std::env::args_os().skip(1)).exec();
        return Err(error).context("re-executing upgraded supervisor");
    }
    Ok(())
}
/// Truncate the file in place: launchd retains the same open inode in append mode.
/// Only files created for our LaunchAgent are touched; brew manages its own logs.
fn cap_logs() {
    if !cfg!(target_os = "macos") || std::env::var_os("TUNNEL_LAUNCHD").is_none() {
        return;
    }
    let Some(home) = std::env::var_os("HOME") else { return };
    let dir = std::path::PathBuf::from(home).join("Library/Logs/tunnel");
    // In-place truncation is safe even if launchd did not open the inherited
    // descriptors with O_APPEND: force appends before changing their length.
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: fcntl only reads/updates flags on our inherited descriptors.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_APPEND);
            }
        }
    }
    for name in ["service.log", "service.err.log"] {
        let path = dir.join(name);
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 4 * 1024 * 1024) {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .and_then(|f| f.set_len(0));
        }
    }
}
