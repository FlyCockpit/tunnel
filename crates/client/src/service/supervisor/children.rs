//! Child lifetime policy is independent of manager installation and network access.
use crate::paths::Paths;
use crate::registry::{Record, Registry};
use anyhow::{Context, ensure};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Forget,
    Replaced,
    Unshared,
    Restart,
}
fn decision(code: Option<i32>, state_exists: bool) -> Action {
    match code {
        Some(3) => Action::Forget,
        Some(4) => Action::Replaced,
        Some(0) if !state_exists => Action::Unshared,
        _ => Action::Restart,
    }
}
fn backoff(failures: u32) -> Duration {
    Duration::from_secs((1u64 << failures.min(6)).min(60))
}
struct Managed {
    paths: Paths,
    child: Option<Child>,
    began: Instant,
    failures: u32,
    /// What this daemon left in daemon.lock.
    start_id: String,
    next: Instant,
    terminal: Option<Action>,
    startup: Option<(crate::registry::Reservation, Instant)>,
}
pub(super) struct Children(BTreeMap<String, Managed>);
impl Children {
    pub(super) fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub(super) fn shares(&self, records: Vec<Record>) -> Vec<super::control::Share> {
        records
            .into_iter()
            .map(|record| {
                let managed = self.0.get(&record.share.tunnel_id);
                super::control::Share {
                    tunnel_id: record.share.tunnel_id,
                    runtime_dir: managed.map_or(record.runtime_dir, |m| m.paths.dir.clone()),
                    pid: managed.and_then(|m| m.child.as_ref()).map(|child| child.id()),
                    replaced: record.replaced,
                    removing: record.removing,
                }
            })
            .collect()
    }
    pub(super) async fn idle(&self) -> bool {
        let queries = self.0.values().filter(|m| m.child.is_some()).map(|m| m.idle());
        futures_util::future::join_all(queries).await.into_iter().all(|r| r == Some(true))
    }
}

fn spawn(exe: &Path, paths: &Paths, start_id: &str) -> anyhow::Result<Child> {
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&paths.log_file)?;
    let meta = log.metadata()?;
    ensure!(meta.is_file() && meta.uid() == crate::paths::uid(), "daemon log is not our regular file");
    if meta.len() > 4 * 1024 * 1024 {
        log.set_len(0)?;
    }
    let mut cmd = Command::new(exe);
    cmd.arg("--state-dir")
        .arg(&paths.dir)
        .args(["daemon", "--share-daemon"])
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("TUNNEL_") {
            cmd.env_remove(key);
        }
    }
    cmd.env(crate::paths::ENV_START_ID, start_id);
    if let Some(record) = Registry::record_for(paths) {
        cmd.env(crate::paths::ENV_SHARE_RECORD, record);
    }
    cmd.spawn().context("starting supervised share daemon")
}

pub(super) fn reconcile(root: &Paths, registry: &Registry, exe: &Path, children: &mut Children) {
    // Each child and each record is a separate failure boundary.
    children.0.retain(|id, managed| match reap(root, registry, id, managed) {
        Ok(finished) => {
            super::super::diagnostics::clear(&managed.paths.state_file);
            !finished
        }
        Err(error) => {
            super::super::diagnostics::warn(&managed.paths.state_file, &error);
            true
        }
    });
    let records = match registry.list() {
        Ok(records) => records,
        Err(error) => {
            super::super::diagnostics::warn(&root.dir, &error);
            return;
        }
    };
    let ids: std::collections::BTreeSet<_> = records.iter().map(|r| r.share.tunnel_id.clone()).collect();
    children.0.retain(|id, m| m.child.is_some() || m.terminal.is_some() || ids.contains(id));
    for record in records {
        match reconcile_record(root, registry, exe, children, &record) {
            Ok(()) => super::super::diagnostics::clear(&record.runtime_dir),
            Err(error) => super::super::diagnostics::warn(&record.runtime_dir, &error),
        }
    }
}
fn reap(root: &Paths, registry: &Registry, id: &str, managed: &mut Managed) -> anyhow::Result<bool> {
    if let Some(child) = &mut managed.child
        && let Some(status) = child.try_wait()?
    {
        managed.child = None;
        let action = decision(status.code(), managed.paths.state_file.exists());
        if action == Action::Restart {
            if managed.began.elapsed() >= Duration::from_secs(60) {
                managed.failures = 0;
            }
            managed.next = Instant::now() + backoff(managed.failures);
            managed.failures = managed.failures.saturating_add(1);
        } else {
            managed.terminal = Some(action);
        }
    }
    if let Some((_, deadline)) = &managed.startup {
        // A disappearing runtime directory must not strand the reservation
        // after the child exits, or bypass the startup deadline.
        let handed_off = super::super::files::lock(&managed.paths.lock_file, false).is_ok_and(|lock| lock.is_none());
        if managed.child.is_none() || handed_off {
            managed.startup = None;
        } else if Instant::now() >= *deadline {
            // Never release a reservation with an unprotected child still able
            // to start at an obsolete destination.
            if let Some(child) = &mut managed.child {
                let _ = child.kill();
                let _ = child.wait();
            }
            managed.startup = None;
        }
    }
    let Some(action) = &managed.terminal else { return Ok(false) };
    // Reaping changes runtime/registry state just like an explicit CLI mutation.
    let reservation = crate::registry::Reservation::try_acquire(registry, id)?;
    if !registry.list()?.iter().any(|r| r.share.tunnel_id == id) {
        return Ok(true);
    }
    let paths = reservation.prepare(root, true)?;
    if superseded(&paths, &managed.start_id)? {
        return Ok(true);
    }
    match action {
        Action::Forget => {
            forget_folder(&paths, id)?;
            registry.transition(id, crate::registry::Transition::Forget)?;
        }
        Action::Replaced => registry.transition(id, crate::registry::Transition::Replaced)?,
        Action::Unshared => registry.transition(id, crate::registry::Transition::Removing)?,
        Action::Restart => return Ok(false),
    }
    Ok(true)
}
/// Whether another daemon started since: an older one's exit says nothing about
/// it, even if it is gone again. Unlike a count kept by whoever starts daemons,
/// the lock file sees every start.
fn superseded(paths: &Paths, start_id: &str) -> anyhow::Result<bool> {
    let last = crate::storage::read(&paths.lock_file, 64)?.unwrap_or_default();
    if !last.is_empty() && last != start_id.as_bytes() {
        return Ok(true);
    }
    // Held: a newer daemon that has not written yet, or a probe. Look again later.
    ensure!(super::super::files::lock(&paths.lock_file, false)?.is_some(), crate::registry::Deferred);
    Ok(false)
}
fn reconcile_record(
    root: &Paths,
    registry: &Registry,
    exe: &Path,
    children: &mut Children,
    record: &Record,
) -> anyhow::Result<()> {
    let id = &record.share.tunnel_id;
    if children.0.get(id).is_some_and(|m| m.child.is_some() || m.terminal.is_some() || m.next > Instant::now()) {
        return Ok(());
    }
    let reservation = crate::registry::Reservation::try_acquire(registry, id)?;
    let Some(record) = registry.list()?.into_iter().find(|r| r.share.tunnel_id == *id) else { return Ok(()) };
    if record.share.expires_at <= crate::ice::unix_now() as i64 {
        let paths = reservation.prepare(root, true)?;
        forget_folder(&paths, id)?;
        registry.transition(id, crate::registry::Transition::Forget)?;
        return Ok(());
    }
    if !record.restorable(crate::ice::unix_now() as i64) {
        return Ok(());
    }
    let paths = reservation.prepare(root, false)?;
    if super::super::files::lock(&paths.lock_file, false)?.is_none() {
        children.0.entry(id.clone()).or_insert_with(|| Managed::external(paths));
        return Ok(());
    }
    if let Some(state) = crate::state::Persisted::load_bounded(&paths.state_file)? {
        if state.revoked {
            forget_folder(&paths, id)?;
            registry.transition(id, crate::registry::Transition::Forget)?;
            return Ok(());
        }
        if state.replaced {
            registry.transition(id, crate::registry::Transition::Replaced)?;
            return Ok(());
        }
    }
    launch(exe, children, &record, reservation, paths)
}

impl Managed {
    async fn idle(&self) -> Option<bool> {
        let stream = tokio::net::UnixStream::connect(&self.paths.socket).await.ok()?;
        match crate::ipc::call(stream, &crate::ipc::Request::Status, Duration::from_millis(500)).await.ok()? {
            Some(crate::ipc::Response::Status { status }) if status.features.iter().any(|s| s == "active_streams") => {
                Some(status.active_streams == 0)
            }
            _ => None,
        }
    }
    fn external(paths: Paths) -> Self {
        Self {
            paths,
            child: None,
            began: Instant::now(),
            failures: 0,
            start_id: String::new(),
            next: Instant::now(),
            terminal: None,
            startup: None,
        }
    }
}
pub(super) fn start(
    root: &Paths,
    registry: &Registry,
    exe: &Path,
    children: &mut Children,
    record: &Record,
) -> anyhow::Result<()> {
    let id = record.share.tunnel_id.clone();
    if children.0.get(&id).is_some_and(|m| m.child.is_some()) {
        return Ok(());
    }
    let reservation = crate::registry::Reservation::try_acquire(registry, &id).map_err(|error| {
        if error.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) {
            crate::registry::Deferred.into()
        } else {
            error
        }
    })?;
    let latest = registry.list()?.into_iter().find(|r| r.share.tunnel_id == id).ok_or(crate::registry::Deferred)?;
    ensure!(latest.restorable(crate::ice::unix_now() as i64), crate::registry::Deferred);
    let paths = reservation.prepare(root, false)?;
    if super::super::files::lock(&paths.lock_file, false)?.is_none() {
        children.0.entry(id).or_insert_with(|| Managed::external(paths));
        return Ok(());
    }
    if let Some(state) = crate::state::Persisted::load_bounded(&paths.state_file)? {
        if state.revoked {
            forget_folder(&paths, &id)?;
            registry.transition(&id, crate::registry::Transition::Forget)?;
            return Err(crate::registry::Deferred.into());
        }
        if state.replaced {
            registry.transition(&id, crate::registry::Transition::Replaced)?;
            return Err(crate::registry::Deferred.into());
        }
    }
    launch(exe, children, &latest, reservation, paths)
}
fn launch(
    exe: &Path,
    children: &mut Children,
    record: &Record,
    reservation: crate::registry::Reservation,
    paths: Paths,
) -> anyhow::Result<()> {
    let start_id = format!("{:016x}", rand::random::<u64>());
    let child = spawn(exe, &paths, &start_id)?;
    let id = record.share.tunnel_id.clone();
    let failures = children.0.get(&id).map_or(0, |m| m.failures);
    children.0.insert(
        id,
        Managed {
            paths,
            child: Some(child),
            began: Instant::now(),
            failures,
            start_id,
            next: Instant::now(),
            terminal: None,
            startup: Some((reservation, Instant::now() + Duration::from_secs(5))),
        },
    );
    Ok(())
}
fn forget_folder(paths: &Paths, id: &str) -> anyhow::Result<()> {
    if !paths.dir.exists() {
        return Ok(());
    }
    crate::paths::check_private_dir(&paths.dir)?;
    let Some(_lock) = super::super::files::lock(&paths.lock_file, false)? else {
        return Err(crate::registry::Deferred.into());
    };
    Registry::remove_files(paths, id)
}
pub(super) async fn stop(children: &mut Children) {
    for m in children.0.values_mut() {
        if let Some(child) = &m.child {
            // SAFETY: child is our unreaped child; PID cannot be reused before wait.
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
        }
    }
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let mut live = false;
        for m in children.0.values_mut() {
            if let Some(child) = &mut m.child {
                if child.try_wait().ok().flatten().is_some() {
                    m.child = None;
                } else {
                    live = true;
                }
            }
        }
        if !live || Instant::now() >= until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for m in children.0.values_mut() {
        if let Some(mut child) = m.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Persisted;
    #[tokio::test]
    async fn service_children_idle_requires_reported_zero_visitors() {
        use crate::ipc::{Request, Response, Status};
        use tunnel_protocol::{read_json_line, write_json_line};
        let root = Paths::at(std::env::temp_dir().join(format!("tn-idle-{:x}", rand::random::<u32>())));
        crate::paths::ensure_private_dir(&root.dir).unwrap();
        let mut children = Children::new();
        assert!(children.idle().await);
        children.0.insert("abcdefghij".into(), Managed::external(root.clone()));
        assert!(children.idle().await, "external daemons are not stopped for upgrades");
        let mut child = Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        children.0.get_mut("abcdefghij").unwrap().child = Some(child);
        for (features, active_streams, idle) in
            [(vec!["active_streams".into()], 0, true), (vec!["active_streams".into()], 1, false), (vec![], 0, false)]
        {
            let listener = tokio::net::UnixListener::bind(&root.socket).unwrap();
            let reply = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (rd, mut wr) = stream.into_split();
                let request: Request =
                    read_json_line(&mut tokio::io::BufReader::new(rd), &mut String::new()).await.unwrap().unwrap();
                assert!(matches!(request, Request::Status));
                let status = Status { features, active_streams, ..Status::stopped() };
                write_json_line(&mut wr, &Response::Status { status }).await.unwrap();
            });
            assert_eq!(children.idle().await, idle);
            reply.await.unwrap();
            std::fs::remove_file(&root.socket).unwrap();
        }
        assert!(!children.idle().await, "unreachable children prevent upgrades");
        std::fs::remove_dir_all(&root.dir).unwrap();
    }

    #[test]
    fn service_startup_releases_reservation_after_child_exit_and_runtime_loss() {
        let root = Paths::at(std::env::temp_dir().join(format!("tn-handoff-{:x}", rand::random::<u32>())));
        crate::paths::ensure_private_dir(&root.dir).unwrap();
        let registry = Registry::for_service(&root).unwrap();
        let reservation = crate::registry::Reservation::try_acquire(&registry, "abcdefghij").unwrap();
        let mut child = Command::new("true").spawn().unwrap();
        assert!(child.wait().unwrap().success());
        // The child exited before acquiring daemon.lock and the runtime root
        // disappeared. No lock-file error may retain its reservation forever.
        let mut managed = Managed::external(Paths::at(root.dir.join("gone")));
        managed.child = Some(child);
        managed.startup = Some((reservation, Instant::now() + Duration::from_secs(5)));
        assert!(reap(&root, &registry, "abcdefghij", &mut managed).unwrap());
        assert!(managed.startup.is_none());
        assert!(crate::registry::Reservation::try_acquire(&registry, "abcdefghij").is_ok());
        std::fs::remove_dir_all(root.dir).unwrap();
    }
    /// Reaping can wait for a reservation while `share --to` takes the tunnel back.
    #[test]
    fn service_replaced_exit_is_dropped_once_a_command_resumed_the_share() {
        for resumed in [false, true] {
            let root = Paths::at(std::env::temp_dir().join(format!("tn-reap-{:x}", rand::random::<u32>())));
            let id = format!("reap{:06}", rand::random::<u32>() % 1_000_000);
            let paths = Paths::at(root.dir.join("shares").join(&id)).for_share();
            for dir in [&root.dir, &root.dir.join("shares"), &paths.dir] {
                crate::paths::ensure_private_dir(dir).unwrap();
            }
            let record = serde_json::json!({ "tunnel_id": id, "api": "http://127.0.0.1:1", "server": "ws://127.0.0.1:1",
                "token": "tntun_synthetic", "ports": [3000], "kind": "background", "expires_at": i64::MAX });
            std::fs::write(paths.dir.join("share.json"), record.to_string()).unwrap();
            let state = Persisted {
                server: "ws://127.0.0.1:1".into(),
                token: "tntun_synthetic".into(),
                tunnel_id: Some(id.clone()),
                ..Persisted::default()
            };
            state.save(&paths.state_file).unwrap();
            let registry = Registry::for_service(&root).unwrap();
            // Even if the newer daemon has crashed by now, or the old one could not save its state.
            std::fs::write(&paths.lock_file, if resumed { "00000000000000ff" } else { "0000000000000001" }).unwrap();
            registry.transition(&id, crate::registry::Transition::Resume).unwrap();
            let mut managed = Managed::external(paths);
            managed.start_id = "0000000000000001".into();
            managed.terminal = Some(Action::Replaced);
            assert!(reap(&root, &registry, &id, &mut managed).unwrap());
            let record = registry.list().unwrap().into_iter().find(|r| r.share.tunnel_id == id).unwrap();
            assert_eq!(record.replaced, !resumed);
            std::fs::remove_dir_all(root.dir).unwrap();
        }
    }

    #[test]
    fn service_exit_decisions_and_backoff() {
        assert_eq!(decision(Some(3), true), Action::Forget);
        assert_eq!(decision(Some(4), true), Action::Replaced);
        assert_eq!(decision(Some(0), false), Action::Unshared);
        for code in [None, Some(0), Some(1), Some(137)] {
            assert_eq!(decision(code, true), Action::Restart);
        }
        assert_eq!((0..8).map(|n| backoff(n).as_secs()).collect::<Vec<_>>(), [1, 2, 4, 8, 16, 32, 60, 60]);
    }
}
