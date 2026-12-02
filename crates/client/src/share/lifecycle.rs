use super::registry::{Shared, forget_shared_if, load_shared, persisted_share_token};
use crate::ipc::{Expect, Request, Response, daemon_supports};
use crate::login::{Api, Login};
use crate::paths::{Paths, terminal_text};
use crate::state::Persisted;
use anyhow::{Context, bail};
use std::time::{Duration, Instant};
/// `tunnel unshare [PORT…]`: stop sharing those ports; with none (or none
/// left), delete the shared tunnel and stop the daemon serving it.
pub(super) async fn unshare_selected(paths: &Paths, shared: &Shared, mut ports: Vec<u16>) -> anyhow::Result<i32> {
    ports.sort_unstable();
    ports.dedup();
    let reservation = crate::registry::Reservation::for_share(paths, shared).await?;
    let destination = reservation.as_ref().map(|r| r.prepare(&Paths::resolve()?, ports.is_empty())).transpose()?;
    let paths = destination.as_ref().unwrap_or(paths);
    let _operation = if reservation.is_none() && paths.dir.exists() {
        Some(super::registry::operation_lock(paths).await?)
    } else {
        None
    };
    let current = load_shared(paths).unwrap_or_else(|| shared.clone());
    let shared = &current;
    if !ports.is_empty() {
        // Removing the entire known port set is deletion. Persist its mark
        // before any Unexpose/Stop can remove the last exposure.
        if !shared.ports.is_empty()
            && shared.ports.iter().all(|p| ports.contains(p))
            && ports.iter().all(|p| shared.ports.contains(p))
        {
            return Ok(i32::from(!unshare_tunnel_locked(paths, shared, Login::load(), false).await));
        }
        // Talk to a running daemon only: unsharing never restarts one.
        let mut stream = match mutation_access(paths).await? {
            Ok(stream) => stream,
            Err(offline) => {
                let mut record = load_shared(paths).unwrap_or_else(|| shared.clone());
                anyhow::ensure!(!record.ending, "share deletion is pending; retry unshare without ports");
                for port in &ports {
                    anyhow::ensure!(record.ports.contains(port), "port {port} is not exposed");
                }
                record.ports.retain(|p| !ports.contains(p));
                if record.ports.is_empty() {
                    drop(offline);
                    return Ok(i32::from(!unshare_tunnel_locked(paths, shared, Login::load(), false).await));
                }
                if let Some(mut state) = Persisted::load(&paths.state_file)
                    && persisted_share_token(shared, Some(state.clone())).is_some()
                {
                    state.ports = record.ports.clone();
                    state.save(&paths.state_file)?;
                }
                super::registry::save_shared(paths, &record).await?;
                println!("{} port(s) still shared on {}", record.ports.len(), terminal_text(&record.tunnel_id));
                return Ok(0);
            }
        };
        require_expect_support(&mut stream).await?;
        let expect = Some(expect_for(shared));
        let mut left = None;
        let mut failed = None;
        for port in ports {
            let req = Request::Unexpose { port, expect: expect.clone() };
            match crate::ipc::call_on(&mut stream, &req, Duration::from_secs(30)).await {
                Ok(Some(Response::Status { status })) => left = Some(status.ports.len()),
                Ok(Some(Response::Error { message })) if message == crate::daemon::NOT_SERVING => {
                    failed = Some(anyhow::anyhow!(
                        "the daemon is not serving shared tunnel {} any more",
                        terminal_text(&shared.tunnel_id)
                    ));
                    break;
                }
                Ok(Some(Response::Error { message })) => {
                    failed = Some(anyhow::anyhow!("{message}"));
                    break;
                }
                Ok(_) => {
                    failed = Some(anyhow::anyhow!("the tunnel daemon exited"));
                    break;
                }
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        if let Some(mut record) = load_shared(paths)
            && let Some(state) = Persisted::load(&paths.state_file)
        {
            record.ports = state.ports;
            super::registry::save_shared(paths, &record).await?;
        }
        // Down to no ports: the tunnel goes, even if a later port failed.
        if left != Some(0) {
            return match failed {
                Some(e) => Err(e),
                None => {
                    let n = left.unwrap_or_default();
                    println!(
                        "{n} port(s) still shared on {}; `tunnel unshare {}` stops all of them",
                        terminal_text(&shared.tunnel_id),
                        terminal_text(&shared.tunnel_id)
                    );
                    Ok(0)
                }
            };
        }
        let deleted = unshare_tunnel_locked(paths, shared, Login::load(), false).await;
        return match failed {
            Some(e) => Err(e),
            None => Ok(if deleted { 0 } else { 1 }),
        };
    }
    let deleted = unshare_tunnel_locked(paths, shared, Login::load(), false).await;
    Ok(if deleted { 0 } else { 1 })
}

/// A missing socket alone does not establish an offline daemon. Keep its lock
/// for the entire offline mutation, or wait for the starting daemon's IPC.
async fn mutation_access(paths: &Paths) -> anyhow::Result<Result<tokio::net::UnixStream, crate::storage::Lock>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(stream) = tokio::net::UnixStream::connect(&paths.socket).await {
            return Ok(Ok(stream));
        }
        if let Some(lock) = crate::daemon::lock_daemon(paths)? {
            return Ok(Err(lock));
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "daemon is starting but IPC is unavailable; no ports changed; retry unshare"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub(super) fn expect_for(shared: &Shared) -> Expect {
    Expect { tunnel_id: shared.tunnel_id.clone(), token: shared.token.clone() }
}

pub(super) async fn require_expect_support(stream: &mut tokio::net::UnixStream) -> anyhow::Result<()> {
    if !daemon_supports(stream, "expect").await? {
        bail!("the running daemon is too old for `unshare`; run `tunnel stop` instead");
    }
    Ok(())
}

/// Stop the daemon only if it still serves `shared`'s tunnel (checked by the
/// daemon itself), then delete the tunnel and forget `share.json` only if it
/// still names it. Stopping first: a daemon whose tunnel is deleted exits on
/// its own and would leave its state behind. Returns whether the tunnel is
/// deleted. `quiet`: progress on stderr, so stdout keeps `--json` output alone.
pub(super) async fn unshare_tunnel(
    paths: &Paths,
    shared: &Shared,
    login: anyhow::Result<Option<Login>>,
    quiet: bool,
) -> bool {
    let reserved = async {
        let reservation = crate::registry::Reservation::for_share(paths, shared).await?;
        let destination = reservation.as_ref().map(|r| r.prepare(&Paths::resolve()?, true)).transpose()?;
        let paths = destination.as_ref().unwrap_or(paths);
        let _operation = if reservation.is_none() && paths.dir.exists() {
            Some(super::registry::operation_lock(paths).await?)
        } else {
            None
        };
        Ok::<_, anyhow::Error>(unshare_tunnel_locked(paths, shared, login, quiet).await)
    }
    .await;
    match reserved {
        Ok(deleted) => deleted,
        Err(e) => {
            eprintln!("tunnel: could not reserve share for deletion: {}", terminal_text(&format!("{e:#}")));
            false
        }
    }
}

async fn unshare_tunnel_locked(
    paths: &Paths,
    shared: &Shared,
    login: anyhow::Result<Option<Login>>,
    quiet: bool,
) -> bool {
    // Mark first so crash recovery cannot resurrect a share while its Stop is in flight.
    if let Err(e) = super::registry::mark_ending(paths, &shared.tunnel_id).await {
        eprintln!(
            "tunnel: could not durably mark share for deletion; no daemon stopped: {}",
            terminal_text(&format!("{e:#}"))
        );
        return false;
    }
    let say = |line: String| if quiet { eprintln!("{line}") } else { println!("{line}") };
    let mut other_daemon = false;
    if let Ok(mut stream) = tokio::net::UnixStream::connect(&paths.socket).await {
        let stop = Request::Stop { expect: Some(expect_for(shared)) };
        let answer = match require_expect_support(&mut stream).await {
            Ok(()) => crate::ipc::call_on(&mut stream, &stop, Duration::from_secs(30)).await,
            Err(e) => Err(e),
        };
        match answer {
            Ok(Some(Response::Status { .. })) | Ok(None) => say("stopped".into()),
            // Serving another tunnel (e.g. from `expose`): leave it running.
            Ok(Some(Response::Error { message })) if message == crate::daemon::NOT_SERVING => {
                other_daemon = true;
            }
            Ok(Some(Response::Error { message })) => {
                eprintln!("tunnel: warning: daemon: {}", terminal_text(&message))
            }
            Ok(Some(_)) => eprintln!("tunnel: warning: unexpected daemon response"),
            Err(e) => eprintln!("tunnel: warning: {}", terminal_text(&format!("{e:#}"))),
        }
    }
    // Stop replies before removing state. Settle it even when DELETE will fail;
    // the ending record prevents starts that have not yet acquired daemon.lock.
    if !other_daemon {
        let deadline = Instant::now() + Duration::from_secs(3);
        let lock = loop {
            match crate::daemon::lock_daemon(paths) {
                Ok(None) if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
                other => break other,
            }
        };
        if let Ok(Some(_lock)) = lock
            && persisted_share_token(shared, Persisted::load(&paths.state_file)).is_some()
        {
            let _ = std::fs::remove_file(&paths.state_file);
        }
    }
    let deleted = delete_shared_with_login(paths, shared.clone(), login).await;
    if deleted {
        remove_folder(paths, &shared.tunnel_id).await;
        say(format!("unshared {}", terminal_text(&shared.tunnel_id)));
    }
    deleted
}

pub(super) async fn delete_shared_with_login(
    paths: &Paths,
    shared: Shared,
    login: anyhow::Result<Option<Login>>,
) -> bool {
    let result = async {
        let login = login?.context("not logged in; log in to the original server to retry deletion")?;
        if login.api != shared.api {
            bail!("logged in to a different API; log in to the original server to retry deletion");
        }
        Api::new(&login)?.delete_tunnel(&shared.tunnel_id).await
    }
    .await;
    match result {
        Ok(()) => {
            if let Err(e) = forget_shared_if(paths, &shared.tunnel_id).await {
                eprintln!("tunnel: server deletion succeeded, but local cleanup failed: {e:#}");
                return false;
            }
            true
        }
        Err(e) => {
            eprintln!(
                "tunnel: warning: could not delete shared tunnel {}: {}",
                terminal_text(&shared.tunnel_id),
                terminal_text(&format!("{e:#}"))
            );
            false
        }
    }
}

pub async fn unshare(args: Vec<String>, all: bool) -> anyhow::Result<i32> {
    let root = Paths::resolve()?;
    let entries = super::registry::entries(&root)?;
    if all {
        return Ok(unshare_all(entries, Login::load()).await);
    }
    if args.is_empty() && !entries.iter().any(|e| !e.ended()) {
        println!("nothing shared");
        return Ok(0);
    }
    let (target, ports) = parse_args(&entries, &args)?;
    let entry = if target.is_none() && !ports.is_empty() {
        let matches: Vec<_> = entries
            .iter()
            .filter(|e| !e.ended() && ports.iter().all(|p| e.record.ports.contains(p)))
            .cloned()
            .collect();
        if matches.is_empty() {
            bail!("no live share has ports {:?}. Shares:\n{}", ports, super::registry::candidates(&entries));
        }
        let selected = super::registry::select(&matches, None)?;
        super::registry::announce(&selected);
        selected
    } else {
        super::registry::resolve(&root, target.as_deref()).await?
    };
    let code = unshare_selected(&entry.paths, &entry.record, ports).await?;
    Ok(code)
}

pub(super) fn parse_args(
    entries: &[super::registry::Entry],
    args: &[String],
) -> anyhow::Result<(Option<String>, Vec<u16>)> {
    let mut target = None;
    let mut ports = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        // Exact id wins first (even all digits), then a numeric port, then a name.
        // A name looking like a port is selected through its id or --to/--share elsewhere.
        let exact = i == 0 && entries.iter().any(|e| e.record.tunnel_id == *arg);
        let port =
            arg.bytes().all(|b| b.is_ascii_digit()).then(|| arg.parse::<u16>().ok()).flatten().filter(|p| *p != 0);
        if !exact && let Some(port) = port {
            ports.push(port);
            continue;
        }
        if i != 0 || target.is_some() {
            bail!("the share target must be first, followed by ports");
        }
        target = Some(arg.clone());
    }
    Ok((target, ports))
}

pub(super) async fn unshare_all(entries: Vec<super::registry::Entry>, login: anyhow::Result<Option<Login>>) -> i32 {
    let mut failed = false;
    // Snapshot the login once; all records must belong to this API to be deleted.
    let login = match login {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tunnel: {}", terminal_text(&format!("{e:#}")));
            None
        }
    };
    for entry in entries {
        let deleted = unshare_tunnel(&entry.paths, &entry.record, Ok(login.clone()), false).await;
        failed |= !deleted;
    }
    i32::from(failed)
}

/// Wait for Stop to release the daemon lock before unlinking its directory.
/// Removing a held lock would let another process start on a different inode.
async fn remove_folder(paths: &Paths, id: &str) {
    // Legacy root records share their directory with unrelated runtime state.
    if !paths.is_share() || !paths.is_folder_of(id) {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match crate::daemon::lock_daemon(paths) {
            Ok(Some(_lock)) => {
                if paths.state_file.exists() || paths.dir.join("share.json").exists() {
                    return;
                }
                let _ = std::fs::remove_dir_all(&paths.dir);
                return;
            }
            Ok(None) if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(50)).await,
            _ => return,
        }
    }
}
