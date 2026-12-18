//! Independent shares: each record and daemon belongs to one tunnel.

mod auth;
mod foreground;
mod lifecycle;
mod links;
mod output;
mod registry;
#[cfg(test)]
mod registry_tests;
mod status;
#[cfg(test)]
mod tests;

use crate::ipc::{Report, Request, Response};
use crate::login::{Api, Login, Ttl};
use crate::paths::{Paths, terminal_text};
use crate::state::Persisted;
use anyhow::{Context, bail};
pub use auth::{ShareAccess, login, logout};
use foreground::{End, Signals};
pub use lifecycle::unshare;
pub use links::{link, links, unlink};
use output::{Plan, expose_and_show};
use registry::{Kind, Shared};
pub(crate) use status::status;
use std::time::{Duration, Instant};

pub use output::{Foreground, Output, parse_link_ttl};

#[allow(clippy::too_many_arguments)]
pub async fn share(
    ports: Vec<u16>,
    access: ShareAccess,
    ttl: Ttl,
    label: Option<String>,
    name: Option<String>,
    target: Option<String>,
    out: Output,
    foreground: Option<Foreground>,
    to: Option<String>,
    link_ttl_s: Option<u64>,
) -> anyhow::Result<i32> {
    // Each access link works for an hour unless --link-ttl says otherwise.
    let link_ttl_s = link_ttl_s.unwrap_or(output::LINK_TTL_S);
    if foreground.as_ref().and_then(|f| f.duration_s).is_some_and(|s| s < 60) {
        bail!("--for must be at least 1m (the server's shortest tunnel lifetime)");
    }
    let target = crate::paths::resolve_target(target)?;
    let root = Paths::resolve()?;
    // Check the ten-character server id before creating anything on the server.
    if to.is_none() {
        root.shares_dir()?;
    }
    let login = Login::require()?;
    let api = Api::new(&login)?;
    let report = if out.json { Report::Stderr } else { Report::Text };
    if let Some(to) = to {
        let mut entry = registry::resolve(&root, Some(&to)).await?;
        if entry.record.api != login.api {
            bail!("logged in to a different API; log in to the share's original API");
        }
        let wanted = if access.explicit() { Some(access.to_json()?) } else { None };
        let reservation = crate::registry::Reservation::for_share(&entry.paths, &entry.record).await?;
        // A legacy root serving something else is never repaired.
        if entry.legacy && Persisted::load(&entry.paths.state_file).is_some_and(|s| !entry.record.owns(&s)) {
            bail!("the root daemon no longer serves share {}", terminal_text(&entry.record.tunnel_id));
        }
        if let Some(reservation) = &reservation {
            entry.paths = reservation.prepare(&root, false)?;
        }
        let _operation = if reservation.is_none() { Some(registry::operation_lock(&entry.paths).await?) } else { None };
        entry.record = registry::load_shared(&entry.paths).context("share was removed concurrently")?;
        if entry.record.ending {
            bail!("share deletion is pending; retry `tunnel unshare {}`", terminal_text(&entry.record.tunnel_id));
        }
        if entry.ended() {
            eprintln!("tunnel: shared tunnel {} is gone", terminal_text(&entry.record.tunnel_id));
            return Ok(3);
        }
        let Some(info) = api.tunnel(&entry.record.tunnel_id).await?.filter(|i| !i.expired) else {
            eprintln!("tunnel: shared tunnel {} is gone (deleted or expired)", terminal_text(&entry.record.tunnel_id));
            return Ok(3);
        };
        let mut shared = entry.record;
        // Validate ownership and the saved token before changing anything on the server.
        let state = Persisted::load(&entry.paths.state_file);
        if entry.legacy && registry::persisted_share_token(&shared, state.clone()).is_none() {
            bail!("the root daemon no longer serves share {}", terminal_text(&shared.tunnel_id));
        }
        let token = registry::persisted_share_token(&shared, state)
            .or_else(|| shared.token.clone())
            .context("share has no saved tunnel token")?;
        crate::paths::validate_tunnel_token(&token)?;
        let mode = if let Some(wanted) = wanted {
            api.set_access(&shared.tunnel_id, &wanted).await?;
            wanted["mode"].as_str().unwrap_or("link").to_string()
        } else {
            info.access.mode
        };
        if let Some(name) = name {
            api.rename_tunnel(&shared.tunnel_id, &name).await?;
            shared.name = Some(name);
        } else {
            shared.name = info.name;
        }
        let plan = Plan {
            ports,
            token,
            server: shared.server.clone(),
            target,
            tunnel_id: shared.tunnel_id.clone(),
            mode,
            expires_at: info.expires_at,
            link_ttl_s,
            limited: info.traffic_limited,
            name: shared.name.clone(),
        };
        if let Some(reservation) = &reservation {
            reservation.resume().await?;
        }
        let result = expose_and_show(&entry.paths, &api, plan, &out, None, report, reservation.as_ref()).await;
        if let Some(state) = Persisted::load(&entry.paths.state_file) {
            shared.ports = state.ports;
            shared.target = state.target;
        }
        shared.expires_at = info.expires_at;
        registry::save_shared(&entry.paths, &shared).await?;
        return Ok(result?.err().unwrap_or(0));
    }
    // Prompt before installing signal handlers; Ctrl-C during a password prompt still exits normally.
    let wanted = access.to_json()?;
    let signals = foreground.as_ref().map(|_| Signals::install()).transpose()?;
    registry::prune(&root).await?;
    let kind = match &foreground {
        Some(Foreground { duration_s: Some(_) }) => Kind::For,
        Some(_) => Kind::Foreground,
        None => Kind::Background,
    };
    let lifetime = foreground.as_ref().and_then(|f| f.duration_s).map(Ttl::Seconds).unwrap_or(ttl);
    let label = label.unwrap_or_else(|| format!("share-{}", auth::hostname()));
    let created = api.create_tunnel(&label, name.as_deref(), lifetime, &wanted).await?;
    let id = created.id.clone();
    let mut new_paths = None;
    let written = async {
        let _reservation =
            if kind == Kind::Background { crate::registry::Reservation::create(&id).await? } else { None };
        if id.len() != 10 || !registry::valid_id(&id) {
            bail!("invalid tunnel id from server: {}", terminal_text(&id));
        }
        crate::paths::validate_tunnel_token(&created.tunnel_token)?;
        let paths = registry::create_paths(&root, &id)?;
        new_paths = Some(paths.clone());
        let shared = Shared {
            tunnel_id: id.clone(),
            api: login.api.clone(),
            server: login.server.clone(),
            token: Some(created.tunnel_token.clone()),
            ports: ports.clone(),
            target: target.as_deref().map(crate::paths::parse_target).transpose()?,
            name: name.clone(),
            kind,
            created_at: crate::ice::unix_now() as i64,
            expires_at: created.expires_at,
            ending: false,
        };
        registry::save_shared(&paths, &shared).await?;
        Persisted {
            server: shared.server.clone(),
            token: created.tunnel_token.clone(),
            ports: ports.clone(),
            target: shared.target,
            tunnel_id: Some(id.clone()),
            ..Persisted::default()
        }
        .save(&paths.state_file)?;
        Ok(shared)
    }
    .await;
    let shared = match written {
        Ok(shared) => shared,
        Err(e) => {
            rollback(&api, &login, &id, new_paths.as_ref()).await;
            return Err(e);
        }
    };
    let paths = new_paths.context("missing share directory")?;
    let plan = Plan {
        ports,
        token: created.tunnel_token,
        server: login.server.clone(),
        target,
        tunnel_id: id.clone(),
        mode: wanted["mode"].as_str().unwrap_or("link").to_string(),
        expires_at: created.expires_at,
        link_ttl_s,
        limited: created.traffic_limited,
        name,
    };
    let end = End {
        created: Instant::now(),
        duration_s: foreground.as_ref().and_then(|f| f.duration_s).unwrap_or(u64::MAX),
        expires_at: created.expires_at,
    };
    let mut signals = signals;
    // Drop setup (and settle any child it started) before entering cleanup.
    let setup = tokio::select! {
        biased;
        _ = async { match &mut signals { Some(s) => s.recv().await, None => std::future::pending().await } } => {
            Setup::Interrupted
        },
        _ = tokio::time::sleep(end.remaining(crate::ice::unix_now())), if foreground.is_some() => Setup::Due,
        result = expose_and_show(&paths, &api, plan, &out, foreground.as_ref(), report, None) => Setup::Done(result),
    };
    let code = match setup {
        Setup::Interrupted | Setup::Due => {
            let deleted = lifecycle::unshare_tunnel(&paths, &shared, Ok(Some(login)), true).await;
            return Ok(match setup {
                Setup::Interrupted => 130,
                _ => i32::from(!deleted),
            });
        }
        Setup::Done(Ok(Ok(_))) => 0,
        Setup::Done(Ok(Err(code))) => code,
        Setup::Done(Err(e)) => {
            // Clean up even if start failed before a socket became available.
            lifecycle::unshare_tunnel(&paths, &shared, Ok(Some(login.clone())), true).await;
            return Err(e);
        }
    };
    let Some(signals) = signals else {
        if code != 0 {
            lifecycle::unshare_tunnel(&paths, &shared, Ok(Some(login)), true).await;
        }
        return Ok(code);
    };
    let mut ended = if code == tunnel_protocol::EXIT_REVOKED && end.is_due(crate::ice::unix_now()) {
        None
    } else if code == 0 {
        foreground::share_for(&paths, &shared, end, signals).await
    } else {
        Some(code)
    };
    if ended == Some(tunnel_protocol::EXIT_REVOKED)
        && tokio::time::timeout(Duration::from_secs(2), api.tunnel(&shared.tunnel_id))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .is_some_and(|info| info.expired)
    {
        ended = None;
    }
    let deleted = lifecycle::unshare_tunnel(&paths, &shared, Ok(Some(login)), out.json).await;
    Ok(ended.unwrap_or(if deleted { 0 } else { 1 }))
}

/// How the setup of a new share ended.
enum Setup {
    Done(anyhow::Result<Result<output::ShareOutput, i32>>),
    Interrupted,
    /// Its end came before the setup finished.
    Due,
}

async fn rollback(api: &Api<'_>, login: &Login, id: &str, paths: Option<&Paths>) {
    if let Some(paths) = paths {
        let shared = registry::load_shared(paths).unwrap_or_else(|| Shared {
            tunnel_id: id.into(),
            api: login.api.clone(),
            ..Shared::default()
        });
        lifecycle::unshare_tunnel(paths, &shared, Ok(Some(login.clone())), true).await;
        return;
    }
    if let Err(e) = api.delete_tunnel(id).await {
        eprintln!("tunnel: could not delete tunnel {}: {}", terminal_text(id), terminal_text(&format!("{e:#}")));
    }
}

/// The 1.0 root record stays in place until explicitly unshared. Root commands
/// refuse it: only share commands reserve a share and keep its record in step.
pub(crate) async fn guard_legacy(root: &Paths, token: Option<&str>) -> anyhow::Result<()> {
    let Some(shared) = registry::load_shared(root) else { return Ok(()) };
    let state = Persisted::load(&root.state_file);
    let ours = registry::persisted_share_token(&shared, state.clone());
    let running = if let Ok(stream) = tokio::net::UnixStream::connect(&root.socket).await {
        matches!(crate::ipc::call(stream, &Request::Status, Duration::from_secs(2)).await,
            Ok(Some(Response::Status { status })) if status.tunnel_id.as_deref() == Some(&shared.tunnel_id)
                || (status.tunnel_id.is_none() && ours.is_some()))
    } else {
        false
    };
    // A stopped daemon counts too: its saved state is all that can restart the share.
    if running || ours.is_some() || token.is_some_and(|t| shared.token.as_deref() == Some(t)) {
        let id = terminal_text(&shared.tunnel_id);
        bail!(
            "the root daemon belongs to share {id} ({}), made by tunnel 1.0; change its ports with `tunnel share <PORT> --to {id}` and `tunnel unshare {id} <PORT>`, or run `tunnel unshare {id}` first",
            terminal_text(shared.name.as_deref().unwrap_or("unnamed")),
        );
    }
    Ok(())
}

/// Resolve the daemon paths for `tunnel ice [--share <target>]`, returning an
/// already-validated IPC stream when a live legacy root daemon is targeted so
/// validation and retrieval share one connection.
pub(crate) async fn ice_target(
    root: Paths,
    target: Option<&str>,
) -> anyhow::Result<(Paths, Option<tokio::net::UnixStream>)> {
    if let Some(target) = target {
        let entry = registry::resolve(&root, Some(target)).await?;
        let root_share = entry.legacy || !entry.paths.is_folder_of(&entry.record.tunnel_id);
        if root_share {
            let state = Persisted::load(&entry.paths.state_file);
            let owns_state = state.as_ref().is_some_and(|s| entry.record.owns(s));
            let other_share =
                registry::load_shared(&entry.paths).is_some_and(|s| s.tunnel_id != entry.record.tunnel_id);
            if let Ok(mut stream) = tokio::net::UnixStream::connect(&entry.paths.socket).await {
                let matches = matches!(
                    crate::ipc::call_on(&mut stream, &Request::Status, Duration::from_secs(2)).await,
                    Ok(Some(Response::Status { status }))
                        if status.tunnel_id.as_deref() == Some(entry.record.tunnel_id.as_str())
                            || (status.tunnel_id.is_none() && owns_state)
                );
                if !matches {
                    bail!("the root daemon no longer serves share {}", terminal_text(&entry.record.tunnel_id));
                }
                return Ok((entry.paths, Some(stream)));
            } else if other_share || (state.is_some() && !owns_state) {
                bail!("the root daemon no longer serves share {}", terminal_text(&entry.record.tunnel_id));
            }
        }
        return Ok((entry.paths, None));
    }
    if root.state_file.exists() || tokio::net::UnixStream::connect(&root.socket).await.is_ok() {
        let legacy = registry::load_shared(&root).is_some_and(|shared| {
            registry::persisted_share_token(&shared, Persisted::load(&root.state_file)).is_some()
        });
        return Ok((if legacy { root.for_share() } else { root }, None));
    }
    if !registry::entries(&root)?.iter().any(|entry| !entry.ended()) {
        bail!("the tunnel daemon is not running; run `tunnel expose <PORT>` first");
    }
    Ok((registry::resolve(&root, None).await?.paths, None))
}

#[cfg(test)]
pub(crate) async fn ice_paths(root: Paths, target: Option<&str>) -> anyhow::Result<Paths> {
    Ok(ice_target(root, target).await?.0)
}
