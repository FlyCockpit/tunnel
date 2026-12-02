use super::output::{LinkOutput, ShareOutput, human_duration, link_minutes, link_ttl, require_shared_tunnel};
use super::output::{NEVER_EXPIRES, Output};
use super::registry::{Shared, persisted_share_token, resolve};
use crate::ipc::{Answer, Report, Request, Response, Status, ask};
use crate::login::{Api, Login};
use crate::paths::{Paths, terminal_text};
use crate::state::Persisted;
use anyhow::{Context, bail};
use serde_json::json;
pub(super) fn require_link_tunnel(status: &Status, shared: &Shared, paths: &Paths) -> anyhow::Result<()> {
    require_shared_tunnel(status, &shared.tunnel_id)?;
    // Before Welcome, the persisted target must still belong to this share.
    if status.tunnel_id.is_none() && persisted_share_token(shared, Persisted::load(&paths.state_file)).is_none() {
        bail!(
            "the daemon is not serving shared tunnel {}; run `tunnel share <PORT>` first",
            terminal_text(&shared.tunnel_id)
        );
    }
    Ok(())
}

pub async fn link(
    target: Option<String>,
    port: Option<u16>,
    reusable: bool,
    ttl_s: u64,
    label: Option<String>,
    out: Output,
) -> anyhow::Result<i32> {
    let login = Login::require()?;
    let root = Paths::resolve()?;
    let entry = resolve(&root, target.as_deref()).await?;
    let paths = entry.paths;
    let shared = entry.record;
    if shared.api != login.api {
        bail!("logged in to a different API; log in to the share's original API");
    }
    let report = if out.json { Report::Stderr } else { Report::Text };
    let status = if !paths.state_file.exists() && tokio::net::UnixStream::connect(&paths.socket).await.is_err() {
        Status::from_persisted(
            &Persisted {
                tunnel_id: Some(shared.tunnel_id.clone()),
                ports: shared.ports.clone(),
                target: shared.target,
                ..Default::default()
            },
            crate::ipc::ConnState::Stopped,
        )
    } else {
        match ask(&paths, Request::Status, false, report).await? {
            Answer::Response(Response::Status { status }) => status,
            Answer::Exit(code) => return Ok(code),
            _ => bail!("the tunnel daemon is not running; run `tunnel share <PORT>`"),
        }
    };
    require_link_tunnel(&status, &shared, &paths)?;
    let port = match port.or_else(|| status.ports.first().map(|p| p.port)) {
        Some(p) => p,
        None => bail!("no ports are shared"),
    };
    let api = Api::new(&login)?;
    let info = api
        .tunnel(&shared.tunnel_id)
        .await?
        .context("the shared tunnel no longer exists; run `tunnel share <PORT>`")?;
    let ttl_s = link_ttl(ttl_s, info.expires_at, crate::ice::unix_now())?;
    let link = api.access_link(&shared.tunnel_id, port, ttl_s, !reusable, label.as_deref()).await?;
    let connected = status.ports.iter().any(|p| p.port == port && p.connected);
    if out.json {
        let shown = ShareOutput {
            open_url: api.owner_url(&shared.tunnel_id).await,
            tunnel: shared.tunnel_id,
            name: info.name,
            mode: info.access.mode,
            expires_at: info.expires_at,
            never_expires: info.expires_at == NEVER_EXPIRES,
            username: None,
            traffic_limited: info.traffic_limited,
            links: vec![LinkOutput {
                port,
                url: link.url,
                connected,
                id: Some(link.id),
                expires_at: Some(link.expires_at),
                single_use: Some(!reusable),
                login_url: None,
            }],
        };
        println!("{}", serde_json::to_string(&shown)?);
        return Ok(0);
    }
    let uses = if reusable { "any number of times" } else { "once" };
    let note = if connected { "" } else { "  (not connected yet; check `tunnel status`)" };
    println!("{}  (works {uses}, for {} min){note}", terminal_text(&link.url), link_minutes(ttl_s));
    Ok(0)
}

/// `tunnel links`: the shared tunnel's access links (their URLs are not stored).
pub async fn links(target: Option<String>, json: bool) -> anyhow::Result<i32> {
    let login = Login::require()?;
    let root = Paths::resolve()?;
    let entry = resolve(&root, target.as_deref()).await?;
    let shared = entry.record;
    if shared.api != login.api {
        bail!("logged in to a different API; log in to the share's original API");
    }
    let api = Api::new(&login)?;
    let links = api
        .access_links(&shared.tunnel_id)
        .await?
        .context("the shared tunnel no longer exists; run `tunnel share <PORT>`")?;
    if json {
        println!("{}", serde_json::to_string(&json!({ "tunnel": shared.tunnel_id, "links": links }))?);
        return Ok(0);
    }
    if links.is_empty() {
        println!("No access links for tunnel {}.", terminal_text(&shared.tunnel_id));
        return Ok(0);
    }
    let now = crate::ice::unix_now() as i64;
    for l in &links {
        let state = if l.used_at.is_some() {
            "used".to_string()
        } else if l.expires_at <= now {
            "expired".to_string()
        } else {
            format!("expires in {}", human_duration((l.expires_at - now) as u64))
        };
        let uses = if l.single_use { "single-use" } else { "reusable" };
        let label = l.label.as_deref().map(|s| format!("  {}", terminal_text(s))).unwrap_or_default();
        println!("{}  {uses}, {state}{label}", terminal_text(&l.id));
    }
    println!("Revoke one (and end the visits it allowed): tunnel unlink <ID>");
    Ok(0)
}

/// `tunnel unlink <ID>`: revoke one of the shared tunnel's access links.
pub async fn unlink(id: &str, target: Option<String>) -> anyhow::Result<i32> {
    let login = Login::require()?;
    let root = Paths::resolve()?;
    let entries = match target {
        Some(t) => vec![resolve(&root, Some(&t)).await?],
        None => super::registry::entries(&root)?,
    };
    let api = Api::new(&login)?;
    for entry in entries.into_iter().filter(|e| e.record.api == login.api) {
        let links = api.access_links(&entry.record.tunnel_id).await?.unwrap_or_default();
        if links.iter().any(|l| l.id == id) {
            api.delete_access_link(id).await?;
            println!("revoked {} on share {}", terminal_text(id), terminal_text(&entry.record.tunnel_id));
            return Ok(0);
        }
    }
    bail!("no access link {} on this machine's shares; see `tunnel links <share>`", terminal_text(id));
}
