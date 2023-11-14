use crate::ipc::{Answer, Report, Request, Response, Status, host_for};
use crate::login::Api;
use crate::paths::{Paths, terminal_text};
use anyhow::bail;
use serde::Serialize;
use std::io::Write;
use std::time::{Duration, Instant};
/// Output controls and lifetime choice shared by creation and link commands.
pub struct Output {
    pub json: bool,
}
pub struct Foreground {
    pub duration_s: Option<u64>,
}
/// Access links last one hour unless `--link-ttl` says otherwise, capped by
/// the tunnel's remaining life.
pub const LINK_TTL_S: u64 = 3600;
/// The server's shortest access-link lifetime.
pub const MIN_LINK_TTL_S: u64 = 30;
pub const NEVER_EXPIRES: i64 = 253_402_300_799;

const CONNECT_WAIT: Duration = Duration::from_secs(15);
/// What `share` printed, also its `--json` output.
#[derive(Serialize)]
pub(super) struct ShareOutput {
    pub(super) tunnel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) open_url: Option<String>,
    /// Display name (`--name`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) name: Option<String>,
    pub(super) mode: String,
    pub(super) expires_at: i64,
    /// Present (true) when the tunnel never expires (`expires_at` is then 9999-12-31).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) never_expires: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) username: Option<String>,
    /// Present (true) when the account reached its monthly traffic cap:
    /// visitors see "Traffic limit reached".
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) traffic_limited: bool,
    pub(super) links: Vec<LinkOutput>,
}

/// One port's URL: an access link in link mode, else the preview URL.
#[derive(Serialize)]
pub(super) struct LinkOutput {
    pub(super) port: u16,
    pub(super) url: String,
    pub(super) connected: bool,
    /// Access link id (link mode), for `tunnel unlink`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) single_use: Option<bool>,
    /// Password mode: the page where a person signs in (`url` alone answers
    /// non-browser clients with a 401).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) login_url: Option<String>,
}

/// What `share` exposes and prints.
pub(super) struct Plan {
    pub(super) ports: Vec<u16>,
    pub(super) token: String,
    pub(super) server: String,
    pub(super) target: Option<String>,
    pub(super) tunnel_id: String,
    pub(super) mode: String,
    pub(super) expires_at: i64,
    /// How long each minted access link should work (`--link-ttl`).
    pub(super) link_ttl_s: u64,
    /// The account reached its monthly traffic cap.
    pub(super) limited: bool,
    /// Display name, if any.
    pub(super) name: Option<String>,
}

/// Expose the ports, mint links, print. `Ok(Err(code))`: the tunnel is gone (already reported).
#[allow(clippy::too_many_arguments)]
pub(super) async fn expose_and_show(
    paths: &Paths,
    api: &Api<'_>,
    plan: Plan,
    out: &Output,
    foreground: Option<&Foreground>,
    report: Report,
    reservation: Option<&crate::registry::Reservation>,
) -> anyhow::Result<Result<ShareOutput, i32>> {
    let Plan { ports, token, server, target, tunnel_id, mode, expires_at, link_ttl_s, limited, name } = plan;
    if limited {
        eprintln!(
            "tunnel: warning: this account reached its monthly traffic limit; visitors see \"Traffic limit reached\" \
             until an admin raises the limit or the month ends"
        );
    }
    let req = Request::Expose { ports: ports.clone(), token: Some(token), server: Some(server), target };
    if reservation.is_none()
        && super::registry::load_shared(paths).is_some_and(|s| s.kind == super::registry::Kind::Background)
    {
        // A short timeout always leaves the existing detached fallback available.
        let root = Paths::resolve()?;
        let _ = crate::service::request_start(&root, &tunnel_id).await;
    }
    let status = match crate::ipc::ask_reserved(paths, req, true, report, reservation).await? {
        Answer::Response(Response::Status { status }) => status,
        Answer::Response(_) => bail!("unexpected daemon response"),
        Answer::Exit(code) => return Ok(Err(code)),
        Answer::Stopped => bail!("the daemon did not start"),
    };
    let status = match wait_connected(paths, status, &ports, report, reservation).await {
        Ok(status) => status,
        Err(code) => return Ok(Err(code)),
    };
    require_shared_tunnel(&status, &tunnel_id)?;

    let username = match mode.as_str() {
        "password" => api.tunnel(&tunnel_id).await?.and_then(|i| i.access.username),
        _ => None,
    };
    let mut links = Vec::with_capacity(ports.len());
    for &port in &ports {
        let connected = status.ports.iter().any(|p| p.port == port && p.connected);
        links.push(if mode == "link" {
            let ttl_s = link_ttl(link_ttl_s, expires_at, crate::ice::unix_now())?;
            let link = api.access_link(&tunnel_id, port, ttl_s, true, None).await?;
            LinkOutput {
                port,
                url: link.url,
                connected,
                id: Some(link.id),
                expires_at: Some(link.expires_at),
                single_use: Some(true),
                login_url: None,
            }
        } else {
            let host = port_host(&status, port);
            let login_url = (mode == "password").then(|| crate::ipc::login_url(&host)).flatten();
            LinkOutput {
                port,
                url: format!("https://{host}/"),
                connected,
                id: None,
                expires_at: None,
                single_use: None,
                login_url,
            }
        });
    }
    let never_expires = expires_at == NEVER_EXPIRES;
    let shown = ShareOutput {
        open_url: api.owner_url(&tunnel_id).await,
        tunnel: tunnel_id,
        name,
        mode,
        expires_at,
        never_expires,
        username,
        traffic_limited: limited,
        links,
    };
    print_share(&shown, out, foreground)?;
    Ok(Ok(shown))
}

pub(super) fn print_share(shared: &ShareOutput, out: &Output, foreground: Option<&Foreground>) -> anyhow::Result<()> {
    if out.json {
        println!("{}", serde_json::to_string(shared)?);
        std::io::stdout().flush()?;
        return Ok(());
    }
    for line in share_lines(shared, foreground, crate::ice::unix_now()) {
        println!("{line}");
    }
    std::io::stdout().flush()?;
    Ok(())
}

/// The plain-text lines of a share. The tunnel's own lifetime and each link's
/// lifetime are stated separately, so `--ttl 8h` is never mistaken for the
/// hour a single-use link works.
pub(super) fn share_lines(shared: &ShareOutput, foreground: Option<&Foreground>, now: u64) -> Vec<String> {
    const PENDING: &str = "  (not connected yet; check `tunnel status`)";
    let mut lines = Vec::new();
    if let Some(name) = &shared.name {
        lines.push(terminal_text(name));
    }
    lines.push(format!("Share: {}", terminal_text(&shared.tunnel)));
    if let Some(url) = &shared.open_url {
        lines.push(format!("Open it signed in: {}", terminal_text(url)));
    }
    for l in &shared.links {
        let note = if l.connected { "" } else { PENDING };
        let url = terminal_text(&l.url);
        match shared.mode.as_str() {
            "public" => lines.push(format!("{}  {url}  (public){note}", l.port)),
            "password" => {
                lines.push(format!(
                    "{}  {url}  (username {}, password as set){note}",
                    l.port,
                    terminal_text(shared.username.as_deref().unwrap_or("?"))
                ));
                if let Some(login) = &l.login_url {
                    lines.push(format!("      sign in: {}", terminal_text(login)));
                }
            }
            _ => {
                let ttl_s = l.expires_at.map_or(0, |e| (e - now as i64).max(0) as u64);
                lines.push(format!("{}  {url}  (works once, within {} min){note}", l.port, link_minutes(ttl_s)));
            }
        }
    }
    if shared.mode == "link" {
        lines.push(format!("More links: tunnel link {}", terminal_text(&shared.tunnel)));
    }
    lines.push(tunnel_lifetime_line(shared, foreground, now));
    lines.push(format!("Stop sharing: tunnel unshare {}", terminal_text(&shared.tunnel)));
    lines
}

/// How long the tunnel itself lives. `--for` and `--until-exit` already said it,
/// but `--until-exit` still ends when `--ttl` runs out, so that expiry is named.
fn tunnel_lifetime_line(shared: &ShareOutput, foreground: Option<&Foreground>, now: u64) -> String {
    match foreground {
        Some(Foreground { duration_s: Some(s) }) => {
            format!("Sharing for {}; Ctrl-C stops sharing sooner.", human_duration(*s))
        }
        Some(_) if shared.never_expires => "Sharing until this command exits; Ctrl-C stops sharing.".to_string(),
        Some(_) => format!(
            "Sharing until this command exits (tunnel expires in {}); Ctrl-C stops sharing.",
            human_duration(round_duration(remaining_lifetime(shared, now)))
        ),
        None if shared.never_expires => "This tunnel never expires.".to_string(),
        None => {
            format!("Tunnel expires in {}.", human_duration(round_duration(remaining_lifetime(shared, now))))
        }
    }
}

/// How long the tunnel has left at `now`.
fn remaining_lifetime(shared: &ShareOutput, now: u64) -> u64 {
    (shared.expires_at - now as i64).max(0) as u64
}

/// Round to the nearest minute (keeping seconds under a minute), so a tunnel
/// created with `--ttl 8h` still reads `8h` a few seconds later instead of
/// `7h59m58s`.
fn round_duration(s: u64) -> u64 {
    if s < 60 { s } else { (s + 30) / 60 * 60 }
}

/// `--link-ttl`: a duration like `tunnel link --ttl` takes, at least the
/// server's minimum.
pub fn parse_link_ttl(s: &str) -> Result<u64, String> {
    let ttl = crate::login::parse_duration(s)?;
    if ttl < MIN_LINK_TTL_S {
        return Err(format!("access links need at least {MIN_LINK_TTL_S} seconds"));
    }
    Ok(ttl)
}

/// `30m`, `1h`, `1h30m`, `2d`.
pub(super) fn human_duration(s: u64) -> String {
    let (d, h, m, sec) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60, s % 60);
    let mut out = String::new();
    for (n, unit) in [(d, "d"), (h, "h"), (m, "m"), (sec, "s")] {
        if n > 0 {
            out.push_str(&format!("{n}{unit}"));
        }
    }
    if out.is_empty() { "0s".to_string() } else { out }
}

pub(super) fn require_shared_tunnel(status: &Status, tunnel_id: &str) -> anyhow::Result<()> {
    // A new target has no id until Welcome; links can be printed while it connects.
    if status.tunnel_id.as_deref().is_some_and(|id| id != tunnel_id) {
        bail!("the daemon is not serving shared tunnel {}; run `tunnel share <PORT>` first", terminal_text(tunnel_id));
    }
    Ok(())
}

/// Leave a little time for the API request to reach the server.
pub(super) fn link_ttl(requested: u64, expires_at: i64, now: u64) -> anyhow::Result<u64> {
    let remaining = (expires_at.max(0) as u64).saturating_sub(now).saturating_sub(5);
    let ttl = requested.min(remaining);
    if ttl < MIN_LINK_TTL_S {
        bail!("access links need at least {MIN_LINK_TTL_S} seconds before the tunnel expires (plus a 5 second margin)");
    }
    Ok(ttl)
}

pub(super) fn link_minutes(ttl_s: u64) -> String {
    if ttl_s.is_multiple_of(60) { (ttl_s / 60).to_string() } else { format!("{:.1}", ttl_s as f64 / 60.0) }
}

pub(super) fn port_host(status: &Status, port: u16) -> String {
    status
        .ports
        .iter()
        .find(|p| p.port == port)
        .and_then(|p| p.host.clone())
        .or_else(|| status.host_template.as_deref().map(|t| host_for(t, port)))
        .unwrap_or_else(|| format!("{port}-?"))
}

/// Poll the daemon until `ports` are connected (or give up after a while).
/// `Err(code)`: the tunnel went away meanwhile (reported per `report`).
pub(super) async fn wait_connected(
    paths: &Paths,
    mut status: Status,
    ports: &[u16],
    report: Report,
    reservation: Option<&crate::registry::Reservation>,
) -> Result<Status, i32> {
    let deadline = Instant::now() + CONNECT_WAIT;
    let all = |s: &Status| ports.iter().all(|port| s.ports.iter().any(|p| p.port == *port && p.connected));
    while !all(&status) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(300)).await;
        match crate::ipc::ask_reserved(paths, Request::Status, false, report, reservation).await {
            Ok(Answer::Response(Response::Status { status: s })) => status = s,
            Ok(Answer::Exit(code)) => return Err(code),
            _ => break,
        }
    }
    Ok(status)
}
