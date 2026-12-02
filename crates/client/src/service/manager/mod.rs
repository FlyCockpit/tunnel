//! Service manager transactions. Every subprocess goes through Runner.
mod inspect;
mod launchd;
mod linux;
use super::{
    locations::{Context, Installation, Platform},
    runner::Runner,
};
use anyhow::bail;
pub(crate) use inspect::{brew_summary, status, summary};
pub(super) use linux::linger;

pub(crate) fn install(c: &Context, r: &mut dyn Runner, force: bool) -> anyhow::Result<()> {
    // Keep a SIGHUP from interrupting a partly completed install.
    let _hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let rendered = c.installation_text(force)?;
    if brew_present(c, r)? {
        bail!(
            "a Homebrew tunnel service is installed; use either `brew services` or `tunnel service install`, not both; nothing was written"
        );
    }
    match c.platform {
        Platform::Linux => linux::install(c, r, &rendered),
        Platform::Mac => launchd::install(c, r, &rendered),
    }
}
pub(crate) fn uninstall(c: &Context, r: &mut dyn Runner) -> anyhow::Result<()> {
    if c.definition()?.is_none() {
        println!("Tunnel service is not installed. Registry kept; `unshare --all` is separate.");
        return Ok(());
    }
    match c.platform {
        Platform::Linux => linux::uninstall(c, r)?,
        Platform::Mac => launchd::uninstall(c, r)?,
    }
    println!("Tunnel service removed. Linger settings left alone. Registry kept; `unshare --all` is separate.");
    Ok(())
}
pub(super) fn brew_present(c: &Context, r: &mut dyn Runner) -> anyhow::Result<bool> {
    if c.brew_present() {
        return Ok(true);
    }
    Ok(match c.platform {
        Platform::Linux => {
            r.run("systemctl", &["--user", "is-enabled", "homebrew.tunnel.service"]).is_ok_and(|o| o.success())
        }
        Platform::Mac => {
            [format!("gui/{}/homebrew.mxcl.tunnel", c.uid), format!("user/{}/homebrew.mxcl.tunnel", c.uid)]
                .iter()
                .any(|name| r.run("launchctl", &["print", name]).is_ok_and(|o| o.success()))
        }
    })
}
pub(crate) fn restart_after_login(c: &Context, r: &mut dyn Runner) -> anyhow::Result<()> {
    if c.definition()?.is_none() {
        if !c.brew_present() {
            return Ok(());
        }
        match c.platform {
            Platform::Linux => {
                linux::probe(r)?;
                let active = r.run("systemctl", &["--user", "is-active", "homebrew.tunnel.service"])?;
                if !active.success() || active.stdout.trim() != "active" {
                    super::runner::require(r, "systemctl", &["--user", "start", "homebrew.tunnel.service"])?;
                }
            }
            Platform::Mac => launchd::start_existing(c, r, Installation::Homebrew)?,
        }
        return Ok(());
    }
    match c.platform {
        Platform::Linux => {
            linux::probe(r)?;
            if !linux::active(r)? {
                super::runner::require(r, "systemctl", &["--user", "start", "tunnel.service"])?;
            }
        }
        Platform::Mac => launchd::start(c, r)?,
    }
    Ok(())
}
