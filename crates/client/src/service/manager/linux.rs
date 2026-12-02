use super::super::{
    locations::Context,
    runner::{Runner, require},
};
use anyhow::{Context as _, bail};
const UNIT: &str = "tunnel.service";
pub(super) fn probe(r: &mut dyn Runner) -> anyhow::Result<()> {
    require(r, "systemctl", &["--user", "show", "--property=Version"]).map(|_| ()).context(
        "systemd user manager is unreachable (no user bus, for example after `su`); nothing was written. Log in directly as your user, or enable lingering from an administrator session, then retry `tunnel service install`")
}
#[derive(Debug, PartialEq, Eq)]
enum State {
    Active,
    Activating,
    Deactivating,
    Stopped,
}
fn state(r: &mut dyn Runner) -> anyhow::Result<State> {
    let o = r.run("systemctl", &["--user", "is-active", UNIT])?;
    match (o.code, o.stdout.trim()) {
        (Some(0 | 3 | 4), "active" | "reloading") => Ok(State::Active),
        (Some(0 | 3 | 4), "activating") => Ok(State::Activating),
        (Some(0 | 3 | 4), "deactivating") => Ok(State::Deactivating),
        (Some(0 | 3 | 4), "inactive" | "failed" | "unknown") => Ok(State::Stopped),
        _ => bail!(
            "cannot determine service state: {} {}",
            crate::paths::terminal_text(&o.stdout),
            crate::paths::terminal_text(&o.stderr)
        ),
    }
}
pub(super) fn active(r: &mut dyn Runner) -> anyhow::Result<bool> {
    Ok(matches!(state(r)?, State::Active | State::Activating))
}
pub(super) fn enabled(r: &mut dyn Runner) -> anyhow::Result<bool> {
    Ok(r.run("systemctl", &["--user", "is-enabled", UNIT])?.success())
}
pub(crate) fn linger(c: &Context, r: &mut dyn Runner) -> Option<bool> {
    let o = r.run("loginctl", &["show-user", &c.uid.to_string(), "-p", "Linger"]).ok()?;
    if !o.success() {
        return None;
    }
    match o.stdout.trim() {
        "Linger=yes" => Some(true),
        "Linger=no" => Some(false),
        _ => None,
    }
}
pub(super) fn warn_linger(c: &Context, state: Option<bool>) {
    if state != Some(true) {
        eprintln!("tunnel: lingering is off or unavailable: shares stop at logout and do not start at boot.");
        eprintln!("sudo loginctl enable-linger {}", c.user);
    }
}
pub(super) fn install(c: &Context, r: &mut dyn Runner, text: &str) -> anyhow::Result<()> {
    probe(r)?;
    // Query the already running manager, whose environment may predate this
    // shell's XDG_CONFIG_HOME. A unit cannot set its own discovery path.
    let paths = require(r, "systemctl", &["--user", "show", "--property=UnitPath"])?;
    c.check_unit_search(&paths.stdout)?;
    let was_active = active(r)?;
    let mut steps = Vec::new();
    let result = (|| {
        c.publish(text)?;
        steps.push("unit written");
        require(r, "systemctl", &["--user", "daemon-reload"])?;
        steps.push("daemon-reload");
        require(r, "systemctl", &["--user", "enable", UNIT])?;
        steps.push("enabled");
        // A previous start limit must not prevent a repaired installation starting.
        let _ = r.run("systemctl", &["--user", "reset-failed", UNIT]);
        require(r, "systemctl", &["--user", if was_active { "restart" } else { "start" }, UNIT])?;
        steps.push("start requested");
        let mut confirmed = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        for _ in 0..10 {
            if std::time::Instant::now() >= deadline {
                break;
            }
            if enabled(r)? && state(r)? == State::Active {
                confirmed = true;
                break;
            }
            r.pause();
        }
        anyhow::ensure!(confirmed, "service did not become enabled and active");
        steps.push("enabled and active confirmed");
        Ok::<_, anyhow::Error>(())
    })();
    result.with_context(|| {
        format!(
            "service installation incomplete; finished: {}",
            if steps.is_empty() { "none".into() } else { steps.join(", ") }
        )
    })?;
    let mut state = linger(c, r);
    if state != Some(true) {
        let _ = r.run("loginctl", &["--no-ask-password", "enable-linger", &c.user]);
        state = linger(c, r);
    }
    warn_linger(c, state);
    println!("Tunnel user service installed and running.");
    Ok(())
}
pub(super) fn uninstall(c: &Context, r: &mut dyn Runner) -> anyhow::Result<()> {
    probe(r)?;
    require(r, "systemctl", &["--user", "stop", UNIT]).context("uninstall stopped before disable; unit kept")?;
    require(r, "systemctl", &["--user", "disable", UNIT]).context("service stopped; disable failed; unit kept")?;
    let mut stopped = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    for _ in 0..10 {
        if std::time::Instant::now() >= deadline {
            break;
        }
        if state(r)? == State::Stopped {
            stopped = true;
            break;
        }
        r.pause();
    }
    anyhow::ensure!(stopped, "service is still active; unit kept");
    c.definition()?;
    let _ = r.run("systemctl", &["--user", "reset-failed", UNIT]);
    c.remove_definition()?;
    require(r, "systemctl", &["--user", "daemon-reload"])
        .context("service stopped and unit removed; daemon-reload failed")?;
    Ok(())
}
