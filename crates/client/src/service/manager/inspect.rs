use super::super::{
    locations::{Context, Platform},
    render,
    runner::Runner,
};
use serde_json::{Value, json};

pub(crate) fn summary(c: &Context, r: &mut dyn Runner) -> anyhow::Result<Value> {
    let installed = c.definition()?.is_some();
    let (running, linger) = match (installed, c.platform) {
        (true, Platform::Linux) => (super::linux::active(r).ok(), super::linux::linger(c, r)),
        (true, Platform::Mac) => {
            let domain = super::launchd::job_domain(c, r, "com.flycockpit.tunnel")?;
            (Some(super::launchd::running(r, &format!("{domain}/com.flycockpit.tunnel"))?), None)
        }
        _ => (Some(false), None),
    };
    Ok(json!({"installed":installed,"running":running,"linger":linger}))
}
pub(crate) fn brew_summary(c: &Context, r: &mut dyn Runner) -> anyhow::Result<Value> {
    let (running, linger) = match c.platform {
        Platform::Linux => (
            r.run("systemctl", &["--user", "is-active", "homebrew.tunnel.service"])
                .ok()
                .map(|o| o.success() && o.stdout.trim() == "active"),
            super::linux::linger(c, r),
        ),
        Platform::Mac => (
            super::launchd::job_domain(c, r, "homebrew.mxcl.tunnel")
                .ok()
                .and_then(|domain| super::launchd::running(r, &format!("{domain}/homebrew.mxcl.tunnel")).ok()),
            None,
        ),
    };
    Ok(json!({"installed":true,"running":running,"linger":linger}))
}
pub(crate) async fn status(c: &Context, r: &mut dyn Runner, json_output: bool) -> anyhow::Result<()> {
    let definition = c.definition()?;
    let mut value = summary(c, r)?;
    let enabled = match c.platform {
        Platform::Linux if definition.is_some() => Some(super::linux::enabled(r)?),
        Platform::Mac if definition.is_some() => Some(super::launchd::enabled(c, r)?),
        _ => Some(false),
    };
    let binary = definition.as_deref().and_then(render::binary);
    let binary_version = binary
        .as_ref()
        .and_then(|p| p.to_str())
        .and_then(|p| r.run(p, &["--version"]).ok())
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_owned());
    let supervisor = crate::paths::Paths::resolve().ok();
    let supervisor = match supervisor {
        Some(root) => super::super::supervisor::control::status(&root).await,
        None => None,
    };
    value["enabled"] = json!(enabled);
    value["active"] = value["running"].clone();
    value["binary"] = json!(binary);
    value["binary_exists"] = json!(binary.as_ref().is_some_and(|p| p.is_file()));
    value["binary_version"] = json!(binary_version);
    value["this_version"] = json!(env!("CARGO_PKG_VERSION"));
    value["binary_matches_this_version"] =
        json!(binary_version.as_deref().map(|s| s == concat!("tunnel ", env!("CARGO_PKG_VERSION"))));
    value["supervisor_matches_this_version"] =
        json!(supervisor.as_ref().map(|s| s.version == env!("CARGO_PKG_VERSION")));
    value["supervisor"] = json!(supervisor);
    value["homebrew_service"] = json!(super::brew_present(c, r)?);
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        for name in [
            "installed",
            "enabled",
            "active",
            "linger",
            "binary_exists",
            "binary_version",
            "this_version",
            "supervisor_matches_this_version",
            "homebrew_service",
        ] {
            println!("{name}: {}", crate::paths::terminal_text(&value[name].to_string()));
        }
        if definition.is_some() && c.platform == Platform::Linux {
            super::linux::warn_linger(c, value["linger"].as_bool());
        }
    }
    Ok(())
}
