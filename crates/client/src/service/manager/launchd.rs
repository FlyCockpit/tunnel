use super::super::{
    locations::{Context, Installation},
    runner::{Runner, require},
};
use anyhow::{Context as _, bail};
const LABEL: &str = "com.flycockpit.tunnel";
/// Reachability is per domain. A newly available GUI session says nothing
/// about jobs that were bootstrapped earlier in the user domain.
fn domains(c: &Context, r: &mut dyn Runner) -> anyhow::Result<Vec<String>> {
    let mut domains = Vec::new();
    for prefix in ["gui", "user"] {
        let domain = format!("{prefix}/{}", c.uid);
        if domain_exists(r, &domain)? {
            domains.push(domain);
        }
    }
    anyhow::ensure!(
        !domains.is_empty(),
        "launchd has no reachable gui/{} or user/{} domain; log in as this user and retry; nothing was written",
        c.uid,
        c.uid
    );
    Ok(domains)
}
fn domain_exists(r: &mut dyn Runner, domain: &str) -> anyhow::Result<bool> {
    let output = r
        .run("launchctl", &["print", domain])
        .with_context(|| format!("launchd could not inspect domain {domain}; nothing was written or deleted"))?;
    if output.success() {
        return Ok(true);
    }
    if matches!(output.code, Some(113 | 125))
        && (output.stderr.contains("Could not find domain") || output.stderr.contains("Domain does not support"))
    {
        return Ok(false);
    }
    bail!(
        "launchd could not inspect domain {domain} (exit {:?}): {}; nothing was written or deleted",
        output.code,
        crate::paths::terminal_text(&output.stderr)
    )
}
fn jobs(c: &Context, r: &mut dyn Runner, label: &str) -> anyhow::Result<(String, Vec<String>)> {
    let domains = domains(c, r)?;
    let preferred = domains[0].clone();
    let mut jobs = Vec::new();
    for domain in domains {
        if loaded(r, &format!("{domain}/{label}"))? {
            jobs.push(domain);
        }
    }
    Ok((preferred, jobs))
}
pub(super) fn job_domain(c: &Context, r: &mut dyn Runner, label: &str) -> anyhow::Result<String> {
    let (preferred, jobs) = jobs(c, r, label)?;
    Ok(jobs.into_iter().next().unwrap_or(preferred))
}
pub(super) fn loaded(r: &mut dyn Runner, agent: &str) -> anyhow::Result<bool> {
    let output = r.run("launchctl", &["print", agent])?;
    match output.code {
        Some(0) if output.stdout.lines().any(|line| line.trim().starts_with("state = ")) => Ok(true),
        Some(113) => Ok(false),
        _ => {
            bail!("launchd cannot determine whether {agent} is loaded: {}", crate::paths::terminal_text(&output.stderr))
        }
    }
}
pub(super) fn running(r: &mut dyn Runner, agent: &str) -> anyhow::Result<bool> {
    let output = r.run("launchctl", &["print", agent])?;
    match output.code {
        Some(0) if output.stdout.lines().any(|line| line.trim().starts_with("state = ")) => {
            Ok(output.stdout.lines().any(|line| {
                line.trim() == "state = running"
                    || line.trim().strip_prefix("pid = ").and_then(|s| s.parse::<u32>().ok()).is_some_and(|pid| pid > 0)
            }))
        }
        Some(113) => Ok(false),
        _ => bail!("launchd cannot determine running state: {}", crate::paths::terminal_text(&output.stderr)),
    }
}
pub(super) fn enabled(c: &Context, r: &mut dyn Runner) -> anyhow::Result<bool> {
    let domain = job_domain(c, r, LABEL)?;
    let output = require(r, "launchctl", &["print-disabled", &domain])?;
    Ok(!output.stdout.lines().any(|line| line.contains("\"com.flycockpit.tunnel\"") && line.contains("=> true")))
}
fn unload(r: &mut dyn Runner, agent: &str) -> anyhow::Result<()> {
    if !loaded(r, agent)? {
        return Ok(());
    }
    let stop = r.run("launchctl", &["bootout", agent]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    for _ in 0..20 {
        if std::time::Instant::now() >= deadline {
            break;
        }
        if !loaded(r, agent)? {
            return Ok(());
        }
        r.pause();
    }
    let stop = stop?;
    anyhow::ensure!(
        matches!(stop.code, Some(0 | 36)),
        "launchd bootout failed: {}",
        crate::paths::terminal_text(&stop.stderr)
    );
    bail!("launchd service is still loaded; definition kept")
}
fn bootstrap(c: &Context, r: &mut dyn Runner, domain: &str) -> anyhow::Result<()> {
    let agent = format!("{domain}/{LABEL}");
    let mut last = None;
    for _ in 0..5 {
        match c.bootstrap(r, domain, Installation::Tunnel) {
            Ok(_) => return Ok(()),
            Err(e) => last = Some(e),
        }
        if loaded(r, &agent)? {
            return Ok(());
        }
        r.pause();
    }
    Err(last.context("bootstrap was not attempted")?)
}
pub(super) fn install(c: &Context, r: &mut dyn Runner, text: &str) -> anyhow::Result<()> {
    let (domain, jobs) = jobs(c, r, LABEL)?;
    let agent = format!("{domain}/{LABEL}");
    // Domain and all render inputs were checked before creating anything.
    c.publish(text)?;
    for domain in jobs {
        unload(r, &format!("{domain}/{LABEL}")).context("plist written; bootout/unload incomplete")?;
    }
    require(r, "launchctl", &["enable", &agent]).context("plist written and unloaded; enable incomplete")?;
    bootstrap(c, r, &domain).context("plist written and unloaded; bootstrap incomplete")?;
    require(r, "launchctl", &["kickstart", &agent]).context("plist written and bootstrapped; kickstart incomplete")?;
    let mut confirmed = false;
    for _ in 0..10 {
        if running(r, &agent)? {
            confirmed = true;
            break;
        }
        r.pause();
    }
    anyhow::ensure!(confirmed, "kickstart completed but launchd service is not running");
    println!("Tunnel user service installed; starts when you log in.");
    Ok(())
}
pub(super) fn uninstall(c: &Context, r: &mut dyn Runner) -> anyhow::Result<()> {
    let (_, jobs) = jobs(c, r, LABEL)?;
    for domain in jobs {
        unload(r, &format!("{domain}/{LABEL}"))?;
    }
    c.remove_definition()?;
    Ok(())
}
pub(super) fn start(c: &Context, r: &mut dyn Runner) -> anyhow::Result<()> {
    start_existing(c, r, Installation::Tunnel)
}
pub(super) fn start_existing(c: &Context, r: &mut dyn Runner, service: Installation) -> anyhow::Result<()> {
    let label = service.label();
    let domain = job_domain(c, r, label)?;
    let agent = format!("{domain}/{label}");
    if !loaded(r, &agent)? {
        let result = c.bootstrap(r, &domain, service);
        if result.is_err() && !loaded(r, &agent)? {
            result?;
        }
    }
    // Without -k, a running service retains its children and visitor streams.
    require(r, "launchctl", &["kickstart", &agent])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::runner::Output;
    #[test]
    fn service_launchd_domain_probe_requires_known_missing_domain_result() {
        struct Reply(Option<i32>, &'static str);
        impl Runner for Reply {
            fn run(&mut self, _: &str, _: &[&str]) -> anyhow::Result<Output> {
                Ok(Output { code: self.0, stdout: String::new(), stderr: self.1.into() })
            }
        }
        for (code, stderr, expected) in [
            (Some(0), "", Some(true)),
            (Some(113), "Could not find domain for", Some(false)),
            (Some(125), "Domain does not support specified action", Some(false)),
            (Some(113), "", None),
            (Some(125), "operation denied", None),
            (Some(1), "Could not find domain", None),
            (None, "Could not find domain", None),
        ] {
            assert_eq!(domain_exists(&mut Reply(code, stderr), "user/1000").ok(), expected);
        }
    }
    #[test]
    fn service_launchd_inspection_requires_valid_output_and_exit_status() {
        struct Reply(i32, &'static str);
        impl Runner for Reply {
            fn run(&mut self, _: &str, _: &[&str]) -> anyhow::Result<Output> {
                Ok(Output { code: Some(self.0), stdout: self.1.into(), stderr: String::new() })
            }
        }
        for (code, text, expected) in [
            (0, "state = running\npid = 42", Some(true)),
            (0, "state = waiting", Some(false)),
            (0, "state = waiting\npid = 0", Some(false)),
            (113, "", Some(false)),
            (1, "state = running", None),
            (0, "", None),
        ] {
            assert_eq!(running(&mut Reply(code, text), "test/agent").ok(), expected);
        }
    }
}
