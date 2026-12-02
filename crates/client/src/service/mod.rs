//! Opt-in user service and durable background-share recovery.
use crate::storage::{self as files, diagnostics};
mod locations;
mod manager;
mod onboarding;
mod render;
mod runner;
mod supervisor;

pub(crate) use onboarding::after_login;
pub(crate) use supervisor::control::request_start;

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Restore background shares and supervise one child daemon per share. Fatal setup exits 5.
    Run,
    /// Install and start a user service. Refuses temporary/build binaries unless --force.
    Install {
        #[arg(long)]
        force: bool,
    },
    /// Stop and remove our user service; keep shares and lingering settings.
    Uninstall,
    /// Inspect the installed service, lingering, binary and running supervisor.
    Status {
        #[arg(long)]
        json: bool,
    },
}

pub(crate) async fn run(command: Command) -> anyhow::Result<i32> {
    if matches!(command, Command::Run) {
        return Ok(match supervisor::run().await {
            Ok(()) => 0,
            Err(error) => {
                tracing::error!("service: {error:#}");
                exit_code(
                    &error,
                    // Set by the Homebrew formula: its systemd unit cannot exempt exit 5.
                    std::env::var_os("TUNNEL_SERVICE_FATAL_OK").is_some()
                        || cfg!(target_os = "macos")
                            && (std::env::var_os("TUNNEL_LAUNCHD").is_some()
                                || std::env::var("XPC_SERVICE_NAME").is_ok_and(|n| {
                                    matches!(n.as_str(), "com.flycockpit.tunnel" | "homebrew.mxcl.tunnel")
                                })),
                )
            }
        });
    }
    let context = locations::Context::resolve()?;
    let mut runner = runner::System::new(context.runtime.clone());
    match command {
        Command::Install { force } => manager::install(&context, &mut runner, force)?,
        Command::Uninstall => manager::uninstall(&context, &mut runner)?,
        Command::Status { json } => manager::status(&context, &mut runner, json).await?,
        Command::Run => unreachable!(),
    }
    Ok(0)
}

/// Only inspect a manager when our service definition is installed.
pub(crate) fn installed_summary() -> anyhow::Result<Option<serde_json::Value>> {
    let context = locations::Context::resolve()?;
    let mut runner = runner::System::new(context.runtime.clone());
    let value = match context.installed() {
        Some(locations::Installation::Tunnel) => manager::summary(&context, &mut runner)?,
        Some(locations::Installation::Homebrew) => manager::brew_summary(&context, &mut runner)?,
        None => return Ok(None),
    };
    Ok(value["running"].is_boolean().then_some(value))
}

fn exit_code(error: &anyhow::Error, quiet: bool) -> i32 {
    if error.downcast_ref::<supervisor::Fatal>().is_none() {
        1
    } else if quiet {
        0
    } else {
        5
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn service_only_fatal_setup_prevents_restart() {
        let retry = anyhow::anyhow!("re-executing upgraded supervisor failed");
        let fatal = anyhow::anyhow!("registry directory is unusable").context(super::supervisor::Fatal);
        assert_eq!(super::exit_code(&retry, false), 1);
        assert_eq!(super::exit_code(&retry, true), 1);
        assert_eq!(super::exit_code(&fatal, false), 5);
        assert_eq!(super::exit_code(&fatal, true), 0);
    }
}
