//! A once-only terminal offer; explicit flags never require a terminal.
use super::{
    locations::{Context, Platform},
    manager,
    runner::System,
};
use std::io::{BufRead, IsTerminal, Write};
#[derive(Debug, PartialEq, Eq)]
enum Choice {
    Installed,
    Install,
    Decline,
    Prompt,
    Hint,
    Skip,
}
fn decide(installed: bool, flag: Option<bool>, offered: bool, stdin: bool, stdout: bool) -> Choice {
    if installed {
        return Choice::Installed;
    }
    match flag {
        Some(true) => Choice::Install,
        Some(false) => Choice::Decline,
        None if !stdin || !stdout => Choice::Hint,
        None if offered => Choice::Skip,
        None => Choice::Prompt,
    }
}
pub(crate) fn after_login(flag: Option<bool>) {
    if let Err(e) = offer(flag) {
        eprintln!("tunnel: login succeeded; service setup failed: {}", crate::paths::terminal_text(&format!("{e:#}")));
    }
}
fn offer(flag: Option<bool>) -> anyhow::Result<()> {
    let c = Context::resolve()?;
    let mut r = System::new(c.runtime.clone());
    let marker = crate::registry::Registry::offered_marker()?;
    super::files::private_tree(marker.parent().expect("marker has a parent"))?;
    let installed = c.definition()?.is_some() || c.brew_present();
    let choice =
        decide(installed, flag, marker.exists(), std::io::stdin().is_terminal(), std::io::stdout().is_terminal());
    match choice {
        Choice::Installed => manager::restart_after_login(&c, &mut r),
        Choice::Install | Choice::Decline => {
            super::files::atomic(&marker, b"offered\n")?;
            if choice == Choice::Install {
                manager::install(&c, &mut r, false)?;
            }
            Ok(())
        }
        Choice::Prompt => {
            // Record before asking so interrupted/declined offers are not repeated.
            super::files::atomic(&marker, b"offered\n")?;
            let timing = if c.platform == Platform::Linux && manager::linger(&c, &mut r) == Some(true) {
                "starts at boot"
            } else {
                "starts when you log in"
            };
            eprint!("Install Tunnel's user service? It {timing} and restores background shares. [Y/n] ");
            std::io::stderr().flush()?;
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            if line.trim().is_empty() || matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                manager::install(&c, &mut r, false)?;
            }
            Ok(())
        }
        Choice::Hint => {
            eprintln!("tunnel: to restore shares automatically, run `tunnel service install`.");
            Ok(())
        }
        Choice::Skip => Ok(()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_onboarding_decision_table() {
        for stdin in [false, true] {
            for stdout in [false, true] {
                for offered in [false, true] {
                    assert_eq!(decide(true, None, offered, stdin, stdout), Choice::Installed);
                    assert_eq!(decide(false, Some(true), offered, stdin, stdout), Choice::Install);
                    assert_eq!(decide(false, Some(false), offered, stdin, stdout), Choice::Decline);
                    assert_eq!(
                        decide(false, None, offered, stdin, stdout),
                        if !stdin || !stdout {
                            Choice::Hint
                        } else if offered {
                            Choice::Skip
                        } else {
                            Choice::Prompt
                        }
                    );
                }
            }
        }
    }
}
