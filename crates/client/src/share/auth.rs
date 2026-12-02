use crate::login::{Api, Login, enroll};
use crate::paths::{env_nonempty, terminal_text};
use anyhow::{Context, bail};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
pub const ENV_SHARE_PASSWORD: &str = "TUNNEL_SHARE_PASSWORD";
pub async fn login(arg: Option<&str>, name: Option<&str>, open_browser: bool) -> anyhow::Result<i32> {
    let arg = match arg.filter(|a| *a != "-") {
        Some(a) => a.to_string(),
        None => read_secret_line("Server (https://…) or login code (from `tunnel-server client add`): ")?,
    };
    let login = match crate::login::parse_login_target(&arg)? {
        crate::login::LoginTarget::Code { code, host } => enroll(&code, &host).await?,
        crate::login::LoginTarget::Browser { origin } => {
            let name = name.map(str::to_string).unwrap_or_else(crate::login::default_machine_name);
            crate::login::device_login(&origin, &name, open_browser).await?
        }
    };
    login.save()?;
    println!("Logged in to {} as {}.", terminal_text(&login.api), terminal_text(&login.name));
    println!("Share a local port with: tunnel share <PORT>");
    Ok(0)
}

pub async fn logout() -> anyhow::Result<i32> {
    match logout_at(&crate::login::path()?).await? {
        Some(message) => println!("{message}"),
        None => println!("Not logged in."),
    }
    Ok(0)
}

pub(super) async fn logout_at(p: &std::path::Path) -> anyhow::Result<Option<String>> {
    let (outcome, ui) = match Login::load_at(p) {
        Ok(None) => return Ok(None),
        Ok(Some(login)) => match Api::new(&login) {
            Ok(api) => api.revoke_login().await,
            Err(_) => (crate::login::LogoutOutcome::Unconfirmed, None),
        },
        // A damaged or unreadable login cannot identify the server credential.
        // Still try to remove it, and report that revocation was not confirmed.
        Err(_) => (crate::login::LogoutOutcome::Unconfirmed, None),
    };
    match std::fs::remove_file(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", p.display())),
    }
    Ok(Some(crate::login::logout_message(outcome, ui.as_deref())))
}

/// Requested access for `share`; `None` fields mean "not given".
pub struct ShareAccess {
    pub public: bool,
    pub password: bool,
    pub link: bool,
    pub username: Option<String>,
}

impl ShareAccess {
    pub(super) fn explicit(&self) -> bool {
        self.public || self.password || self.link
    }

    pub(super) fn to_json(&self) -> anyhow::Result<Value> {
        Ok(if self.public {
            json!({ "mode": "public" })
        } else if self.password {
            let username = self.username.clone().unwrap_or_else(|| "preview".to_string());
            let password = read_password()?;
            if password.chars().count() < 8 {
                bail!("password must be at least 8 characters");
            }
            json!({ "mode": "password", "username": username, "password": password })
        } else {
            json!({ "mode": "link" })
        })
    }
}

/// `$TUNNEL_SHARE_PASSWORD`, else a prompt on the terminal (not echoed).
pub(super) fn read_password() -> anyhow::Result<String> {
    if let Some(p) = env_nonempty(ENV_SHARE_PASSWORD) {
        return Ok(p);
    }
    if !std::io::stdin().is_terminal() {
        bail!("set {ENV_SHARE_PASSWORD} (no terminal to prompt for the password)");
    }
    read_secret_line("Password for visitors (8+ characters): ")
}

/// One line from stdin: prompted without echo on a terminal, read as-is from a pipe.
pub(super) fn read_secret_line(prompt: &str) -> anyhow::Result<String> {
    let tty = std::io::stdin().is_terminal();
    let mut echo_off = false;
    if tty {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        echo_off = std::process::Command::new("stty").arg("-echo").status().is_ok_and(|s| s.success());
    }
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if echo_off {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    read?;
    let line = line.trim().to_string();
    if line.is_empty() {
        bail!("nothing entered");
    }
    Ok(line)
}

pub(super) fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "machine".to_string())
}
