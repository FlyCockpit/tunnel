//! `tunnel login`: the machine's client token and server, plus a
//! small management-API client for `share`, `link`, `links`, `unlink`, `unshare` and `stop`.
//!
//! Saved at `$XDG_CONFIG_HOME/tunnel/login.json` (else
//! `~/.config/...`), mode 0600 in a 0700 directory. Deliberately not `Debug`.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::paths::terminal_text;
use crate::state::write_atomic;

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Serialize, Deserialize)]
pub struct Login {
    /// Client name on the server.
    pub name: String,
    /// `https://<api host>`
    pub api: String,
    /// `wss://<tunnel host>`
    pub server: String,
    /// `tncli_…`
    pub token: String,
}

pub fn path() -> anyhow::Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
        Some(p) if p.is_absolute() => p,
        _ => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".config"),
    };
    Ok(base.join("tunnel").join("login.json"))
}

impl Login {
    pub fn load() -> anyhow::Result<Option<Self>> {
        Self::load_at(&path()?)
    }

    pub(crate) fn load_at(p: &std::path::Path) -> anyhow::Result<Option<Self>> {
        match std::fs::read(p) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", p.display()))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    pub fn require() -> anyhow::Result<Self> {
        Self::load()?.context(
            "not logged in: run `tunnel login https://<server>` and approve this machine in the browser, \
             or ask the server admin for a login code (`tunnel-server client add <name>`)",
        )
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let p = path()?;
        if let Some(dir) = p.parent() {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).recursive(true).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
            }
        }
        write_atomic(&p, &serde_json::to_vec_pretty(self)?, 0o600).with_context(|| format!("writing {}", p.display()))
    }
}

fn http() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        // Preserve bundled Mozilla roots even when the host has no CA bundle.
        .tls_certs_only(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(|der| reqwest::Certificate::from_der(der).expect("bundled Mozilla root is valid DER")),
        )
        .timeout(HTTP_TIMEOUT)
        .user_agent(concat!("tunnel/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// Body of an API response, or its `error.message` as the error.
async fn decode<T: DeserializeOwned>(resp: reqwest::Response, what: &str) -> anyhow::Result<T> {
    let status = resp.status();
    let text = resp.text().await.with_context(|| what.to_string())?;
    if status == reqwest::StatusCode::UNAUTHORIZED && what != "login" {
        bail!(
            "the server no longer accepts this machine's login (the client was deleted or logged in elsewhere); \
             run `tunnel login` again (or ask an admin for a new login code)"
        );
    }
    if !status.is_success() {
        let message = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
            .unwrap_or_else(|| text.chars().take(300).collect());
        bail!("{what}: HTTP {}: {}", status.as_u16(), terminal_text(&message));
    }
    if text.trim().is_empty() {
        return Ok(serde_json::from_value(Value::Null)?);
    }
    serde_json::from_str(&text).with_context(|| format!("{what}: unexpected response"))
}

/// `<code>@<host>` from `client add`.
pub fn parse_login_arg(arg: &str) -> anyhow::Result<(String, String)> {
    let arg = arg.trim().trim_matches('\'').trim_matches('"');
    let Some((code, host)) = arg.rsplit_once('@') else {
        bail!("expected <code>@<host>, as printed by `tunnel-server client add`");
    };
    let host = host.trim().trim_start_matches("https://").trim_end_matches('/');
    if !code.starts_with(tunnel_protocol::ENROLL_CODE_PREFIX) || host.is_empty() || host.contains('/') {
        bail!("expected <code>@<host>, as printed by `tunnel-server client add`");
    }
    Ok((code.to_string(), host.to_string()))
}

#[derive(Deserialize)]
struct Enrolled {
    name: String,
    token: String,
    api: String,
    server: String,
}

pub async fn enroll(code: &str, host: &str) -> anyhow::Result<Login> {
    let resp = http()?
        .post(format!("https://{host}/v1/clients/enroll"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .with_context(|| format!("contacting https://{host}"))?;
    let e: Enrolled = decode(resp, "login").await?;
    Ok(Login { name: e.name, api: e.api, server: e.server, token: e.token })
}

/// What `tunnel login <arg>` was given.
pub enum LoginTarget {
    /// `<code>@<host>` from `tunnel-server client add` (no browser needed).
    Code { code: String, host: String },
    /// `https://<ui host>`: approve this machine in the browser.
    Browser { origin: String },
}

pub fn parse_login_target(arg: &str) -> anyhow::Result<LoginTarget> {
    let trimmed = arg.trim().trim_matches('\'').trim_matches('"');
    if trimmed.contains('@') {
        let (code, host) = parse_login_arg(trimmed)?;
        return Ok(LoginTarget::Code { code, host });
    }
    let host = trimmed.strip_prefix("https://").unwrap_or(trimmed).trim_end_matches('/');
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':');
    if trimmed.starts_with("http://") || !valid {
        bail!("expected https://<server> (browser approval) or <code>@<host> (from `tunnel-server client add`)");
    }
    Ok(LoginTarget::Browser { origin: format!("https://{}", host.to_ascii_lowercase()) })
}

/// This machine's name for the server: the hostname, reduced to the
/// characters the server accepts.
pub fn default_machine_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for its length; gethostname NUL-terminates
    // within it or truncates, and the last byte is kept 0.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) } == 0;
    let raw = if ok {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        String::new()
    };
    let name: String = raw
        .split('.')
        .next()
        .unwrap_or("")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' })
        .take(48)
        .collect();
    let name = name.trim_matches('-').to_string();
    if name.is_empty() { "machine".to_string() } else { name }
}

#[derive(Deserialize)]
struct DeviceCode {
    device_code: String,
    user_code: String,
    verification_uri: String,
    interval: u64,
    expires_in: u64,
}

/// Browser-approved login (RFC 8628): print the code and the page, open the
/// page if there is a desktop, and poll until someone approves or denies.
pub async fn device_login(origin: &str, name: &str, open_browser: bool) -> anyhow::Result<Login> {
    let http = http()?;
    let resp = http
        .post(format!("{origin}/v1/device/code"))
        .json(&json!({ "client_name": name }))
        .send()
        .await
        .with_context(|| format!("contacting {origin}"))?;
    let code: DeviceCode = decode(resp, "login").await?;
    let page = terminal_text(&code.verification_uri);
    let user_code = terminal_text(&code.user_code);
    eprintln!(
        "To approve this machine ({}), open\n\n  {page}\n\nsign in, and enter the code\n\n  {user_code}\n",
        terminal_text(name)
    );
    // Open only a page on the server we asked: never a server-chosen scheme
    // or something `open` could read as an option.
    if open_browser && code.verification_uri.starts_with(&format!("{origin}/")) {
        open_url(&code.verification_uri);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(code.expires_in.min(3600));
    let mut interval = code.interval.clamp(1, 60);
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if std::time::Instant::now() >= deadline {
            bail!("the code expired before it was approved; run `tunnel login {origin}` again");
        }
        let resp = match http
            .post(format!("{origin}/v1/device/token"))
            .json(&json!({ "device_code": code.device_code }))
            .send()
            .await
        {
            Ok(r) => r,
            // A network blip while waiting is not fatal.
            Err(_) => continue,
        };
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            let e: Enrolled = serde_json::from_str(&text).context("login: unexpected response")?;
            return Ok(Login { name: e.name, api: e.api, server: e.server, token: e.token });
        }
        let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let err = body["error"]["code"].as_str().unwrap_or("");
        match err {
            "authorization_pending" => {}
            "slow_down" => interval += 5,
            "expired_token" => bail!("the code expired before it was approved; run `tunnel login {origin}` again"),
            "access_denied" => bail!("the login was denied in the browser"),
            _ => {
                let message = body["error"]["message"].as_str().map(str::to_string).unwrap_or(text);
                bail!("login: HTTP {}: {}", status.as_u16(), terminal_text(&message));
            }
        }
    }
}

/// Best effort: open `url` in the desktop's browser; nothing on a headless box.
fn open_url(url: &str) {
    let opener = if cfg!(target_os = "macos") {
        Some("open")
    } else if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        Some("xdg-open")
    } else {
        None
    };
    if let Some(cmd) = opener {
        let _ = std::process::Command::new(cmd)
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogoutOutcome {
    Revoked,
    AlreadyInvalid,
    Unconfirmed,
}

pub fn logout_message(outcome: LogoutOutcome, ui: Option<&str>) -> String {
    let next = ui
        .map(|u| format!("Machines in the web UI ({})", terminal_text(u)))
        .unwrap_or_else(|| "Machines in the web UI".into());
    match outcome {
        LogoutOutcome::Revoked => {
            "Logged out. The local login was removed and the machine's server login was revoked; its tunnels ended."
                .into()
        }
        LogoutOutcome::AlreadyInvalid => {
            "Logged out. The local login was removed; the server says the machine's login was already invalid.".into()
        }
        LogoutOutcome::Unconfirmed => format!(
            "The local login was removed. The server did not confirm the revocation; the machine's login may still be valid: remove it under {next}."
        ),
    }
}

/// Management API calls made with this machine's client token.
pub struct Api<'a> {
    login: &'a Login,
    http: reqwest::Client,
}

#[derive(Deserialize)]
pub struct Created {
    pub id: String,
    pub expires_at: i64,
    pub tunnel_token: String,
    /// The account reached its monthly traffic cap.
    #[serde(default)]
    pub traffic_limited: bool,
}

#[derive(Deserialize)]
pub struct TunnelInfo {
    pub expired: bool,
    pub expires_at: i64,
    pub access: AccessInfo,
    /// Display name (`share --name`, or renamed in the web UI).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub traffic_limited: bool,
}

#[derive(Deserialize)]
pub struct NewLink {
    pub id: String,
    pub url: String,
    pub expires_at: i64,
}

/// A listed access link (`GET /v1/tunnels/{id}/access-links`; no URL).
#[derive(Deserialize, Serialize)]
pub struct LinkInfo {
    pub id: String,
    pub label: Option<String>,
    pub single_use: bool,
    pub used_at: Option<i64>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Deserialize, PartialEq, Eq, Debug)]
pub struct AccessInfo {
    pub mode: String,
    #[serde(default)]
    pub username: Option<String>,
}

impl<'a> Api<'a> {
    pub fn new(login: &'a Login) -> anyhow::Result<Self> {
        Ok(Self { login, http: http()? })
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http.request(method, format!("{}{path}", self.login.api)).bearer_auth(&self.login.token)
    }

    /// Bound the whole logout exchange, including discovering the Machines page.
    pub async fn revoke_login(&self) -> (LogoutOutcome, Option<String>) {
        let ui = match tokio::time::timeout(Duration::from_secs(2), async {
            self.req(reqwest::Method::GET, "/v1/server").send().await?.json::<Value>().await
        })
        .await
        {
            Ok(Ok(body)) => body["ui_origin"].as_str().map(str::to_string),
            _ => None,
        };
        let outcome = match self.req(reqwest::Method::DELETE, "/v1/login").timeout(Duration::from_secs(8)).send().await
        {
            Ok(r) if r.status() == reqwest::StatusCode::NO_CONTENT => LogoutOutcome::Revoked,
            Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => LogoutOutcome::AlreadyInvalid,
            _ => LogoutOutcome::Unconfirmed,
        };
        (outcome, ui)
    }

    /// Owner entry point, separate from visitor credentials.
    pub async fn owner_url(&self, id: &str) -> Option<String> {
        let body = tokio::time::timeout(Duration::from_secs(2), async {
            self.req(reqwest::Method::GET, "/v1/server").send().await?.error_for_status()?.json::<Value>().await
        })
        .await
        .ok()?
        .ok()?;
        let origin = body["ui_origin"].as_str()?;
        let url = reqwest::Url::parse(origin).ok()?;
        if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some()
        {
            return None;
        }
        Some(format!("{}/tunnels#{id}", url.origin().ascii_serialization()))
    }

    pub async fn create_tunnel(
        &self,
        label: &str,
        name: Option<&str>,
        ttl: Ttl,
        access: &Value,
    ) -> anyhow::Result<Created> {
        let mut body = match ttl {
            Ttl::Seconds(ttl_s) => json!({ "label": label, "ttl_s": ttl_s, "access": access }),
            Ttl::Never => json!({ "label": label, "never_expires": true, "access": access }),
        };
        if let Some(name) = name {
            body["name"] = json!(name);
        }
        decode(self.req(reqwest::Method::POST, "/v1/tunnels").json(&body).send().await?, "creating tunnel").await
    }

    /// `None` if the tunnel is gone (deleted, or not this client's).
    pub async fn tunnel(&self, id: &str) -> anyhow::Result<Option<TunnelInfo>> {
        let resp = self.req(reqwest::Method::GET, &format!("/v1/tunnels/{id}")).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status() == reqwest::StatusCode::CONFLICT {
            return Ok(None);
        }
        decode(resp, "reading tunnel").await.map(Some)
    }

    pub async fn set_access(&self, id: &str, access: &Value) -> anyhow::Result<()> {
        let resp = self
            .req(reqwest::Method::PATCH, &format!("/v1/tunnels/{id}"))
            .json(&json!({ "access": access }))
            .send()
            .await?;
        decode::<Value>(resp, "changing access").await.map(|_| ())
    }

    /// Set the tunnel's display name (`""` removes it).
    pub async fn rename_tunnel(&self, id: &str, name: &str) -> anyhow::Result<()> {
        let resp = self
            .req(reqwest::Method::PATCH, &format!("/v1/tunnels/{id}"))
            .json(&json!({ "name": name }))
            .send()
            .await?;
        decode::<Value>(resp, "naming tunnel").await.map(|_| ())
    }

    /// A new access link that opens `port`'s preview.
    pub async fn access_link(
        &self,
        id: &str,
        port: u16,
        ttl_s: u64,
        single_use: bool,
        label: Option<&str>,
    ) -> anyhow::Result<NewLink> {
        let mut body = json!({ "ttl_s": ttl_s, "single_use": single_use, "port": port });
        if let Some(label) = label {
            body["label"] = json!(label);
        }
        let resp =
            self.req(reqwest::Method::POST, &format!("/v1/tunnels/{id}/access-links")).json(&body).send().await?;
        decode(resp, "creating access link").await
    }

    /// The tunnel's access links, newest first; `None` if the tunnel is gone.
    pub async fn access_links(&self, id: &str) -> anyhow::Result<Option<Vec<LinkInfo>>> {
        #[derive(Deserialize)]
        struct List {
            links: Vec<LinkInfo>,
        }
        let resp = self.req(reqwest::Method::GET, &format!("/v1/tunnels/{id}/access-links")).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        decode::<List>(resp, "listing access links").await.map(|l| Some(l.links))
    }

    pub async fn delete_access_link(&self, id: &str) -> anyhow::Result<()> {
        let resp = self.req(reqwest::Method::DELETE, &format!("/v1/access-links/{id}")).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            bail!("access link {} not found (already revoked?)", terminal_text(id));
        }
        decode::<Value>(resp, "revoking access link").await.map(|_| ())
    }

    pub async fn delete_tunnel(&self, id: &str) -> anyhow::Result<()> {
        let resp = self.req(reqwest::Method::DELETE, &format!("/v1/tunnels/{id}")).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        decode::<Value>(resp, "deleting tunnel").await.map(|_| ())
    }
}

/// `90`, `30m`, `8h`, `2d` → seconds.
/// A tunnel lifetime: a duration, or `never` (accounts with an unlimited
/// tunnel lifetime only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ttl {
    Seconds(u64),
    Never,
}

pub fn parse_ttl(s: &str) -> Result<Ttl, String> {
    if s.trim().eq_ignore_ascii_case("never") {
        return Ok(Ttl::Never);
    }
    parse_duration(s).map(Ttl::Seconds).map_err(|e| format!("{e}, or 'never'"))
}

/// Longest tunnel display name, in characters (the server's limit).
pub const MAX_NAME_CHARS: usize = 80;

/// `--name`: trimmed, 1..=80 characters, no control, zero-width or bidi
/// characters (the server's rules, checked before anything is created).
pub fn parse_name(s: &str) -> Result<String, String> {
    let name = s.trim();
    if name.is_empty() {
        return Err("the name is empty".into());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("at most {MAX_NAME_CHARS} characters"));
    }
    let hidden = |c: char| {
        matches!(c, '\u{00AD}' | '\u{034F}' | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{070F}'
            | '\u{0890}'..='\u{0891}' | '\u{08E2}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FEFF}'
            | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}' | '\u{E0020}'..='\u{E007F}')
    };
    if name.chars().any(|c| c.is_control() || hidden(c)) {
        return Err("no control, zero-width or bidi characters".into());
    }
    Ok(name.to_string())
}

pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("'{s}' is not a duration like 90s, 30m, 8h, or 2d"))
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn login_http_offers_hybrid_first() {
        use tunnel_protocol::tls::testing::{assert_offers_hybrid_first, capture_client_hello};

        tunnel_protocol::tls::install_crypto_provider().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let capture = tokio::spawn(capture_client_hello(listener));
        let _ = super::http().unwrap().get(url).send().await;
        assert_offers_hybrid_first(&capture.await.unwrap());
    }

    #[test]
    fn names_are_trimmed_bounded_and_printable() {
        assert_eq!(parse_name("  Checkout redesign ").unwrap(), "Checkout redesign");
        assert_eq!(parse_name("Café 🦀 <b>&amp;").unwrap(), "Café 🦀 <b>&amp;");
        assert_eq!(parse_name(&"é".repeat(80)).unwrap().chars().count(), 80);
        assert!(parse_name(&"é".repeat(81)).is_err());
        for bad in [
            "",
            "   ",
            "a\u{1b}[31mb",
            "a\nb",
            "a\u{7f}",
            "a\u{202e}b",
            "a\u{200b}b",
            "a\u{2066}b",
            "a\u{61c}b",
            "a\u{ad}b",
            "\u{3164}",
            "\u{206a}",
            "a\u{e0041}b",
            "\u{feff}",
        ] {
            assert!(parse_name(bad).is_err(), "{bad:?}");
        }
    }

    use super::*;

    #[test]
    fn ttls() {
        assert_eq!(parse_ttl("8h"), Ok(Ttl::Seconds(28_800)));
        assert_eq!(parse_ttl("never"), Ok(Ttl::Never));
        assert_eq!(parse_ttl(" Never "), Ok(Ttl::Never));
        assert!(parse_ttl("forever").unwrap_err().contains("or 'never'"));
        assert!(parse_ttl("0").is_err());
    }

    #[test]
    fn login_arg() {
        assert_eq!(
            parse_login_arg("'tnenr_abc@tunnel.example.com'").unwrap(),
            ("tnenr_abc".to_string(), "tunnel.example.com".to_string())
        );
        assert!(parse_login_arg("tnenr_abc").is_err());
        assert!(parse_login_arg("other_abc@host").is_err());
        assert!(parse_login_arg("tnenr_abc@host/path").is_err());
    }

    #[test]
    fn login_targets() {
        assert!(matches!(
            parse_login_target("https://tunnel.example.com/").unwrap(),
            LoginTarget::Browser { origin } if origin == "https://tunnel.example.com"
        ));
        assert!(matches!(
            parse_login_target("Tunnel.Example.com").unwrap(),
            LoginTarget::Browser { origin } if origin == "https://tunnel.example.com"
        ));
        assert!(matches!(parse_login_target("tnenr_abc@host").unwrap(), LoginTarget::Code { .. }));
        assert!(parse_login_target("http://tunnel.example.com").is_err());
        assert!(parse_login_target("https://tunnel.example.com/device?x=1").is_err());
        assert!(parse_login_target("").is_err());
        let name = default_machine_name();
        assert!(!name.is_empty() && name.len() <= 48);
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("30m").unwrap(), 1800);
        assert_eq!(parse_duration("8h").unwrap(), 28_800);
        assert_eq!(parse_duration("2d").unwrap(), 172_800);
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("abc").is_err());
    }
}

#[cfg(test)]
mod logout_tests {
    use super::*;

    #[tokio::test]
    async fn logout_revokes_login_with_its_token_and_handles_server_answers() {
        tunnel_protocol::tls::install_crypto_provider().unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (status, expected) in [
            (Some(204), LogoutOutcome::Revoked),
            (Some(401), LogoutOutcome::AlreadyInvalid),
            (Some(503), LogoutOutcome::Unconfirmed),
            (Some(403), LogoutOutcome::Unconfirmed),
            (Some(200), LogoutOutcome::Unconfirmed),
            (Some(202), LogoutOutcome::Unconfirmed),
            (Some(0), LogoutOutcome::Unconfirmed), // The server never answers before the timeout.
            (None, LogoutOutcome::Unconfirmed),    // The response was lost after receiving DELETE.
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                for path in ["GET /v1/server ", "DELETE /v1/login "] {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(stream.read_u8().await.unwrap());
                    }
                    let head = String::from_utf8(head).unwrap();
                    assert!(head.starts_with(path));
                    assert!(head.to_ascii_lowercase().contains("authorization: bearer tncli_logout-test"));
                    let (code, body) = if path.starts_with("GET") {
                        (200, r#"{"ui_origin":"https://ui.example.com"}"#)
                    } else if status == Some(0) {
                        tokio::time::sleep(Duration::from_secs(9)).await;
                        continue;
                    } else if let Some(status) = status {
                        (status, "")
                    } else {
                        // Closing without a reply cannot prove whether revocation happened.
                        continue;
                    };
                    let response = format!(
                        "HTTP/1.1 {code} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let login =
                Login { name: "old-name".into(), api, server: String::new(), token: "tncli_logout-test".into() };
            let api = Api::new(&login).unwrap();
            let (outcome, ui) = tokio::time::timeout(Duration::from_secs(10), api.revoke_login()).await.unwrap();
            assert_eq!(outcome, expected);
            assert_eq!(ui.as_deref(), Some("https://ui.example.com"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unreachable_logout_returns_a_local_cleanup_outcome() {
        tunnel_protocol::tls::install_crypto_provider().unwrap();
        let login = Login {
            name: "offline".into(),
            api: "http://127.0.0.1:0".into(),
            server: String::new(),
            token: "tncli_logout-test".into(),
        };
        let api = Api::new(&login).unwrap();
        let (outcome, ui) = tokio::time::timeout(Duration::from_secs(2), api.revoke_login()).await.unwrap();
        assert_eq!(outcome, LogoutOutcome::Unconfirmed);
        assert!(ui.is_none());
    }

    #[test]
    fn logout_messages_explain_server_and_local_state() {
        assert!(logout_message(LogoutOutcome::Revoked, None).contains("server login was revoked"));
        assert!(logout_message(LogoutOutcome::AlreadyInvalid, None).contains("already invalid"));
        let offline = logout_message(LogoutOutcome::Unconfirmed, Some("https://ui.example.com"));
        assert_eq!(
            offline,
            "The local login was removed. The server did not confirm the revocation; the machine's login may still be valid: remove it under Machines in the web UI (https://ui.example.com)."
        );
        assert!(logout_message(LogoutOutcome::Unconfirmed, None).contains("remove it under Machines in the web UI"));
    }

    #[test]
    fn logout_docs_describe_revocation_and_uncertainty() {
        for doc in [
            include_str!("../README.md"),
            include_str!("../../../README.md"),
            include_str!("../../../docs/agent/SKILL.md"),
        ] {
            let doc = doc.split_whitespace().collect::<Vec<_>>().join(" ");
            for expected in
                ["DELETE /v1/login", "local login", "did not confirm", "may still be valid", "Machines in the web UI"]
            {
                assert!(doc.contains(expected), "logout documentation must explain {expected}");
            }
            assert!(!doc.contains("`logout` only removes the local login"));
        }
    }
}
