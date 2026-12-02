//! Small, unbranded status pages served by the edge.

use std::sync::LazyLock;

use http::header::{self, HeaderName};
use http::{Method, Request, Response, StatusCode};
use sha2::{Digest, Sha256};

use crate::util::{Body, full};

/// The Tunnel logo with a padlock badge and a 32px PNG fallback.
const ICON_SVG: &[u8] = include_bytes!("../../assets/gate-icon.svg");
const ICON_PNG: &[u8] = include_bytes!("../../assets/gate-icon-32.png");

/// Prefix reserved for content-addressed gate icons.
pub const ICON_PREFIX: &str = "/__tunnel/gate-icon";
static ICON_SVG_PATH: LazyLock<String> = LazyLock::new(|| icon_path(ICON_SVG, ".svg"));
static ICON_PNG_PATH: LazyLock<String> = LazyLock::new(|| icon_path(ICON_PNG, "-32.png"));

fn icon_path(bytes: &[u8], suffix: &str) -> String {
    let hash = hex::encode(Sha256::digest(bytes));
    format!("{ICON_PREFIX}-{}{suffix}", &hash[..8])
}

/// Path of the cached SVG icon.
pub fn icon_svg_path() -> &'static str {
    ICON_SVG_PATH.as_str()
}

/// Path of the cached PNG icon.
pub fn icon_png_path() -> &'static str {
    ICON_PNG_PATH.as_str()
}

/// `<link rel="icon">` tags for [`ICON_PNG`] and [`ICON_SVG`] (the SVG last,
/// so browsers that support it prefer it).
static ICON_LINKS: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"<link rel="icon" type="image/png" sizes="32x32" href="{}"><link rel="icon" type="image/svg+xml" sizes="any" href="{}">"#,
        icon_png_path(),
        icon_svg_path()
    )
});

/// What every page here allows: its inline style and same-origin icon.
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'";

/// Serve a content-addressed icon on any host.
pub fn icon<B>(req: &Request<B>) -> Option<Response<Body>> {
    let (bytes, content_type) = match req.uri().path() {
        path if path == icon_svg_path() => (ICON_SVG, "image/svg+xml"),
        path if path == icon_png_path() => (ICON_PNG, "image/png"),
        _ => return None,
    };
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Some(
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(header::ALLOW, "GET, HEAD")
                .body(crate::util::empty())
                .expect("valid response"),
        );
    }
    // HEAD: the GET's headers and length, no body (HTTP/2 would send one).
    let head = req.method() == Method::HEAD;
    Some(
        Response::builder()
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, bytes.len())
            .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            // Opened directly, the SVG is a document: it may show its embedded logo, nothing else.
            .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'; img-src data:; style-src 'unsafe-inline'")
            .header(HeaderName::from_static("cross-origin-resource-policy"), "same-site")
            .body(if head { crate::util::empty() } else { full(bytes) })
            .expect("valid response"),
    )
}

/// The web UI's viewport scale (crates/web/style/app.css, template rule
/// V1): the browser default up to a 1920px long side, then up to 150% at
/// 3840, so these pages are as legible on a 4K screen as the UI.
const SCALE: &str = "html{font-size:clamp(100%,calc(100% + (max(100vw,100vh) - 1920px) / 240),150%)}";

/// The web UI's neutral colours (crates/web/style/tokens.css: --background,
/// --foreground, --muted-foreground, --input, --destructive). These pages are
/// on other origins and cannot see the UI's light/dark choice, so they follow
/// the system, native controls and scrollbars included.
const PALETTE: &str = ":root{color-scheme:light dark;--bg:oklch(1 0 0);--fg:oklch(0.148 0.004 228.8);\
--muted:oklch(0.54 0.021 213.5);--line:oklch(0.925 0.005 214.3);--input:oklch(0.62 0.012 214.3);\
--err:oklch(0.464 0.245 27.325)}\
@media (prefers-color-scheme:dark){:root{--bg:oklch(0.148 0.004 228.8);--fg:oklch(0.987 0.002 197.1);\
--muted:oklch(0.723 0.014 214.4);--line:oklch(1 0 0 / 10%);--input:oklch(0.56 0.012 220);\
--err:oklch(0.867 0.191 22.216)}}";

fn page(status: StatusCode, title: &str, message: &str, retry_after: Option<u32>) -> Response<Body> {
    // A meta refresh lets the offline pages recover on their own once the
    // sandbox (re)connects, including inside an embedding iframe.
    let refresh = match retry_after {
        Some(s) if status.is_server_error() => format!(r#"<meta http-equiv="refresh" content="{s}">"#),
        _ => String::new(),
    };
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><meta name="color-scheme" content="light dark">{refresh}<title>{title}</title>{icon}
<style>{PALETTE}{SCALE}body{{margin:0;min-height:100vh;display:grid;place-items:center;font:1rem/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg)}}main{{max-width:30rem;padding:1.5rem;text-align:center}}h1{{margin:0 0 .5rem;font-size:1.25rem}}p{{margin:0;color:var(--muted)}}p+p{{margin-top:.75rem}}a{{color:inherit}}</style></head>
<body><main><h1>{title}</h1><p>{message}</p></main></body></html>
"#,
        icon = ICON_LINKS.as_str(),
    );
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(HeaderName::from_static("x-robots-tag"), "noindex")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CONTENT_SECURITY_POLICY, CSP);
    if let Some(s) = retry_after {
        builder = builder.header(header::RETRY_AFTER, s.to_string());
    }
    builder.body(full(html)).expect("valid response")
}

/// Minimal HTML escaping for text and attribute values.
fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Where a login form sends the visitor, and who may frame it.
pub struct LoginTarget<'a> {
    /// Preview label (`{port}-{id}`) to sign in to.
    pub to: &'a str,
    /// Path on that preview to continue to (already sanitized).
    pub next: &'a str,
    /// `https://{to}.{zone}`: the form's redirect target, allowed by `form-action`.
    pub preview_origin: &'a str,
    /// `frame-ancestors` sources (see `headers::frame_sources`).
    pub frame_sources: &'a [String],
}

/// Login form for a password-protected preview, served on the zone host
/// (never on a preview origin, whose service workers the app controls).
/// Posts to `/__login` on the same host and works inside an iframe.
pub fn login(status: StatusCode, target: &LoginTarget<'_>, error: Option<&str>, username: &str) -> Response<Body> {
    let error = error.map(|e| format!(r#"<p class="err" role="alert">{}</p>"#, escape(e))).unwrap_or_default();
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><meta name="color-scheme" content="light dark"><title>Sign in</title>{icon}
<style>{PALETTE}{SCALE}body{{margin:0;min-height:100vh;display:grid;place-items:center;font:1rem/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg)}}main{{width:100%;max-width:20rem;padding:1.5rem;box-sizing:border-box}}h1{{margin:0 0 1rem;font-size:1.25rem}}label{{display:block;margin:.75rem 0 .25rem;font-size:.875rem;color:var(--muted)}}input{{width:100%;min-height:44px;box-sizing:border-box;padding:.5rem .625rem;font:inherit;border:1px solid var(--input);border-radius:6px;background:transparent;color:inherit}}button{{margin-top:1rem;width:100%;min-height:44px;padding:.55rem;font:inherit;font-weight:600;border:0;border-radius:6px;background:var(--fg);color:var(--bg);cursor:pointer}}.err{{margin:0 0 .5rem;color:var(--err);font-size:.875rem}}.to{{margin:0 0 1rem;color:var(--muted);font-size:.875rem;overflow-wrap:anywhere}}</style></head>
<body><main><h1>Sign in to view this preview</h1><p class="to">After you sign in, this opens <b>{host}</b>.</p>{error}
<form method="post" action="/__login"><input type="hidden" name="to" value="{to}"><input type="hidden" name="next" value="{next}">
<label for="u">Username</label><input id="u" name="username" value="{username}" autocomplete="username" required autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button></form></main></body></html>
"#,
        username = escape(username),
        to = escape(target.to),
        next = escape(target.next),
        host = escape(target.preview_origin.trim_start_matches("https://")),
        icon = ICON_LINKS.as_str(),
    );
    // `form-action` also governs the redirect after a successful POST.
    let csp = format!(
        "{CSP}; form-action 'self' {}; frame-ancestors {}",
        target.preview_origin,
        target.frame_sources.join(" ")
    );
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(HeaderName::from_static("x-robots-tag"), "noindex")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .body(full(html))
        .expect("valid response")
}

/// A `302` to `location` that leaks nothing in `Referer`.
pub fn redirect(location: &str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "no-referrer")
        .body(crate::util::empty())
        .unwrap_or_else(|_| not_found())
}

/// A sign-in form that could not be read (too large, wrong type).
pub fn bad_form(status: StatusCode, message: &str) -> Response<Body> {
    page(status, "Sign-in failed", &escape(message), None)
}

pub fn not_found() -> Response<Body> {
    page(
        StatusCode::NOT_FOUND,
        "Not found",
        "There is no preview at this address. Check the link for typos; the preview may also have been stopped. \
         Ask whoever shared it for a new link.",
        None,
    )
}

/// A preview opened without access (no session for it): where to get some.
pub fn unauthorized() -> Response<Body> {
    unauthorized_with_owner(None)
}

pub fn unauthorized_with_owner(owner_url: Option<&str>) -> Response<Body> {
    let mut message =
        "Open this preview from the link you were given. No link? Ask whoever shared the preview for one.".to_string();
    if let Some(url) = owner_url {
        message.push_str(&format!(
            r#"</p><p>Is this your tunnel? <a href="{}" target="_blank" rel="noopener noreferrer">Open it from your tunnels page</a>."#,
            escape(url),
        ));
    }
    page(StatusCode::UNAUTHORIZED, "Access required", &message, None)
}

/// An access link that did not redeem. Deliberately generic: never says
/// whether it was unknown, used, or expired.
pub fn link_not_valid() -> Response<Body> {
    page(
        StatusCode::UNAUTHORIZED,
        "Link not valid",
        "This access link cannot be used: it may have been used already or have expired. \
         Ask whoever shared the preview for a new link.",
        None,
    )
}

/// A password-protected preview asked for by something other than a page
/// load (curl, `fetch`, an agent), which gets no redirect: say where to sign
/// in. JSON when the client asks for it. Names no secret.
pub fn password_required(login_url: &str, json: bool) -> Response<Body> {
    const MESSAGE: &str = "This preview is password protected. Sign in in a browser at the login URL, then open it.";
    if !json {
        let url = escape(login_url);
        let message = format!(
            r#"This preview is password protected. <a href="{url}">Sign in</a> at <code>{url}</code>, then open it."#
        );
        return page(StatusCode::UNAUTHORIZED, "Sign-in required", &message, None);
    }
    let body = serde_json::json!({ "error": "password_required", "message": MESSAGE, "login_url": login_url });
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(HeaderName::from_static("x-robots-tag"), "noindex")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .body(full(body.to_string()))
        .expect("valid response")
}

/// A gated WebSocket or write started by an untrusted origin (see `edge`).
pub fn forbidden_origin() -> Response<Body> {
    page(StatusCode::FORBIDDEN, "Blocked", "This preview does not accept requests from this origin.", None)
}

pub fn gateway_timeout() -> Response<Body> {
    page(
        StatusCode::GATEWAY_TIMEOUT,
        "App did not respond",
        "The app accepted the request but did not answer in time.",
        None,
    )
}

pub fn busy() -> Response<Body> {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Too many open requests",
        "This preview has too many requests in progress. This page retries every few seconds.",
        Some(5),
    )
}

/// Too many visitor lookups in flight server-wide (see `state`).
pub fn server_busy() -> Response<Body> {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Server busy",
        "The server is handling too many requests. This page retries every few seconds.",
        Some(5),
    )
}

/// The owner's account reached its monthly traffic cap (see `traffic`).
pub fn traffic_limit() -> Response<Body> {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Traffic limit reached",
        "The account sharing this preview has used its traffic for this month. It works again next month, or once the server's admin raises the limit.",
        None,
    )
}

pub fn ended() -> Response<Body> {
    page(StatusCode::GONE, "Preview ended", "This preview has been stopped or has expired.", None)
}

pub fn offline() -> Response<Body> {
    page(
        StatusCode::BAD_GATEWAY,
        "Preview offline",
        "The preview is not connected right now. This page retries every few seconds.",
        Some(5),
    )
}

/// A link was redeemed but the tunnel has no connected port to go to yet.
pub fn offline_signed_in() -> Response<Body> {
    page(
        StatusCode::OK,
        "Signed in",
        "The preview is not connected yet. Open it from its preview address once it is running.",
        None,
    )
}

pub fn app_not_running(port: u16) -> Response<Body> {
    let message =
        format!("Nothing is listening on port {port} in the sandbox yet. This page retries every few seconds.");
    page(StatusCode::BAD_GATEWAY, "App not running", &message, Some(5))
}

pub fn bad_gateway() -> Response<Body> {
    page(StatusCode::BAD_GATEWAY, "Bad gateway", "The app closed the connection without a valid response.", None)
}

pub fn rate_limited() -> Response<Body> {
    page(StatusCode::TOO_MANY_REQUESTS, "Too many attempts", "Wait a minute and try again.", Some(60))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// The icon is the web UI's logo with a badge: regenerate it
    /// (`assets/make-gate-icon.py`) when the logo changes.
    #[test]
    fn the_gate_icon_embeds_the_current_logo() {
        let logo = include_bytes!("../../../web/static/logo-64.png");
        let svg = std::str::from_utf8(ICON_SVG).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(logo);
        assert!(svg.contains(&format!(r#"href="data:image/png;base64,{encoded}""#)));
        assert!(ICON_PNG.starts_with(b"\x89PNG"));
    }

    #[tokio::test]
    async fn every_page_has_the_icon_and_its_policy() {
        for response in
            [not_found(), unauthorized(), rate_limited(), offline(), bad_form(StatusCode::PAYLOAD_TOO_LARGE, "<x>")]
        {
            assert_eq!(response.headers()[header::CONTENT_SECURITY_POLICY], CSP);
            let body = html(response).await;
            assert!(body.contains(icon_svg_path()) && body.contains(icon_png_path()));
            assert!(!body.contains("data:image"));
        }
        assert!(html(not_found()).await.len() < 3000);
    }

    #[tokio::test]
    async fn icons_are_cached_and_only_serve_known_paths() {
        use http_body_util::BodyExt as _;
        for (path, bytes, content_type) in
            [(icon_svg_path(), ICON_SVG, "image/svg+xml"), (icon_png_path(), ICON_PNG, "image/png")]
        {
            for method in [Method::GET, Method::HEAD] {
                let req = Request::builder().method(method.clone()).uri(path).body(()).unwrap();
                let response = icon(&req).unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CONTENT_TYPE], content_type);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
                assert_eq!(response.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
                assert_eq!(response.headers()["cross-origin-resource-policy"], "same-site");
                assert!(
                    response.headers()[header::CONTENT_SECURITY_POLICY]
                        .to_str()
                        .unwrap()
                        .starts_with("default-src 'none'")
                );
                assert_eq!(response.headers()[header::CONTENT_LENGTH], bytes.len().to_string());
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body.as_ref(), if method == Method::HEAD { &[][..] } else { bytes });
            }
            let req = Request::builder().method(Method::POST).uri(path).body(()).unwrap();
            let response = icon(&req).unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()[header::ALLOW], "GET, HEAD");
        }
        for path in ["/__tunnel/gate-icon-00000000.svg", "/__tunnel/gate-icon.svg"] {
            assert!(icon(&Request::builder().uri(path).body(()).unwrap()).is_none());
        }
    }

    async fn html(response: Response<Body>) -> String {
        use http_body_util::BodyExt as _;
        String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    }

    /// Every dead end says what to do next (owner rule "hard to mess up").
    #[tokio::test]
    async fn dead_ends_name_the_next_step() {
        let missing = html(not_found()).await;
        assert!(missing.contains("Check the link") && missing.contains("Ask whoever shared it"), "{missing}");
        let no_access = html(unauthorized()).await;
        assert!(no_access.contains("link you were given") && no_access.contains("Ask whoever shared"), "{no_access}");
        // A link that did not redeem: one page for unknown, used and expired
        // links, so it never tells which.
        let link = link_not_valid();
        assert_eq!(link.status(), StatusCode::UNAUTHORIZED);
        let link = html(link).await;
        assert!(link.contains("<h1>Link not valid</h1>"), "{link}");
        assert!(link.contains("used already or have expired") && link.contains("new link"), "{link}");
    }

    /// The form is on the zone host, so it names the preview it opens.
    #[tokio::test]
    async fn the_login_form_names_the_preview_it_opens() {
        let target =
            LoginTarget { to: "3000-x", next: "/", preview_origin: "https://3000-x.t.test", frame_sources: &[] };
        let form = html(login(StatusCode::UNAUTHORIZED, &target, Some("Wrong username or password."), "")).await;
        assert!(form.contains("this opens <b>3000-x.t.test</b>"), "{form}");
        assert!(!form.contains("<b>https://"), "{form}");
    }

    #[tokio::test]
    async fn a_login_retry_keeps_only_the_escaped_username() {
        let target =
            LoginTarget { to: "3000-x", next: "/", preview_origin: "https://3000-x.t.test", frame_sources: &[] };
        let page = html(login(StatusCode::UNAUTHORIZED, &target, Some("Wrong username or password."), "<\"&")).await;
        assert!(page.contains("name=\"username\" value=\"&lt;&quot;&amp;\""), "{page}");
        let password = page.split("<input id=\"p\"").nth(1).unwrap().split('>').next().unwrap();
        assert!(!password.contains("value="), "{password}");
    }

    /// Light and dark follow the system, in the web UI's colours.
    #[tokio::test]
    async fn every_page_follows_the_system_theme_in_the_ui_colours() {
        use http_body_util::BodyExt as _;
        let target =
            LoginTarget { to: "3000-x", next: "/", preview_origin: "https://3000-x.t.test", frame_sources: &[] };
        for response in [not_found(), offline(), login(StatusCode::OK, &target, None, "")] {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(html.contains(r#"<meta name="color-scheme" content="light dark">"#), "{html}");
            assert!(html.contains(PALETTE), "{html}");
            assert!(html.contains(&format!("{SCALE}body{{")), "{html}");
        }
        // The same scale as the web UI's root rule.
        let app = include_str!("../../../web/style/app.css");
        let squash = |s: &str| s.split_whitespace().collect::<String>();
        let scale = SCALE.strip_prefix("html{font-size:").and_then(|s| s.strip_suffix('}')).unwrap();
        assert!(
            squash(app).contains(&format!("html{{font-size:{};}}", squash(scale))),
            "app.css has another root scale"
        );
        let tokens = include_str!("../../../web/style/tokens.css");
        let colours: Vec<_> = PALETTE.split("oklch(").skip(1).map(|c| &c[..c.find(')').unwrap()]).collect();
        assert_eq!(colours.len(), 12);
        for c in colours {
            assert!(tokens.contains(&format!("oklch({c})")), "oklch({c}) is not a UI token");
        }
        // Inputs have the UI's input edge (readable), not the faint card line.
        let html = String::from_utf8(
            login(StatusCode::OK, &target, None, "").into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
        .unwrap();
        assert!(html.contains("input{width:100%") && html.contains("border:1px solid var(--input)"), "{html}");
    }
}
