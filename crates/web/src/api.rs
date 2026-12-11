//! Same-origin JSON calls to `/ui/api/*`. Every request carries
//! `X-Tunnel-CSRF`: the session's token once signed in, else `1` (the server
//! needs the header on every request; a custom header cannot be sent
//! cross-origin without a preflight it never grants).

use std::cell::RefCell;

use serde_json::Value;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestCredentials, RequestInit, Response};

thread_local! {
    static CSRF: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub fn set_csrf(token: Option<String>) {
    CSRF.with(|c| *c.borrow_mut() = token);
}

#[derive(Clone, Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    /// The server's `Retry-After` in seconds: asking again sooner is refused.
    pub retry_after: Option<u32>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// A request that got no answer (offline, blocked, the server down). The
/// browser's own error is a JS stack in a debug string that tells the person
/// nothing, so only what to do is shown.
fn network<E>(_: E) -> ApiError {
    ApiError {
        status: 0,
        code: "network".into(),
        message: "Could not reach the server; check your connection and try again.".into(),
        retry_after: None,
    }
}

/// The request could not be built (nothing was sent): a fault in this page,
/// not the connection, so retrying will not help.
fn unsent<E>(_: E) -> ApiError {
    ApiError {
        status: 0,
        code: "request".into(),
        message: "This page could not send the request; reload it and try again.".into(),
        retry_after: None,
    }
}

/// An answer this page cannot read (not JSON, or not the expected shape).
pub fn unreadable<E>(_: E) -> ApiError {
    ApiError {
        status: 0,
        code: "decode".into(),
        message: "The server sent an unreadable answer; reload this page and try again.".into(),
        retry_after: None,
    }
}

/// `Retry-After` in seconds (the server never sends the date form).
fn retry_after(value: Option<String>) -> Option<u32> {
    value?.trim().parse().ok()
}

/// The API's messages start with a capital letter. Add final punctuation
/// when a message is a clause, so it reads as a sentence on its own.
fn sentence(message: &str) -> String {
    let mut out = message.trim().to_string();
    if !out.is_empty() && !out.ends_with(['.', '?', '!']) {
        out.push('.');
    }
    out
}

// Parse JSON once; callers decode typed fields from Value.
async fn call(method: &str, path: &str, body: Option<&Value>) -> Result<Value, ApiError> {
    let init = RequestInit::new();
    init.set_method(method);
    init.set_credentials(RequestCredentials::SameOrigin);
    if let Some(body) = body {
        let text = serde_json::to_string(body).map_err(unsent)?;
        init.set_body(&wasm_bindgen::JsValue::from_str(&text));
    }
    let req = Request::new_with_str_and_init(path, &init).map_err(unsent)?;
    let headers = req.headers();
    let csrf = CSRF.with(|c| c.borrow().clone()).unwrap_or_else(|| "1".into());
    headers.set("X-Tunnel-CSRF", &csrf).map_err(unsent)?;
    if body.is_some() {
        headers.set("Content-Type", "application/json").map_err(unsent)?;
    }
    let window = web_sys::window().expect("window");
    let resp: Response = JsFuture::from(window.fetch_with_request(&req)).await.map_err(network)?.unchecked_into();
    let status = resp.status();
    let wait = retry_after(resp.headers().get("retry-after").ok().flatten());
    let text = match resp.text() {
        Ok(p) => JsFuture::from(p).await.ok().and_then(|v| v.as_string()).unwrap_or_default(),
        Err(_) => String::new(),
    };
    if !(200..300).contains(&status) {
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        return Err(ApiError {
            status,
            code: v["error"]["code"].as_str().unwrap_or("error").to_string(),
            message: v["error"]["message"].as_str().map(sentence).unwrap_or_else(|| format!("HTTP {status}")),
            retry_after: wait,
        });
    }
    let text = if text.trim().is_empty() { "null" } else { &text };
    serde_json::from_str(text).map_err(unreadable)
}

pub async fn get(path: &str) -> Result<Value, ApiError> {
    call("GET", path, None).await
}

pub async fn post(path: &str, body: &Value) -> Result<Value, ApiError> {
    call("POST", path, Some(body)).await
}

pub async fn patch(path: &str, body: &Value) -> Result<Value, ApiError> {
    call("PATCH", path, Some(body)).await
}

pub async fn delete(path: &str) -> Result<(), ApiError> {
    delete_with(path, None).await
}

pub async fn delete_with(path: &str, body: Option<&Value>) -> Result<(), ApiError> {
    call("DELETE", path, body).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_messages_end_as_sentences() {
        assert_eq!(sentence("Wrong username or password"), "Wrong username or password.");
        assert_eq!(sentence("Already a sentence."), "Already a sentence.");
        assert_eq!(sentence("Sign in again?"), "Sign in again?");
        assert_eq!(sentence("  "), "");
        for e in [network(()), unsent(())] {
            assert_eq!(sentence(&e.message), e.message, "the page's own messages are sentences too");
        }
        let css = include_str!("../style/app.css");
        assert!(!css.contains(".field-error::first-letter") && !css.contains(".alert::first-letter"));
    }

    #[test]
    fn a_failed_request_says_what_to_do_without_the_browser_error() {
        let e = network("TypeError: Failed to fetch at wasm-function[42]");
        assert_eq!(e.code, "network");
        assert!(e.message.contains("try again"), "{}", e.message);
        assert!(!e.message.contains("TypeError") && !e.message.contains("wasm"), "{}", e.message);
    }

    #[test]
    fn retry_after_is_read_as_whole_seconds() {
        assert_eq!(retry_after(Some("42".into())), Some(42));
        assert_eq!(retry_after(Some(" 7 ".into())), Some(7));
        assert_eq!(retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT".into())), None);
        assert_eq!(retry_after(None), None);
        assert_eq!(unreadable(()).retry_after, None);
    }

    #[test]
    fn a_request_that_was_never_sent_does_not_blame_the_connection() {
        let e = unsent("SyntaxError: invalid header");
        assert_eq!(e.code, "request");
        assert!(!e.message.contains("connection") && !e.message.contains("SyntaxError"), "{}", e.message);
        assert!(e.message.contains("reload"), "{}", e.message);
    }
}
