//! Who is signed in: `/ui/api/session` lookups and signing out.
//!
//! Only an answer changes who is shown as signed in (signed out is an
//! answer too). A lookup that gets none (offline, too many checks, a server
//! error, an unreadable answer) keeps what is shown and the shell says why,
//! with a way to retry; when the server said when (`Retry-After`), the retry
//! happens by itself then, never sooner than the latest such answer allows.
//! After a known change of who is signed in, answers to lookups started
//! before it no longer count.

use std::cell::RefCell;

use leptos::prelude::*;
use serde_json::json;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;

use crate::api::{self, ApiError};
use crate::types::SessionInfo;
use crate::{boot, ctx};

thread_local! {
    static LOOKUPS: RefCell<Lookups> = RefCell::new(Lookups::default());
}

/// Held by the app so a credential arriving after SPA navigation is still available.
#[derive(Clone, Default)]
pub(crate) enum CredentialIssue {
    #[default]
    Idle,
    Pending,
    Issued(String),
}

/// The order of lookups, their scheduled retry and a waiting sign-out.
#[derive(Debug, Default)]
struct Lookups {
    /// Bumped by each known change of who is signed in.
    generation: u64,
    /// When the scheduled retry may run (milliseconds, the page's clock); 0: none.
    retry_at: f64,
    /// A sign-out waits for a lookup to bring this page a token.
    sign_out_waits: bool,
    /// Route path for which an auth-changing answer just landed; consumed once
    /// by a page-visit refresh so cold/recovered Account mounts do not re-fetch.
    fresh_for_path: Option<String>,
}

/// Identity tuple matching `main.rs`'s `auth` Memo.
fn auth_key(session: Option<&SessionInfo>) -> Option<(Option<(String, String)>, bool)> {
    session.map(|s| (s.user.as_ref().map(|u| (u.id.clone(), u.role.clone())), s.pending))
}

/// How a lookup ended.
enum Asked {
    Answered,
    Failed(ApiError),
    /// A later change of who is signed in made it irrelevant.
    Stale,
    /// Not sent: the server's last `Retry-After` has not passed yet (the
    /// scheduled retry asks then).
    Waiting,
}

impl Lookups {
    /// A known change of who is signed in: lookups started before it no
    /// longer count, and neither does their retry or a waiting sign-out.
    fn change(&mut self) {
        self.generation += 1;
        self.retry_at = 0.0;
        self.sign_out_waits = false;
        self.fresh_for_path = None;
    }

    /// A sign-out waits for the next answer (it needs to know the session).
    fn wait_to_sign_out(&mut self) {
        self.sign_out_waits = true;
    }

    /// The answer to a lookup started at `generation`: `None` if stale, else
    /// whether a waiting sign-out goes on now (a scheduled retry is dropped).
    fn answered(&mut self, generation: u64, fresh_path: Option<String>) -> Option<bool> {
        if generation != self.generation {
            return None;
        }
        self.retry_at = 0.0;
        self.fresh_for_path = fresh_path;
        Some(std::mem::take(&mut self.sign_out_waits))
    }

    /// Whether a page-visit refresh at `now` for `path` should be skipped:
    /// either a Retry-After window is active, or an auth-changing answer just
    /// landed for this exact path (consumed once).
    fn should_skip_visit(&mut self, now: f64, path: &str) -> bool {
        let fresh = self.fresh_for_path.take().as_deref() == Some(path);
        fresh || self.wait(now).is_some()
    }

    /// The lookup started at `generation` was refused at `now`, to be asked
    /// again in `secs`: the deadline to schedule a retry for, unless one at
    /// least as late is scheduled already (or the lookup is stale).
    fn refused(&mut self, generation: u64, now: f64, secs: u32) -> Option<f64> {
        let at = now + f64::from(secs.max(1)) * 1000.0;
        if generation != self.generation || at <= self.retry_at {
            return None;
        }
        self.retry_at = at;
        Some(at)
    }

    /// Seconds until the scheduled retry, if one is scheduled after `now`.
    fn wait(&self, now: f64) -> Option<u32> {
        // Whole seconds of a wait of at most a few minutes: no truncation.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        (self.retry_at > now).then(|| ((self.retry_at - now) / 1000.0).ceil() as u32)
    }

    /// The timer for `at` fired: whether to retry (it is still the latest
    /// deadline, and no answer or change dropped it).
    fn due(&mut self, at: f64) -> bool {
        let due = self.retry_at == at;
        if due {
            self.retry_at = 0.0;
        }
        due
    }
}

/// What failed, for the shell's alert.
#[derive(Clone, Debug)]
pub enum Problem {
    Lookup(ApiError),
    SignOut(ApiError),
}

impl Problem {
    pub fn error(&self) -> &ApiError {
        match self {
            Self::Lookup(e) | Self::SignOut(e) => e,
        }
    }

    /// What the shell says.
    pub fn text(&self) -> String {
        let what = match self {
            Self::Lookup(_) => "Could not check your sign-in.",
            Self::SignOut(_) => "Could not sign out.",
        };
        let e = self.error();
        match e.retry_after {
            Some(secs) => format!("{what} {} Trying again in {secs} s.", e.message),
            None => format!("{what} {}", e.message),
        }
    }
}

/// The shell's Try again for `problem` (shown only when no retry is scheduled).
pub fn retry(problem: &Problem) {
    match problem {
        Problem::Lookup(_) => leptos::task::spawn_local(refresh_session()),
        Problem::SignOut(_) => leptos::task::spawn_local(sign_out()),
    }
}

/// A retained credential can be displayed after a fresh answer for the same sign-in.
pub(crate) async fn verify_credential_session() -> bool {
    let c = ctx();
    let token = move || {
        c.session.with_untracked(|s| {
            s.as_ref()
                .filter(|s| s.user.as_ref().is_some_and(crate::types::User::is_admin))
                .and_then(|s| s.csrf.clone())
        })
    };
    let Some(expected) = token() else { return false };
    matches!(ask().await, Asked::Answered) && token().as_ref() == Some(&expected)
}

/// Re-read `/ui/api/session` where who is signed in did not knowingly change
/// (a page load, a setting changed).
pub async fn refresh_session() {
    let _ = ask().await;
}

/// Re-read `/ui/api/session` when opening a page that shows live usage,
/// skipping the fetch if an auth-changing answer just landed for this route.
pub async fn refresh_for_visit() {
    let path = ctx().path.get_untracked();
    if LOOKUPS.with_borrow_mut(|l| l.should_skip_visit(js_sys::Date::now(), &path)) {
        return;
    }
    let _ = ask().await;
}

/// After a known change of who is signed in (a sign-in or its code step,
/// leaving the code step, an accepted invite or reset, a new password, a
/// session that ended): ask again, and if no answer comes, show nobody
/// rather than the account from before (its token no longer works either).
pub async fn session_changed() {
    LOOKUPS.with_borrow_mut(Lookups::change);
    let c = ctx();
    // The account shown is not the one signed in any more: nobody is shown,
    // and its token is not sent, while the answer is on its way.
    api::set_csrf(None);
    c.service_credential.set(CredentialIssue::Idle);
    // Shown from a definite answer, or (the first lookup failed) from the hint.
    if c.session.with_untracked(|s| shows_someone(s.as_ref())) || boot::remembered() {
        boot::remember(None);
        c.session.set(None);
    }
    if let Asked::Failed(_) = ask().await {
        boot::remember(None);
        c.session.set(None);
    }
}

/// Whether `shown` is an account (signed in, or at its code step).
fn shows_someone(shown: Option<&SessionInfo>) -> bool {
    shown.is_some_and(|s| s.user.is_some() || s.pending)
}

async fn ask() -> Asked {
    let c = ctx();
    let generation = LOOKUPS.with_borrow(|l| l.generation);
    // Every lookup waits out the server's last Retry-After, whoever asks.
    if LOOKUPS.with_borrow(|l| l.wait(js_sys::Date::now())).is_some() {
        return Asked::Waiting;
    }
    let answer = api::get("/ui/api/session").await;
    match answer.and_then(|v| serde_json::from_value::<SessionInfo>(v).map_err(api::unreadable)) {
        Ok(s) => {
            let auth_changed = c.session.with_untracked(|cur| auth_key(cur.as_ref())) != auth_key(Some(&s));
            let fresh_path = auth_changed.then(|| c.path.get_untracked());
            let Some(sign_out_waits) = LOOKUPS.with_borrow_mut(|l| l.answered(generation, fresh_path)) else {
                return Asked::Stale;
            };
            c.problem.set(None);
            if auth_changed
                || c.session.with_untracked(|cur| cur.as_ref().and_then(|cur| cur.csrf.as_ref()) != s.csrf.as_ref())
            {
                c.service_credential.set(CredentialIssue::Idle);
            }
            api::set_csrf(s.csrf.clone());
            // The next first paint shows the same, signed in or out.
            boot::remember(Some(&s));
            c.session.set(Some(s));
            if sign_out_waits {
                leptos::task::spawn_local(logout());
            }
            Asked::Answered
        }
        Err(e) => {
            if LOOKUPS.with_borrow(|l| l.generation) != generation {
                return Asked::Stale;
            }
            let now = js_sys::Date::now();
            if let Some(secs) = e.retry_after
                && let Some(at) = LOOKUPS.with_borrow_mut(|l| l.refused(generation, now, secs))
            {
                set_timeout(
                    move || {
                        if LOOKUPS.with_borrow_mut(|l| l.due(at)) {
                            leptos::task::spawn_local(refresh_session());
                        }
                    },
                    std::time::Duration::from_secs(secs.max(1).into()),
                );
            }
            // The shell shows the scheduled retry, if there is one, whatever
            // this failure was (and so no Try again before it).
            let e = ApiError { retry_after: LOOKUPS.with_borrow(|l| l.wait(now)), ..e };
            // A sign-out waiting for this answer is still what the user asked for.
            let e2 = e.clone();
            let problem =
                if LOOKUPS.with_borrow(|l| l.sign_out_waits) { Problem::SignOut(e2) } else { Problem::Lookup(e2) };
            c.problem.set(Some(problem));
            Asked::Failed(e)
        }
    }
}

/// Sign out with this page's session token, and load the start page afresh
/// only once the server confirmed it; otherwise the shell says why.
pub async fn sign_out() {
    if ctx().session.with_untracked(Option::is_some) {
        return logout().await;
    }
    // No answer yet, so no token: sign out once a lookup has answered (this
    // one, or the retry the shell announces).
    LOOKUPS.with_borrow_mut(Lookups::wait_to_sign_out);
    let c = ctx();
    match ask().await {
        Asked::Failed(e) => c.problem.set(Some(Problem::SignOut(e))),
        // The shell already announces the retry: say it is for the sign-out.
        Asked::Waiting => {
            if let Some(Problem::Lookup(e)) = c.problem.get_untracked() {
                c.problem.set(Some(Problem::SignOut(e)));
            }
        }
        Asked::Answered | Asked::Stale => {}
    }
}

/// With the token of the session shown (none for a pending or no session).
async fn logout() {
    match api::post("/ui/api/logout", &json!({})).await {
        Ok(_) => start_afresh(),
        Err(e) => ctx().problem.set(Some(Problem::SignOut(e))),
    }
}

/// Signed out: load the start page afresh.
fn start_afresh() {
    // Answers to lookups sent before it (an Account refresh) must not bring
    // the old account back while the start page loads.
    LOOKUPS.with_borrow_mut(Lookups::change);
    api::set_csrf(None);
    ctx().service_credential.set(CredentialIssue::Idle);
    boot::remember(None);
    // Nor its page and nav, if the start page is slow to come.
    ctx().session.set(None);
    if let Some(w) = web_sys::window() {
        let _ = w.location().assign("/");
    }
}

/// The user menu (static/menu.js) asks the app to sign out with a
/// cancelable `tunnel-sign-out` event; cancelling it tells the menu the app
/// has taken over.
pub fn listen_for_sign_out() {
    let on_sign_out = Closure::<dyn Fn(web_sys::Event)>::new(|ev: web_sys::Event| {
        ev.prevent_default();
        leptos::task::spawn_local(sign_out());
    });
    if let Some(w) = web_sys::window() {
        let _ = w.add_event_listener_with_callback("tunnel-sign-out", on_sign_out.as_ref().unchecked_ref());
    }
    on_sign_out.forget();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(retry_after: Option<u32>) -> ApiError {
        ApiError {
            status: 429,
            code: "rate_limited".into(),
            message: "Too many sign-in checks from here; wait a moment.".into(),
            retry_after,
        }
    }

    /// This file without its tests (so no check below matches itself).
    fn source(file: &'static str) -> &'static str {
        &file[..file.find("#[cfg(test)]").unwrap_or(file.len())]
    }

    /// The body of `fn name` in `src`.
    fn body<'a>(src: &'a str, name: &str) -> &'a str {
        let start = src.find(name).unwrap_or_else(|| panic!("{name}"));
        let rest = &src[start..];
        &rest[..rest.find("\n}\n").unwrap()]
    }

    #[test]
    fn the_shell_says_what_failed_and_when_it_retries() {
        assert_eq!(
            Problem::Lookup(refused(Some(42))).text(),
            "Could not check your sign-in. Too many sign-in checks from here; wait a moment. Trying again in 42 s."
        );
        assert_eq!(
            Problem::Lookup(refused(None)).text(),
            "Could not check your sign-in. Too many sign-in checks from here; wait a moment."
        );
        let e = ApiError { status: 403, code: "csrf".into(), message: "Reload the page.".into(), retry_after: None };
        assert_eq!(Problem::SignOut(e).text(), "Could not sign out. Reload the page.");
    }

    #[test]
    fn only_an_answer_changes_who_is_shown_as_signed_in() {
        let src = source(include_str!("session.rs"));
        let ask = body(src, "async fn ask()");
        // Every failure is kept as one (no `.ok()` turning it into "signed out").
        assert!(!ask.contains(".ok()") && !ask.contains("session.set(None)") && !ask.contains("remember(None)"));
        let failure = &ask[ask.find("Err(e) =>").unwrap()..];
        assert!(!failure.contains("session.set") && !failure.contains("remember(") && !failure.contains("set_csrf"));
        assert!(failure.contains("c.problem.set(Some(problem))"));
        assert!(failure.contains(
            "if LOOKUPS.with_borrow(|l| l.sign_out_waits) { Problem::SignOut(e2) } else { Problem::Lookup(e2) }"
        ));
        // Retries go through `Lookups` (tested below), at the server's time.
        assert!(
            failure.contains("l.refused(generation, now, secs)") && failure.contains("let now = js_sys::Date::now();")
        );
        assert!(failure.contains("l.due(at)") && failure.contains("from_secs(secs.max(1).into())"));
        let success = &ask[ask.find("Ok(s) =>").unwrap()..ask.find("Err(e) =>").unwrap()];
        let stale = success.find("return Asked::Stale").unwrap();
        assert!(stale < success.find("c.problem.set(None)").unwrap(), "a stale answer changes nothing");
        assert!(success.contains("api::set_csrf(s.csrf.clone())"));
        // A known change of who is signed in forgets the old account when no answer comes.
        let changed = body(src, "pub async fn session_changed()");
        let asked = changed.find("if let Asked::Failed(_) = ask().await").unwrap();
        assert!(changed.find("Lookups::change").unwrap() < asked);
        // Before the lookup: the old token and account are gone (a slow answer shows nobody) …
        let before = &changed[..asked];
        for forget in [
            "api::set_csrf(None)",
            "shows_someone(s.as_ref())) || boot::remembered()",
            "boot::remember(None)",
            "c.session.set(None)",
        ] {
            assert!(before.contains(forget), "{forget}");
        }
        // … and without an answer nobody is shown, signed out included.
        let after = &changed[asked..];
        assert!(after.contains("Asked::Failed(_)") && after.contains("c.session.set(None)"));
        // No request while the server's Retry-After runs, whoever asks.
        let gate = ask.find("l.wait(js_sys::Date::now())").unwrap();
        assert!(gate < ask.find("api::get(\"/ui/api/session\")").unwrap());
        assert!(
            failure.contains("retry_after: LOOKUPS.with_borrow(|l| l.wait(now))"),
            "the shell's retry follows the schedule"
        );
    }

    fn shown(json: serde_json::Value) -> SessionInfo {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn an_account_or_its_code_step_is_forgotten_at_a_change_but_signed_out_is_nobody_already() {
        assert!(!shows_someone(None));
        assert!(!shows_someone(Some(&shown(json!({ "user": null, "csrf": null })))));
        assert!(shows_someone(Some(&shown(json!({ "user": null, "pending": true, "csrf": null })))));
        let user = json!({ "id": "u1", "username": "ann", "role": "member" });
        assert!(shows_someone(Some(&shown(json!({ "user": user, "csrf": "t" })))));
    }

    #[test]
    fn while_a_retry_is_scheduled_every_lookup_waits_and_the_shell_shows_the_time_left() {
        let mut l = Lookups::default();
        assert_eq!(l.wait(0.0), None);
        let g = l.generation;
        let at = l.refused(g, 10_000.0, 30).unwrap();
        assert_eq!(l.wait(10_000.0), Some(30));
        assert_eq!(l.wait(25_500.0), Some(15), "rounded up");
        assert_eq!(l.wait(at), None, "due");
        assert!(l.due(at));
        assert_eq!(l.wait(0.0), None);
        // A change (a new sign-in has its own budget) asks at once.
        l.refused(g, 0.0, 30).unwrap();
        l.change();
        assert_eq!(l.wait(0.0), None);
    }

    #[test]
    fn answers_to_lookups_from_before_a_change_of_who_is_signed_in_do_not_count() {
        let mut l = Lookups::default();
        let before = l.generation;
        l.change();
        assert_eq!(l.answered(before, Some("/account".into())), None, "account A's late answer after B signed in");
        assert!(!l.should_skip_visit(0.0, "/account"), "stale answer must not skip visit refresh");
        assert_eq!(l.refused(before, 0.0, 30), None, "nor its refusal");
        assert_eq!(l.answered(l.generation, Some("/account".into())), Some(false));
        assert!(l.should_skip_visit(0.0, "/account"));
        assert!(!l.should_skip_visit(0.0, "/account"), "consumed once");
    }

    #[test]
    fn a_retry_waits_for_the_latest_deadline_and_ends_with_an_answer_or_a_change() {
        let mut l = Lookups::default();
        let g = l.generation;
        let short = l.refused(g, 1_000.0, 5).unwrap();
        let long = l.refused(g, 2_000.0, 40).unwrap();
        assert_eq!((short, long), (6_000.0, 42_000.0));
        assert_eq!(l.refused(g, 3_000.0, 10), None, "an earlier deadline schedules nothing");
        assert!(!l.due(short), "the older timer does not ask before the later Retry-After");
        assert!(l.due(long));
        assert!(!l.due(long), "once");
        // An answer, or a change, drops a scheduled retry.
        let at = l.refused(g, 0.0, 0).unwrap();
        assert_eq!(at, 1_000.0, "at least a second");
        l.answered(g, None);
        assert!(!l.due(at));
        let at = l.refused(g, 0.0, 5).unwrap();
        l.change();
        assert!(!l.due(at));
    }

    #[test]
    fn a_sign_out_waiting_for_a_token_goes_on_with_the_next_answer_only() {
        let mut l = Lookups::default();
        l.wait_to_sign_out();
        let g = l.generation;
        assert!(l.refused(g, 0.0, 30).is_some(), "the lookup it needed was refused");
        assert_eq!(l.answered(g, Some("/account".into())), Some(true), "the retry's answer signs out");
        assert_eq!(l.answered(g, None), Some(false), "once");
        l.wait_to_sign_out();
        l.change();
        assert_eq!(l.answered(l.generation, None), Some(false), "signing in again drops it");
    }

    #[test]
    fn account_skips_redundant_refresh_only_on_fresh_route_mounts() {
        let mut l = Lookups::default();
        let g = l.generation;
        // Warm refresh with unchanged auth does not skip a subsequent visit refresh.
        assert_eq!(l.answered(g, None), Some(false));
        assert!(!l.should_skip_visit(0.0, "/account"));
        // Cold load / startup recovery on /account skips the immediate visit refresh once.
        assert_eq!(l.answered(g, Some("/account".into())), Some(false));
        assert!(l.should_skip_visit(0.0, "/account"));
        assert!(!l.should_skip_visit(0.0, "/account"));
        // Auth change clears any unconsumed freshness.
        assert_eq!(l.answered(g, Some("/account".into())), Some(false));
        l.change();
        assert!(!l.should_skip_visit(0.0, "/account"));

        // auth_key distinguishes None, signed-out, pending, user id and role,
        // while ignoring traffic/totp-only refreshes for the same user.
        let signed_out = shown(json!({ "user": null, "csrf": null }));
        let pending = shown(json!({ "user": null, "pending": true, "csrf": null }));
        let ann = shown(json!({ "user": { "id": "u1", "username": "ann", "role": "member" }, "csrf": "t1" }));
        let ann_fresh =
            shown(json!({ "user": { "id": "u1", "username": "ann", "role": "member", "totp": true }, "csrf": "t2" }));
        let ann_admin = shown(json!({ "user": { "id": "u1", "username": "ann", "role": "admin" }, "csrf": "t2" }));
        assert_ne!(auth_key(None), auth_key(Some(&signed_out)));
        assert_ne!(auth_key(Some(&signed_out)), auth_key(Some(&pending)));
        assert_ne!(auth_key(Some(&signed_out)), auth_key(Some(&ann)));
        assert_eq!(auth_key(Some(&ann)), auth_key(Some(&ann_fresh)));
        assert_ne!(auth_key(Some(&ann)), auth_key(Some(&ann_admin)));

        // Full route lifecycle sequence:
        // 1. Cold /account startup 429 -> retry succeeds -> Account visit skips immediate re-fetch.
        let mut flow = Lookups::default();
        let g = flow.generation;
        let at = flow.refused(g, 1_000.0, 15).unwrap();
        assert!(flow.should_skip_visit(5_000.0, "/account"), "Retry-After still active");
        assert!(flow.due(at));
        assert_eq!(flow.answered(g, Some("/account".into())), Some(false));
        assert!(flow.should_skip_visit(16_000.0, "/account"), "recovered /account mount skips immediate re-fetch");
        // 2. Navigating to /tunnels then back to /account refreshes live traffic.
        assert!(!flow.should_skip_visit(17_000.0, "/account"));
        // 3. TOTP/email mutation on /account refreshes with same auth -> subsequent visit still refreshes.
        assert_eq!(flow.answered(g, None), Some(false));
        assert!(!flow.should_skip_visit(18_000.0, "/account"));
        // 4. Cold /tunnels startup records "/tunnels" -> later navigation to /account refreshes.
        let mut cold_tunnels = Lookups::default();
        assert_eq!(cold_tunnels.answered(cold_tunnels.generation, Some("/tunnels".into())), Some(false));
        assert!(!cold_tunnels.should_skip_visit(1_000.0, "/account"));

        // Wiring invariant: Account uses refresh_for_visit instead of unconditional refresh_session.
        let account = body(source(include_str!("account.rs")), "pub fn Account(");
        assert!(account.contains("crate::session::refresh_for_visit().await"));
    }

    #[test]
    fn known_changes_of_who_is_signed_in_use_session_changed() {
        for (file, src, calls) in [
            ("auth.rs", include_str!("auth.rs"), 4),
            ("ui.rs", include_str!("ui.rs"), 1),
            ("pages.rs", include_str!("pages.rs"), 1),
            ("account.rs", include_str!("account.rs"), 1),
        ] {
            let src = source(src);
            assert_eq!(src.matches("session_changed().await").count(), calls, "{file}");
        }
        let auth = source(include_str!("auth.rs"));
        assert!(!auth.contains("refresh_session()"), "every refresh in sign-in is a change");
        let password = body(source(include_str!("account.rs")), "let change_password");
        assert!(password.contains("session_changed().await"));
    }

    #[test]
    fn sign_out_needs_the_servers_confirmation_and_the_menu_hands_it_to_the_app() {
        let src = source(include_str!("session.rs"));
        let out = body(src, "pub async fn sign_out()");
        assert!(out.contains("if ctx().session.with_untracked(Option::is_some) {\n        return logout().await;"));
        assert!(out.find("Lookups::wait_to_sign_out").unwrap() < out.find("ask().await").unwrap());
        assert!(out.contains("Asked::Failed(e) => c.problem.set(Some(Problem::SignOut(e)))"));
        assert!(out.contains("Asked::Waiting =>") && out.contains("c.problem.set(Some(Problem::SignOut(e)))"));
        let logout = body(src, "async fn logout()");
        assert!(logout.contains("api::post(\"/ui/api/logout\""));
        assert!(
            logout.contains("Ok(_) => start_afresh()")
                && logout.contains("Err(e) => ctx().problem.set(Some(Problem::SignOut(e)))")
        );
        let afresh = body(src, "fn start_afresh()");
        assert!(afresh.contains("assign(\"/\")"));
        let gone = afresh.find("boot::remember(None)").unwrap();
        for drop in ["Lookups::change", "api::set_csrf(None)"] {
            assert!(afresh.find(drop).unwrap() < gone, "{drop}");
        }
        let cleared = afresh.find("ctx().session.set(None)").unwrap();
        assert!(gone < cleared && cleared < afresh.find("assign(\"/\")").unwrap(), "forgotten, then nobody shown");
        let ask = body(src, "async fn ask()");
        assert!(ask.contains("if sign_out_waits {\n                leptos::task::spawn_local(logout());"));
        let listen = body(src, "pub fn listen_for_sign_out()");
        assert!(listen.contains("ev.prevent_default()") && listen.contains("\"tunnel-sign-out\""));
        let menu = include_str!("../static/menu.js");
        assert!(menu.contains("new Event(\"tunnel-sign-out\", { cancelable: true })"));
        let app = source(include_str!("main.rs"));
        assert!(app.contains("session::listen_for_sign_out();"));
    }

    #[test]
    fn without_an_answer_no_page_is_routed_and_the_shell_offers_a_retry() {
        let app = source(include_str!("main.rs"));
        assert!(app.contains("c.session.with_untracked(Option::is_some).then(|| pages::route(c.path.get()))"));
        let shell = source(include_str!("ui.rs"));
        let alert = &shell[shell.find("<div role=\"alert\">{move || c.problem.get()").expect("the shell's alert")..];
        let alert = &alert[..alert.find("})}</div>").unwrap()];
        assert!(alert.contains("{p.text()}"));
        assert!(alert.contains("p.error().retry_after.is_none().then("), "the button only when no retry is scheduled");
        assert!(alert.contains("on:click=move |_| crate::session::retry(&p)>\"Try again\"</button>"));
    }
}
