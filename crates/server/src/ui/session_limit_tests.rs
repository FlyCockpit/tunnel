//! `GET /ui/api/session` budgets: signed-in browsers per session (so a team
//! behind one address is not throttled by its own address), lookups without
//! a session per address, a per-address ceiling over both, and refusals that
//! say when to retry.

use super::*;

const PER_MIN: usize = 120;

async fn session(state: &Arc<AppState>, b: &mut Browser) -> Resp {
    b.call(state, "GET", "/ui/api/session", None).await
}

/// Ask until refused; returns how many were answered and the refusal.
async fn until_refused(state: &Arc<AppState>, b: &mut Browser, at_most: usize) -> (usize, Resp) {
    for answered in 0..=at_most {
        let r = session(state, b).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            return (answered, r);
        }
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }
    panic!("never refused after {at_most}");
}

fn says_when_to_retry(r: &Resp) {
    assert_eq!(r.body["error"]["code"], "rate_limited");
    let secs: u64 = r.retry_after.as_deref().expect("Retry-After").parse().unwrap();
    assert!((1..=60).contains(&secs), "{secs}");
}

#[tokio::test]
async fn signed_in_browsers_behind_one_address_each_have_their_own_budget() {
    let state = state();
    let mut owner = owner(&state).await;
    let mut ann = member(&state, &mut owner, "ann", 1).await;
    // Signed-out visitors from the same address use up theirs …
    let (answered, refused) = until_refused(&state, &mut Browser::new(1), PER_MIN).await;
    assert_eq!(answered, PER_MIN);
    says_when_to_retry(&refused);
    // … an unknown cookie counts as signed out …
    let mut stale = Browser::new(1);
    stale.cookie = Some(format!("{}={}", crate::edge::headers::UI_COOKIE, "a".repeat(43)));
    let r = session(&state, &mut stale).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // … while the signed-in colleagues there still get theirs.
    let r = session(&state, &mut ann).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["user"]["username"], "ann");
    let (answered, refused) = until_refused(&state, &mut owner, PER_MIN).await;
    assert!(answered >= PER_MIN - 5, "{answered}");
    says_when_to_retry(&refused);
    // One session's budget is its own: ann is still answered.
    let r = session(&state, &mut ann).await;
    assert_eq!(r.body["user"]["username"], "ann");
    // A second sign-in of the same person is a new session with its own budget.
    let mut again = Browser::new(1);
    let r = again
        .call(&state, "POST", "/ui/api/login", Some(json!({ "username": "olivia", "password": "olivia-password" })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(session(&state, &mut again).await.body["user"]["username"], "olivia");
    // Another address's signed-out visitors are unaffected.
    assert_eq!(session(&state, &mut Browser::new(2)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn the_address_ceiling_holds_signed_in_lookups_too() {
    let state = state();
    let mut owner = owner(&state).await;
    let mut ann = member(&state, &mut owner, "ann", 1).await;
    let ip: std::net::IpAddr = "203.0.113.1".parse().unwrap();
    while state.ui.session_lookup.address(ip).is_ok() {}
    for b in [&mut owner, &mut ann] {
        let r = session(&state, b).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
        says_when_to_retry(&r);
    }
    assert_eq!(session(&state, &mut Browser::new(2)).await.status, StatusCode::OK);
}
