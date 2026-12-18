use super::auth::*;
use super::foreground::*;
use super::lifecycle::*;
use super::links::*;
use super::output::*;
use super::registry::{Shared, load_shared, persisted_share_token, shared_path};
use crate::ipc::{Request, Response, Status};
use crate::login::Login;
use crate::paths::Paths;
use crate::state::{Persisted, write_atomic};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
fn test_paths(name: &str) -> Paths {
    let dir = std::env::temp_dir().join(format!("tunnel-{name}-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    Paths::at(dir)
}

#[tokio::test]
async fn logout_removes_a_malformed_login_without_claiming_revocation() {
    let paths = test_paths("logout-malformed");
    let login = paths.dir.join("login.json");
    for bytes in [b"{broken".as_slice(), b"{}", b"null"] {
        std::fs::write(&login, bytes).unwrap();
        assert!(Login::load_at(&login).is_err());
        let message = logout_at(&login).await.unwrap().unwrap();
        assert!(!login.exists());
        assert!(message.contains("local login was removed"));
        assert!(message.contains("did not confirm the revocation"));
        assert!(message.contains("machine's login may still be valid"));
        assert!(message.contains("remove it under Machines in the web UI"));
    }
    assert!(logout_at(&login).await.unwrap().is_none());
    // Removal failures must still be reported.
    std::fs::create_dir(&login).unwrap();
    assert!(logout_at(&login).await.is_err());
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn share_json_shape() {
    let link = LinkOutput {
        port: 3000,
        url: "https://x/".into(),
        connected: true,
        id: Some("lnk".into()),
        expires_at: Some(5),
        single_use: Some(true),
        login_url: None,
    };
    let shown = ShareOutput {
        tunnel: "t".into(),
        name: None,
        mode: "link".into(),
        expires_at: 9,
        never_expires: false,
        username: None,
        traffic_limited: false,
        links: vec![link],
        open_url: None,
    };
    assert_eq!(
        serde_json::to_value(&shown).unwrap(),
        json!({"tunnel":"t","mode":"link","expires_at":9,"links":[
                {"port":3000,"url":"https://x/","connected":true,"id":"lnk","expires_at":5,"single_use":true}]})
    );
    let public = LinkOutput {
        port: 80,
        url: "https://80-t.example/".into(),
        connected: false,
        id: None,
        expires_at: None,
        single_use: None,
        login_url: crate::ipc::login_url("80-t.example"),
    };
    let shown = ShareOutput {
        tunnel: "t".into(),
        name: Some("Checkout redesign".into()),
        mode: "password".into(),
        expires_at: 9,
        never_expires: true,
        username: Some("bob".into()),
        traffic_limited: true,
        links: vec![public],
        open_url: None,
    };
    assert_eq!(
        serde_json::to_value(&shown).unwrap(),
        json!({"tunnel":"t","name":"Checkout redesign","mode":"password","expires_at":9,"never_expires":true,"username":"bob","traffic_limited":true,"links":[
                {"port":80,"url":"https://80-t.example/","connected":false,
                 "login_url":"https://example/__login?to=80-t&next=%2F"}]})
    );
}

#[test]
fn human_durations() {
    assert_eq!(human_duration(0), "0s");
    assert_eq!(human_duration(45), "45s");
    assert_eq!(human_duration(3600), "1h");
    assert_eq!(human_duration(5400), "1h30m");
    assert_eq!(human_duration(2 * 86_400 + 60), "2d1m");
}

/// A link-mode share of a tunnel that lives until `expires_at`, with one
/// access link that works for `link_s`.
fn link_share(expires_at: i64, link_s: u64, now: u64) -> ShareOutput {
    ShareOutput {
        tunnel: "ab12cd3efg".into(),
        name: None,
        mode: "link".into(),
        expires_at,
        never_expires: expires_at == NEVER_EXPIRES,
        username: None,
        traffic_limited: false,
        links: vec![LinkOutput {
            port: 3000,
            url: "https://3000-ab12cd3efg.example/".into(),
            connected: true,
            id: Some("lk1".into()),
            expires_at: Some(now as i64 + link_s as i64),
            single_use: Some(true),
            login_url: None,
        }],
        open_url: None,
    }
}

#[test]
fn plain_text_states_the_tunnel_lifetime_and_the_link_lifetime_separately() {
    let now = 1_000_000u64;
    let eight_hours = now as i64 + 8 * 3600;
    // A default background share: the tunnel lives 8h, the one-time link 1h.
    let lines = share_lines(&link_share(eight_hours, LINK_TTL_S, now), None, now);
    assert!(lines.iter().any(|l| l == "Tunnel expires in 8h."), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("(works once, within 60 min)")), "{lines:?}");
    assert_eq!(lines.iter().filter(|l| l.starts_with("Tunnel expires")).count(), 1, "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("Share: ab12cd3efg")), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "Stop sharing: tunnel unshare ab12cd3efg");
    // --link-ttl changes only the link's lifetime, never the tunnel's.
    let lines = share_lines(&link_share(eight_hours, 30 * 60, now), None, now);
    assert!(lines.iter().any(|l| l == "Tunnel expires in 8h."), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("(works once, within 30 min)")), "{lines:?}");
    // A link capped to the tunnel's remaining life is stated in minutes too.
    let lines = share_lines(&link_share(now as i64 + 900, 895, now), None, now);
    assert!(lines.iter().any(|l| l == "Tunnel expires in 15m."), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("(works once, within 14.9 min)")), "{lines:?}");
    // --ttl never: the tunnel's own line replaces the expiry.
    let lines = share_lines(&link_share(NEVER_EXPIRES, LINK_TTL_S, now), None, now);
    assert!(lines.iter().any(|l| l == "This tunnel never expires."), "{lines:?}");
    assert!(!lines.iter().any(|l| l.starts_with("Tunnel expires")), "{lines:?}");
}

#[test]
fn the_tunnel_lifetime_line_rounds_to_the_nearest_minute_but_keeps_seconds() {
    let now = 1_000_000u64;
    let expires_in = |s: u64| share_lines(&link_share(now as i64 + s as i64, 895, now), None, now);
    // A tunnel just created with `--ttl 8h` still reads 8h a few seconds later.
    for s in [8 * 3600, 8 * 3600 - 2, 8 * 3600 - 29] {
        let lines = expires_in(s);
        assert!(lines.iter().any(|l| l == "Tunnel expires in 8h."), "{s}: {lines:?}");
    }
    // Past half a minute it reads the neighbouring minute instead of `7h59m58s`.
    assert!(expires_in(8 * 3600 - 90).iter().any(|l| l == "Tunnel expires in 7h59m."));
    // Seconds under a minute are kept; longer lifetimes round to the nearest minute.
    assert!(expires_in(45).iter().any(|l| l == "Tunnel expires in 45s."));
    assert!(expires_in(15 * 60 + 20).iter().any(|l| l == "Tunnel expires in 15m."));
    assert!(expires_in(15 * 60 + 40).iter().any(|l| l == "Tunnel expires in 16m."));
}

#[test]
fn foreground_modes_state_their_own_lifetime_once() {
    let now = 1_000_000u64;
    let eight_hours = now as i64 + 8 * 3600;
    let lines = share_lines(&link_share(eight_hours, 895, now), Some(&Foreground { duration_s: Some(1800) }), now);
    assert!(lines.iter().any(|l| l == "Sharing for 30m; Ctrl-C stops sharing sooner."), "{lines:?}");
    assert!(!lines.iter().any(|l| l.starts_with("Tunnel expires")), "{lines:?}");
    // A never-expiring tunnel stays silent about expiry under --for too.
    let lines =
        share_lines(&link_share(NEVER_EXPIRES, LINK_TTL_S, now), Some(&Foreground { duration_s: Some(1800) }), now);
    assert!(lines.iter().any(|l| l == "Sharing for 30m; Ctrl-C stops sharing sooner."), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("expires")), "{lines:?}");
    // --until-exit takes its lifetime from --ttl, so that expiry is named too.
    let until_exit = Foreground { duration_s: None };
    let lines = share_lines(&link_share(eight_hours, 895, now), Some(&until_exit), now);
    assert!(
        lines.iter().any(|l| l == "Sharing until this command exits (tunnel expires in 8h); Ctrl-C stops sharing."),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("Tunnel expires")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("(works once, within 14.9 min)")), "{lines:?}");
    // The expiry keeps the same rounding as the background line.
    let lines = share_lines(&link_share(now as i64 + 8 * 3600 - 29, 895, now), Some(&until_exit), now);
    assert!(
        lines.iter().any(|l| l == "Sharing until this command exits (tunnel expires in 8h); Ctrl-C stops sharing."),
        "{lines:?}"
    );
    // --until-exit --ttl never: only the foreground condition remains.
    let lines = share_lines(&link_share(NEVER_EXPIRES, LINK_TTL_S, now), Some(&until_exit), now);
    assert!(lines.iter().any(|l| l == "Sharing until this command exits; Ctrl-C stops sharing."), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("tunnel expires")), "{lines:?}");
    assert!(!lines.iter().any(|l| l == "This tunnel never expires."), "{lines:?}");
}

/// A daemon serving `tunnel_id` (feature `expect` if `expect`) that
/// answers like the real one and counts the Stops it accepts.
async fn status_daemon(paths: &Paths, tunnel_id: &str, expect: bool) -> Arc<AtomicUsize> {
    use tokio::io::BufReader;
    use tunnel_protocol::{read_json_line, write_json_line};
    let stops = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let (count, id) = (stops.clone(), tunnel_id.to_string());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (count, id) = (count.clone(), id.clone());
            tokio::spawn(async move {
                let (rd, mut wr) = stream.into_split();
                let mut rd = BufReader::new(rd);
                let mut buf = String::new();
                while let Ok(Some(req)) = read_json_line::<_, Request>(&mut rd, &mut buf).await {
                    let features = if expect { vec!["target".into(), "expect".into()] } else { vec![] };
                    let status = Status { tunnel_id: Some(id.clone()), features, ..Status::stopped() };
                    let resp = match req {
                        Request::Stop { expect: Some(e) } if e.tunnel_id != id => {
                            Response::Error { message: crate::daemon::NOT_SERVING.into() }
                        }
                        Request::Stop { .. } => {
                            count.fetch_add(1, Ordering::SeqCst);
                            Response::Status { status }
                        }
                        _ => Response::Status { status },
                    };
                    let _ = write_json_line(&mut wr, &resp).await;
                }
            });
        }
    });
    stops
}

/// An API that answers one request with 204.
async fn api_204() -> (String, tokio::task::JoinHandle<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
        String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or_default().to_string()
    });
    (api, peer)
}

fn save_shared(paths: &Paths, tunnel_id: &str, api: &str) -> Shared {
    let shared = Shared {
        tunnel_id: tunnel_id.into(),
        api: api.into(),
        token: Some(format!("{tunnel_id}-token")),
        ..Shared::default()
    };
    write_atomic(&shared_path(paths), &serde_json::to_vec(&shared).unwrap(), 0o600).unwrap();
    shared
}

fn test_login(api: String) -> anyhow::Result<Option<Login>> {
    Ok(Some(Login { name: "test".into(), api, server: String::new(), token: String::new() }))
}

#[tokio::test]
async fn unshare_deletes_the_tunnel_and_stops_only_its_own_daemon() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    for (daemon_serves, expect, stopped) in [("shared", true, 1), ("other", true, 0), ("shared", false, 0)] {
        let paths = test_paths("unshare");
        let stops = status_daemon(&paths, daemon_serves, expect).await;
        let (api, peer) = api_204().await;
        let shared = save_shared(&paths, "shared", &api);
        assert!(unshare_tunnel(&paths, &shared, test_login(api), true).await);
        assert_eq!(peer.await.unwrap(), "DELETE /v1/tunnels/shared HTTP/1.1");
        assert!(load_shared(&paths).is_none());
        assert_eq!(stops.load(Ordering::SeqCst), stopped, "daemon serving {daemon_serves}, expect {expect}");
        std::fs::remove_dir_all(&paths.dir).unwrap();
    }
}

#[tokio::test]
async fn unshare_stops_the_daemon_before_deleting_the_tunnel() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tunnel_protocol::{read_json_line, write_json_line};
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let paths = test_paths("unshare-order");
    let deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped_after_delete = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // The API notes when the DELETE arrives.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let flag = deleted.clone();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).await.unwrap();
        flag.store(true, Ordering::SeqCst);
        stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
    });
    // The daemon notes whether its Stop came after the DELETE.
    let sock = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let (flag, late) = (deleted.clone(), stopped_after_delete.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = sock.accept().await {
            let (rd, mut wr) = stream.into_split();
            let mut rd = BufReader::new(rd);
            let mut buf = String::new();
            while let Ok(Some(req)) = read_json_line::<_, Request>(&mut rd, &mut buf).await {
                if matches!(req, Request::Stop { .. }) && flag.load(Ordering::SeqCst) {
                    late.store(true, Ordering::SeqCst);
                }
                let status =
                    Status { tunnel_id: Some("shared".into()), features: vec!["expect".into()], ..Status::stopped() };
                let _ = write_json_line(&mut wr, &Response::Status { status }).await;
            }
        }
    });
    let shared = save_shared(&paths, "shared", &api);
    assert!(unshare_tunnel(&paths, &shared, test_login(api), true).await);
    peer.await.unwrap();
    assert!(deleted.load(Ordering::SeqCst));
    assert!(!stopped_after_delete.load(Ordering::SeqCst), "Stop must reach the daemon before the DELETE");
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[tokio::test]
async fn unshare_waits_for_an_exiting_daemon_before_removing_its_state() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let paths = test_paths("unshare-exiting");
    let (api, peer) = api_204().await;
    let shared = save_shared(&paths, "shared", &api);
    let left = Persisted { tunnel_id: Some("shared".into()), revoked: true, ..Persisted::default() };
    left.save(&paths.state_file).unwrap();
    // A daemon that has closed its socket but still holds its lock for a moment.
    let lock = crate::daemon::lock_daemon(&paths).unwrap().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        drop(lock);
    });
    assert!(unshare_tunnel(&paths, &shared, test_login(api), true).await);
    release.join().unwrap();
    peer.await.unwrap();
    assert!(!paths.state_file.exists(), "the exited daemon's state is removed");
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[tokio::test]
async fn unshare_keeps_a_newer_share_and_state_that_is_not_its_own() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let paths = test_paths("unshare-newer");
    let (api, peer) = api_204().await;
    let old =
        Shared { tunnel_id: "old".into(), api: api.clone(), token: Some("old-token".into()), ..Shared::default() };
    save_shared(&paths, "newer", &api);
    let state = Persisted { tunnel_id: Some("newer".into()), token: "newer-token".into(), ..Persisted::default() };
    state.save(&paths.state_file).unwrap();
    // No daemon is running: the newer share's state and record stay.
    assert!(unshare_tunnel(&paths, &old, test_login(api.clone()), true).await);
    assert_eq!(peer.await.unwrap(), "DELETE /v1/tunnels/old HTTP/1.1");
    assert_eq!(load_shared(&paths).unwrap().tunnel_id, "newer");
    assert!(paths.state_file.exists());
    // Its own state is removed, so nothing restarts the deleted tunnel.
    let (api, peer) = api_204().await;
    let newer = save_shared(&paths, "newer", &api);
    assert!(unshare_tunnel(&paths, &newer, test_login(api), true).await);
    peer.await.unwrap();
    assert!(!paths.state_file.exists() && load_shared(&paths).is_none());
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[tokio::test]
async fn daemon_ended_reports_gone_revoked_and_other_tunnels() {
    let paths = test_paths("ended");
    let shared = |id: &str| Shared {
        tunnel_id: id.into(),
        api: String::new(),
        token: Some(format!("{id}-token")),
        ..Shared::default()
    };
    assert_eq!(daemon_ended(&paths, &shared("shared")).await, Some(1));
    let revoked = Persisted { revoked: true, ..Persisted::default() };
    revoked.save(&paths.state_file).unwrap();
    assert_eq!(daemon_ended(&paths, &shared("shared")).await, Some(tunnel_protocol::EXIT_REVOKED));
    let _stops = status_daemon(&paths, "shared", true).await;
    assert_eq!(daemon_ended(&paths, &shared("shared")).await, None);
    assert_eq!(daemon_ended(&paths, &shared("mine")).await, Some(tunnel_protocol::EXIT_REPLACED));
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[tokio::test]
async fn daemon_ended_before_welcome_goes_by_the_saved_token() {
    use tokio::io::BufReader;
    use tunnel_protocol::{read_json_line, write_json_line};
    let paths = test_paths("ended-pending");
    // A daemon still connecting (no tunnel id yet).
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (rd, mut wr) = stream.into_split();
            let _ = read_json_line::<_, Request>(&mut BufReader::new(rd), &mut String::new()).await;
            let _ = write_json_line(&mut wr, &Response::Status { status: Status::stopped() }).await;
        }
    });
    let shared = Shared {
        tunnel_id: "shared".into(),
        api: String::new(),
        token: Some("shared-token".into()),
        ..Shared::default()
    };
    Persisted { token: "shared-token".into(), ..Persisted::default() }.save(&paths.state_file).unwrap();
    assert_eq!(daemon_ended(&paths, &shared).await, None);
    Persisted { token: "other-token".into(), ..Persisted::default() }.save(&paths.state_file).unwrap();
    assert_eq!(daemon_ended(&paths, &shared).await, Some(tunnel_protocol::EXIT_REPLACED));
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn foreground_end_follows_the_earlier_of_timer_and_server_expiry() {
    let now = 1_000_000;
    let end = End { created: Instant::now(), duration_s: 3600, expires_at: now as i64 + 3600 };
    let left = end.remaining(now);
    assert!(left <= Duration::from_secs(3598) && left > Duration::from_secs(3590), "{left:?}");
    assert!(!end.is_due(now));
    // A slow create response: the server's expiry comes first.
    let late = End { created: Instant::now(), duration_s: 3600, expires_at: now as i64 + 3570 };
    assert_eq!(late.remaining(now), Duration::from_secs(3568));
    assert!(late.is_due(now + 3560));
    assert_eq!(late.remaining(now + 4000), Duration::ZERO);
}

#[test]
fn reused_share_uses_persisted_token_only_for_the_same_tunnel() {
    let state =
        || Persisted { tunnel_id: Some("shared".into()), token: "persisted-token".into(), ..Persisted::default() };
    let mut shared = Shared { tunnel_id: "shared".into(), api: String::new(), token: None, ..Shared::default() };
    assert!(persisted_share_token(&shared, Some(state())).as_deref() == Some("persisted-token"));
    shared.tunnel_id = "other".into();
    assert!(persisted_share_token(&shared, Some(state())).is_none());
    assert!(persisted_share_token(&shared, None).is_none());
}

#[test]
fn pending_share_reuses_only_its_saved_token_before_welcome() {
    let shared = Shared {
        tunnel_id: "shared".into(),
        api: String::new(),
        token: Some("pending-token".into()),
        ..Shared::default()
    };
    let state = || Persisted { token: "pending-token".into(), ..Persisted::default() };
    assert!(persisted_share_token(&shared, Some(state())).as_deref() == Some("pending-token"));
    let mut other = state();
    other.token = "other-token".into();
    assert!(persisted_share_token(&shared, Some(other)).is_none());
    let mut other = state();
    other.tunnel_id = Some("other".into());
    assert!(persisted_share_token(&shared, Some(other)).is_none());
    let without_token: Shared = serde_json::from_value(json!({ "tunnel_id": "shared", "api": "" })).unwrap();
    assert!(persisted_share_token(&without_token, Some(state())).is_none());
}

#[test]
fn share_and_link_require_the_daemon_to_serve_the_shared_tunnel() {
    let mut status = Status::stopped();
    status.tunnel_id = Some("other".into());
    assert!(require_shared_tunnel(&status, "shared").is_err());
    status.tunnel_id = Some("shared".into());
    assert!(require_shared_tunnel(&status, "shared").is_ok());
}

#[test]
fn share_and_link_allow_a_pending_tunnel_id() {
    let mut status = Status::stopped();
    status.state = crate::ipc::ConnState::Connecting;
    assert!(require_shared_tunnel(&status, "shared").is_ok());
}

#[test]
fn link_requires_persisted_shared_target_before_welcome() {
    let dir = std::env::temp_dir().join(format!("tunnel-link-target-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let paths = Paths::at(dir);
    let mut shared = Shared {
        tunnel_id: "shared".into(),
        api: String::new(),
        token: Some("shared-token".into()),
        ..Shared::default()
    };
    let mut status = Status::stopped();
    status.state = crate::ipc::ConnState::Connecting;
    let mut other = status.clone();
    other.tunnel_id = Some("other".into());
    let expected = require_shared_tunnel(&other, &shared.tunnel_id).unwrap_err().to_string();

    let mut persisted = Persisted { token: "other-token".into(), ..Persisted::default() };
    persisted.save(&paths.state_file).unwrap();
    assert_eq!(require_link_tunnel(&status, &shared, &paths).unwrap_err().to_string(), expected);

    persisted.token = "shared-token".into();
    persisted.save(&paths.state_file).unwrap();
    assert!(require_link_tunnel(&status, &shared, &paths).is_ok());
    assert_eq!(require_link_tunnel(&other, &shared, &paths).unwrap_err().to_string(), expected);

    shared.token = None;
    assert_eq!(require_link_tunnel(&status, &shared, &paths).unwrap_err().to_string(), expected);
    shared.token = Some("shared-token".into());
    std::fs::remove_file(&paths.state_file).unwrap();
    assert_eq!(require_link_tunnel(&status, &shared, &paths).unwrap_err().to_string(), expected);

    status.tunnel_id = Some("shared".into());
    assert!(require_link_tunnel(&status, &shared, &paths).is_ok());
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn link_ttl_clamps_new_and_reused_shares_and_explicit_links() {
    assert_eq!(link_ttl(LINK_TTL_S, 220, 100).unwrap(), 115);
    assert_eq!(LINK_TTL_S, 3600);
    assert_eq!(link_ttl(LINK_TTL_S, 1000, 100).unwrap(), 895);
    assert_eq!(link_ttl(LINK_TTL_S, 1000, 900).unwrap(), 95);
    assert_eq!(link_ttl(3600, 1000, 100).unwrap(), 895);
    assert_eq!(link_ttl(60, 1000, 100).unwrap(), 60);
    assert!(link_ttl(LINK_TTL_S, 134, 100).is_err());
    assert!(link_ttl(LINK_TTL_S, 99, 100).is_err());
    assert!(link_ttl(LINK_TTL_S, -1, 100).is_err());
    // --link-ttl uses the same clamp: longer than the tunnel is capped, shorter is kept.
    assert_eq!(link_ttl(2 * 3600, 1000, 100).unwrap(), 895);
    assert_eq!(link_ttl(600, 1000, 100).unwrap(), 600);
    assert_eq!(link_ttl(30, 1000, 100).unwrap(), 30);
    // The server's 30 second minimum (and the 5 second margin) is enforced here.
    assert!(link_ttl(20, 1000, 100).is_err());
    assert!(link_ttl(600, 134, 100).is_err());
    assert_eq!(link_minutes(600), "10");
    assert_eq!(link_minutes(115), "1.9");
    assert_eq!(link_minutes(30), "0.5");
}

#[tokio::test]
async fn failed_shared_deletion_keeps_retry_state() {
    let dir = std::env::temp_dir().join(format!("tunnel-delete-shared-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let paths = Paths::at(dir);
    let shared = || Shared {
        tunnel_id: "shared".into(),
        api: "http://original.invalid".into(),
        token: None,
        ..Shared::default()
    };
    write_atomic(&shared_path(&paths), &serde_json::to_vec(&shared()).unwrap(), 0o600).unwrap();
    assert!(!delete_shared_with_login(&paths, shared(), Ok(None)).await);
    assert!(load_shared(&paths).is_some());
    let login =
        Login { name: "test".into(), api: "http://other.invalid".into(), server: String::new(), token: String::new() };
    assert!(!delete_shared_with_login(&paths, shared(), Ok(Some(login))).await);
    assert!(load_shared(&paths).is_some());
    assert!(!delete_shared_with_login(&paths, shared(), Err(anyhow::anyhow!("cannot read login"))).await);
    assert!(load_shared(&paths).is_some());
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[tokio::test]
async fn shared_deletion_api_error_keeps_state_and_success_removes_it() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = std::env::temp_dir().join(format!("tunnel-delete-api-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let paths = Paths::at(dir);
    for (status, deleted) in [("500 Internal Server Error", false), ("404 Not Found", true)] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let shared = Shared { tunnel_id: "shared".into(), api: api.clone(), token: None, ..Shared::default() };
        write_atomic(&shared_path(&paths), &serde_json::to_vec(&shared).unwrap(), 0o600).unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let login = Login { name: "test".into(), api, server: String::new(), token: String::new() };
        assert_eq!(delete_shared_with_login(&paths, shared, Ok(Some(login))).await, deleted);
        peer.await.unwrap();
        assert_eq!(load_shared(&paths).is_none(), deleted);
    }
    std::fs::remove_dir_all(&paths.dir).unwrap();
}

#[tokio::test]
async fn ice_paths_resolves_explicit_share_even_with_root_or_legacy_daemon() {
    use std::path::PathBuf;
    let dir = PathBuf::from(format!("/tmp/tn-ice-{:x}", rand::random::<u32>()));
    crate::paths::ensure_private_dir(&dir).unwrap();
    let root = Paths::at(dir.clone());
    let shares = root.shares_dir().unwrap();
    let share_dir = shares.join("share11111");
    crate::paths::ensure_private_dir(&shares).unwrap();
    crate::paths::ensure_private_dir(&share_dir).unwrap();
    let share_paths = Paths::at(share_dir.clone()).for_share();
    let share = Shared {
        tunnel_id: "share11111".into(),
        api: "http://127.0.0.1:1".into(),
        token: Some("tntun_share11111".into()),
        name: Some("alpha".into()),
        expires_at: i64::MAX,
        ..Shared::default()
    };
    write_atomic(&shared_path(&share_paths), &serde_json::to_vec(&share).unwrap(), 0o600).unwrap();

    // Case 1: Root has an active expose daemon (state.json + live socket).
    Persisted {
        server: "ws://127.0.0.1:1".into(),
        token: "tntun_expose0000".into(),
        tunnel_id: Some("expose0000".into()),
        ..Persisted::default()
    }
    .save(&root.state_file)
    .unwrap();
    let _stops = status_daemon(&root, "expose0000", true).await;

    let by_id = super::ice_paths(root.clone(), Some("share11111")).await.unwrap();
    assert_eq!(by_id.dir, share_dir);
    assert!(by_id.is_share());
    let by_name = super::ice_paths(root.clone(), Some("alpha")).await.unwrap();
    assert_eq!(by_name.dir, share_dir);
    assert!(by_name.is_share());
    assert!(
        super::ice_paths(root.clone(), Some("missing")).await.is_err(),
        "unknown --share target must fail instead of falling back to root"
    );
    // Without --share, root expose daemon still wins.
    let implicit = super::ice_paths(root.clone(), None).await.unwrap();
    assert_eq!(implicit.dir, root.dir);
    assert!(!implicit.is_share());

    // Case 2: Stale 1.0 legacy share.json in root while root serves expose0000.
    let legacy = Shared {
        tunnel_id: "legacy0000".into(),
        api: "http://127.0.0.1:1".into(),
        token: Some("tntun_legacy0000".into()),
        expires_at: i64::MAX,
        ..Shared::default()
    };
    write_atomic(&shared_path(&root), &serde_json::to_vec(&legacy).unwrap(), 0o600).unwrap();
    let mismatch = super::ice_paths(root.clone(), Some("legacy0000")).await.err().unwrap();
    assert!(mismatch.to_string().contains("no longer serves share legacy0000"), "{mismatch}");

    // Case 3: Root actually owns the 1.0 legacy share (with live daemon answering Status).
    std::fs::remove_file(&root.socket).unwrap();
    let _legacy_stops = status_daemon(&root, "legacy0000", true).await;
    Persisted {
        server: "ws://127.0.0.1:1".into(),
        token: "tntun_legacy0000".into(),
        tunnel_id: Some("legacy0000".into()),
        ..Persisted::default()
    }
    .save(&root.state_file)
    .unwrap();
    let targeted_share = super::ice_paths(root.clone(), Some("share11111")).await.unwrap();
    assert_eq!(targeted_share.dir, share_dir);
    let targeted_legacy = super::ice_paths(root.clone(), Some("legacy0000")).await.unwrap();
    assert_eq!(targeted_legacy.dir, root.dir);
    assert!(targeted_legacy.is_share());
    let implicit_legacy = super::ice_paths(root.clone(), None).await.unwrap();
    assert_eq!(implicit_legacy.dir, root.dir);
    assert!(implicit_legacy.is_share());

    // Case 4: Live legacy daemon serving legacy0000 even when state.json is missing;
    // ice_target returns the validated live connection so retrieval reuses it directly.
    std::fs::remove_file(&root.state_file).unwrap();
    let (live_without_state, stream) = super::ice_target(root.clone(), Some("legacy0000")).await.unwrap();
    assert_eq!(live_without_state.dir, root.dir);
    assert!(live_without_state.is_share());
    let mut stream = stream.expect("validated legacy connection is reused");
    let reused = crate::ipc::call_on(&mut stream, &Request::Status, Duration::from_secs(2)).await.unwrap();
    assert!(matches!(reused, Some(Response::Status { status }) if status.tunnel_id.as_deref() == Some("legacy0000")));

    // Case 5: Registry-only legacy entry (root share.json replaced by another share)
    // must still validate ownership and refuse to talk to the unrelated root daemon.
    crate::registry::Registry::save_runtime(&root, &legacy).await.unwrap();
    std::fs::remove_file(&root.socket).unwrap();
    let _other_stops = status_daemon(&root, "other22222", true).await;
    let other = Shared {
        tunnel_id: "other22222".into(),
        api: "http://127.0.0.1:1".into(),
        token: Some("tntun_other22222".into()),
        expires_at: i64::MAX,
        ..Shared::default()
    };
    write_atomic(&shared_path(&root), &serde_json::to_vec(&other).unwrap(), 0o600).unwrap();
    Persisted {
        server: "ws://127.0.0.1:1".into(),
        token: "tntun_other22222".into(),
        tunnel_id: Some("other22222".into()),
        ..Persisted::default()
    }
    .save(&root.state_file)
    .unwrap();
    let switched = super::ice_paths(root.clone(), Some("legacy0000")).await.err().unwrap();
    assert!(switched.to_string().contains("no longer serves share legacy0000"), "{switched}");

    // Case 6: Registry-only legacy entry with no socket and no state.json, while
    // root share.json now names another share, must still be refused.
    std::fs::remove_file(&root.socket).unwrap();
    std::fs::remove_file(&root.state_file).unwrap();
    let offline_switched = super::ice_paths(root.clone(), Some("legacy0000")).await.err().unwrap();
    assert!(offline_switched.to_string().contains("no longer serves share legacy0000"), "{offline_switched}");

    // Case 7: Adopted legacy entry whose recorded directory differs from the
    // current runtime root (e.g. XDG_RUNTIME_DIR changed) is still validated.
    let new_dir = PathBuf::from(format!("/tmp/tn-ice2-{:x}", rand::random::<u32>()));
    crate::paths::ensure_private_dir(&new_dir).unwrap();
    let new_root = Paths::at(new_dir.clone());
    let _other_live = status_daemon(&root, "other22222", true).await;
    let cross_root = super::ice_paths(new_root, Some("legacy0000")).await.err().unwrap();
    assert!(cross_root.to_string().contains("no longer serves share legacy0000"), "{cross_root}");
    std::fs::remove_dir_all(&new_dir).unwrap();

    std::fs::remove_dir_all(&dir).unwrap();
}
