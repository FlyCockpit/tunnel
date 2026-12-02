use super::registry::{Shared, persisted_share_token};
use crate::ipc::{Request, Response};
use crate::paths::Paths;
use crate::state::Persisted;
use std::time::{Duration, Instant};
/// SIGINT/SIGTERM/SIGHUP, caught from the start of `share --for` so a signal
/// during setup also ends in an unshare instead of leaving the tunnel behind.
pub(super) struct Signals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

impl Signals {
    pub(super) fn install() -> anyhow::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    pub(super) async fn recv(&mut self) {
        tokio::select! {
            _ = self.int.recv() => {}
            _ = self.term.recv() => {}
            _ = self.hup.recv() => {}
        }
    }
}

/// When a `--for` share ends: `duration_s` after the create call returned,
/// and no later than the server's `expires_at` (by this machine's clock).
pub(super) struct End {
    pub(super) created: Instant,
    pub(super) duration_s: u64,
    pub(super) expires_at: i64,
}

impl End {
    /// Time left until the end, a little early so the normal end is ours.
    pub(super) fn remaining(&self, now_unix: u64) -> Duration {
        let by_clock = Duration::from_secs((self.expires_at.max(0) as u64).saturating_sub(now_unix));
        let by_timer = Duration::from_secs(self.duration_s).saturating_sub(self.created.elapsed());
        by_clock.min(by_timer).saturating_sub(Duration::from_secs(2))
    }

    /// The server expiring the tunnel at (about) its end is the normal end.
    pub(super) fn is_due(&self, now_unix: u64) -> bool {
        self.remaining(now_unix) <= Duration::from_secs(15)
    }
}

/// Wait for the end, a signal, or the daemon ending. `Some(code)`: ended early.
pub(super) async fn share_for(paths: &Paths, shared: &Shared, end: End, mut signals: Signals) -> Option<i32> {
    let deadline = tokio::time::sleep(end.remaining(crate::ice::unix_now()));
    tokio::pin!(deadline);
    let mut poll = tokio::time::interval(Duration::from_secs(5));
    poll.tick().await;
    loop {
        tokio::select! {
            _ = &mut deadline => return None,
            _ = signals.recv() => return None,
            _ = poll.tick() => {
                let Some(code) = daemon_ended(paths, shared).await else { continue };
                if code == tunnel_protocol::EXIT_REVOKED && end.is_due(crate::ice::unix_now()) {
                    return None;
                }
                eprintln!("tunnel: the daemon stopped serving the tunnel; unsharing");
                return Some(code);
            }
        }
    }
}

/// `Some(exit code)` once the daemon no longer serves `shared`'s tunnel.
pub(super) async fn daemon_ended(paths: &Paths, shared: &Shared) -> Option<i32> {
    let Ok(stream) = tokio::net::UnixStream::connect(&paths.socket).await else {
        return Some(match Persisted::load(&paths.state_file) {
            Some(p) if p.revoked => tunnel_protocol::EXIT_REVOKED,
            Some(p) if p.replaced => tunnel_protocol::EXIT_REPLACED,
            _ => 1,
        });
    };
    match crate::ipc::call(stream, &Request::Status, Duration::from_secs(10)).await {
        Ok(Some(Response::Status { status })) => {
            // Before Welcome the daemon has no id: its saved token tells.
            let ours = match status.tunnel_id.as_deref() {
                Some(id) => id == shared.tunnel_id,
                None => persisted_share_token(shared, Persisted::load(&paths.state_file)).is_some(),
            };
            match (ours, status.exit_code()) {
                (false, _) => Some(tunnel_protocol::EXIT_REPLACED),
                (true, 0) => None,
                (true, code) => Some(code),
            }
        }
        // A slow or odd answer is not a reason to end sharing early.
        _ => None,
    }
}
