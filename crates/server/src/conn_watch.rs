//! Time limits for one public HTTP connection (HTTP/1.1 or HTTP/2), on top of
//! hyper's own (header read timeout, HTTP/2 keep-alive pings):
//!
//! - **Idle:** no request, response body or WebSocket in progress for
//!   [`Timeouts::idle`] → graceful shutdown (HTTP/2 `GOAWAY`), and the
//!   connection is dropped [`Timeouts::close_grace`] later if it is still open.
//! - **Stalled response:** hyper polls a response body again as soon as the
//!   visitor can take more (TCP send buffer, HTTP/2 stream window). A body
//!   that handed out data and was not polled again for [`Timeouts::stall`]
//!   belongs to a visitor that stopped reading: its inner body is dropped
//!   (releasing the origin stream, its tunnel buffer and the request slot),
//!   and polling it again fails, which aborts that response. A stalled
//!   response no longer counts as activity, and a connection holding more
//!   than [`MAX_STALLED`] of them is dropped.
//! - **Only stalled responses left:** graceful shutdown at once, not an idle
//!   period later. hyper does not poll a body again while the visitor grants
//!   no window or buffer space, so a cut response cannot fail by itself and
//!   its stream would stay open; the shutdown and [`Timeouts::close_grace`]
//!   end it within about `stall + tick + close_grace`. A connection that
//!   still carries other work (a request, a WebSocket, an upload, a
//!   streaming response, even a silent one) keeps running.
//!
//! Silent origins (SSE, long polls) are not stalls: the body is waiting on
//! the origin, not on the visitor.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Response;
use http_body::{Body as HttpBody, Frame, SizeHint};

use crate::util::{Body, BoxError};

/// Stalled responses one connection may keep (each still holds hyper's
/// buffered bytes) before the whole connection is dropped.
pub const MAX_STALLED: usize = 8;
const STALLED: &str = "the visitor stopped reading this response";
/// `handed_at` when no data is waiting for the visitor.
const NOT_HANDED: u64 = u64::MAX;

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub idle: Duration,
    pub stall: Duration,
    pub close_grace: Duration,
    /// How often the connection is checked.
    pub tick: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(60),
            stall: Duration::from_secs(60),
            close_grace: Duration::from_secs(10),
            tick: Duration::from_secs(5),
        }
    }
}

/// Shared by a connection's driver, its requests and their response bodies.
pub struct ConnWatch {
    timeouts: Timeouts,
    epoch: Instant,
    state: Mutex<WatchState>,
}

struct WatchState {
    /// Requests being routed plus WebSockets riding on the connection.
    busy: usize,
    bodies: Vec<Weak<Slot>>,
    last_active: Instant,
}

/// A tracked response body: taken out (dropped) when the visitor stalls.
struct Slot {
    body: Mutex<Option<Body>>,
    /// Milliseconds since `epoch` when a frame was handed to hyper and not
    /// yet followed by another poll; `NOT_HANDED` otherwise.
    handed_at: AtomicU64,
    stalled: AtomicBool,
}

/// Keeps the connection active while held (a request being routed, a WebSocket).
pub struct Busy(Arc<ConnWatch>);

impl Drop for Busy {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.busy -= 1;
        state.last_active = Instant::now();
    }
}

enum Verdict {
    Active,
    IdleSince(Instant),
    /// Nothing but stalled responses (at most [`MAX_STALLED`]) is left.
    OnlyStalled,
    TooManyStalled,
}

impl ConnWatch {
    pub fn new(timeouts: Timeouts) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            timeouts,
            epoch: now,
            state: Mutex::new(WatchState { busy: 0, bodies: Vec::new(), last_active: now }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WatchState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(NOT_HANDED - 1)
    }

    pub fn busy(self: &Arc<Self>) -> Busy {
        self.lock().busy += 1;
        Busy(self.clone())
    }

    /// Route one request with the connection marked busy, then track its
    /// response body (bodies that are already complete need no tracking).
    /// Busy from this call on, not from the first poll: hyper accepts the
    /// request when it calls the service and schedules the returned future
    /// later, and a sweep in between must not take it for a connection
    /// with nothing but stalled responses.
    pub fn respond<F: Future<Output = Response<Body>>>(
        self: &Arc<Self>,
        routed: F,
    ) -> impl Future<Output = Response<Body>> + use<F> {
        let busy = self.busy();
        let watch = self.clone();
        async move {
            let response = routed.await;
            if response.body().is_end_stream() {
                drop(busy);
                return response;
            }
            let (parts, body) = response.into_parts();
            let slot = Arc::new(Slot {
                body: Mutex::new(Some(body)),
                // The head is handed over now: hyper polls the body as soon as the
                // visitor can take more, so one never polled is a stall too.
                handed_at: AtomicU64::new(watch.now_ms()),
                stalled: AtomicBool::new(false),
            });
            watch.lock().bodies.push(Arc::downgrade(&slot));
            drop(busy);
            Response::from_parts(parts, Body::new(Tracked { watch, slot, done: false }))
        }
    }

    fn sweep(&self, now: Instant) -> Verdict {
        let now_ms = u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(NOT_HANDED - 1);
        let stall_ms = u64::try_from(self.timeouts.stall.as_millis()).unwrap_or(u64::MAX);
        let mut state = self.lock();
        let mut taken = Vec::new();
        let mut stalled = 0;
        let mut active = state.busy > 0;
        let stale = |handed: u64| handed != NOT_HANDED && now_ms.saturating_sub(handed) >= stall_ms;
        state.bodies.retain(|weak| {
            let Some(slot) = weak.upgrade() else { return false };
            if !slot.stalled.load(Ordering::Acquire)
                && stale(slot.handed_at.load(Ordering::Acquire))
                // Being polled right now is the opposite of a stall.
                && let Ok(mut body) = slot.body.try_lock()
                // Polls update the stamp under this lock: re-read it there.
                && stale(slot.handed_at.load(Ordering::Acquire))
            {
                slot.stalled.store(true, Ordering::Release);
                taken.extend(body.take());
            }
            if slot.stalled.load(Ordering::Acquire) {
                stalled += 1;
            } else {
                active = true;
            }
            true
        });
        if active {
            state.last_active = now;
        }
        let verdict = if stalled > MAX_STALLED {
            Verdict::TooManyStalled
        } else if active {
            Verdict::Active
        } else if stalled > 0 {
            Verdict::OnlyStalled
        } else {
            Verdict::IdleSince(state.last_active)
        };
        drop(state);
        if !taken.is_empty() {
            tracing::debug!(responses = taken.len(), "dropping responses the visitor stopped reading");
        }
        // Dropped outside the lock: releasing an origin stream takes others.
        drop(taken);
        verdict
    }
}

/// What the connection's owner must do once [`ConnWatch::until_limit`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Idle, or only stalled responses left: start a graceful shutdown, then
    /// wait out [`ConnWatch::closing`].
    Shutdown,
    /// Drop the connection now.
    Drop,
}

impl ConnWatch {
    /// Resolves once a limit applies (see the module docs). Driven next to the
    /// connection future: `select!` on both, so the connection's own end wins.
    pub async fn until_limit(&self) -> Limit {
        let t = self.timeouts;
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + t.tick, t.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let now = Instant::now();
            match self.sweep(now) {
                Verdict::Active => {}
                Verdict::IdleSince(since) if now.duration_since(since) >= t.idle => return Limit::Shutdown,
                Verdict::IdleSince(_) => {}
                Verdict::OnlyStalled => {
                    tracing::debug!("only stalled responses are left on the connection; shutting it down");
                    return Limit::Shutdown;
                }
                Verdict::TooManyStalled => {
                    tracing::debug!("connection holds too many stalled responses; dropping it");
                    return Limit::Drop;
                }
            }
        }
    }

    /// After a graceful shutdown: resolves when the connection should be
    /// dropped anyway (the grace ran out). Stalled responses are still
    /// released meanwhile.
    pub async fn closing(&self) {
        let t = self.timeouts;
        let deadline = tokio::time::Instant::now() + t.close_grace;
        loop {
            let next = (tokio::time::Instant::now() + t.tick).min(deadline);
            tokio::time::sleep_until(next).await;
            if next >= deadline {
                tracing::debug!("connection did not close in time after shutdown; dropping it");
                return;
            }
            if let Verdict::TooManyStalled = self.sweep(Instant::now()) {
                return;
            }
        }
    }
}

/// A response body under its connection's watch (see the module docs).
struct Tracked {
    watch: Arc<ConnWatch>,
    slot: Arc<Slot>,
    done: bool,
}

impl HttpBody for Tracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        // The stamp changes only under the body's lock (see `sweep`).
        let mut guard = this.slot.body.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        this.slot.handed_at.store(NOT_HANDED, Ordering::Release);
        let Some(body) = guard.as_mut() else {
            this.done = true;
            return Poll::Ready(Some(Err(STALLED.into())));
        };
        let polled = std::task::ready!(Pin::new(&mut *body).poll_frame(cx));
        // Every chunk keeps the slot alive for as long as hyper (or h2's send
        // queue) holds it, so data still waiting for the visitor after the
        // body itself is gone is watched too.
        let polled = polled.map(|r| r.map(|f| f.map_data(|data| in_flight(data, &this.slot))));
        // Data for the visitor, or an end hyper still has to deliver: while
        // hyper holds this body, it counts as handed over (a final frame the
        // visitor never takes is a stall like any other).
        this.slot.handed_at.store(this.watch.now_ms(), Ordering::Release);
        // hyper may not poll again after a body reports its end.
        let finished = match &polled {
            Some(Ok(_)) => body.is_end_stream(),
            Some(Err(_)) | None => true,
        };
        if finished {
            this.done = true;
            // Release the origin side now, not when hyper drops us.
            let finished = guard.take();
            drop(guard);
            drop(finished);
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.done
            || self.slot.body.try_lock().ok().and_then(|b| b.as_ref().map(HttpBody::is_end_stream)).unwrap_or(false)
    }

    fn size_hint(&self) -> SizeHint {
        if self.done {
            return SizeHint::with_exact(0);
        }
        // Unknown once taken: a cut response must never look complete.
        self.slot.body.try_lock().ok().and_then(|b| b.as_ref().map(HttpBody::size_hint)).unwrap_or_default()
    }
}

/// `data`, keeping `slot` alive until every copy of it is dropped.
fn in_flight(data: Bytes, slot: &Arc<Slot>) -> Bytes {
    struct InFlight(Bytes, #[allow(dead_code)] Arc<Slot>);
    impl AsRef<[u8]> for InFlight {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    Bytes::from_owner(InFlight(data, slot.clone()))
}

/// A visitor's upload that sends nothing for this long fails (the origin
/// sees a cut upload): a trickling upload cannot hold its slot forever. Not
/// counted while the origin stops reading it.
pub const UPLOAD_IDLE: Duration = Duration::from_secs(60);

/// `body`, failing once it has been polled and pending for `idle`. `busy`
/// keeps the visitor's connection active while the upload lasts (an origin
/// may answer before it has read the whole upload).
pub fn upload_idle_limit(body: Body, idle: Duration, busy: Option<Busy>) -> Body {
    Body::new(IdleUpload { inner: body, idle, deadline: None, _busy: busy })
}

struct IdleUpload {
    inner: Body,
    idle: Duration,
    _busy: Option<Busy>,
    /// Armed while the reader waits on the visitor.
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl HttpBody for IdleUpload {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if let Poll::Ready(polled) = Pin::new(&mut this.inner).poll_frame(cx) {
            this.deadline = None;
            return Poll::Ready(polled);
        }
        let idle = this.idle;
        let deadline = this.deadline.get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
        match deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Some(Err("the upload stopped arriving".into()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn short() -> Timeouts {
        Timeouts {
            idle: Duration::from_millis(300),
            stall: Duration::from_millis(200),
            close_grace: Duration::from_millis(200),
            tick: Duration::from_millis(20),
        }
    }

    /// A streamed body fed from a channel, and a flag set when it is dropped.
    fn fed() -> (tokio::sync::mpsc::Sender<Bytes>, Body, Arc<AtomicBool>) {
        struct Fed(tokio::sync::mpsc::Receiver<Bytes>, Arc<AtomicBool>);
        impl HttpBody for Fed {
            type Data = Bytes;
            type Error = BoxError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
                self.0.poll_recv(cx).map(|b| b.map(|b| Ok(Frame::data(b))))
            }
        }
        impl Drop for Fed {
            fn drop(&mut self) {
                self.1.store(true, Ordering::SeqCst);
            }
        }
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let dropped = Arc::new(AtomicBool::new(false));
        (tx, Body::new(Fed(rx, dropped.clone())), dropped)
    }

    #[tokio::test]
    async fn a_body_waiting_on_its_origin_is_not_stalled_but_one_waiting_on_the_visitor_is() {
        let watch = ConnWatch::new(short());
        let (tx, body, dropped) = fed();
        let mut body = watch.respond(async { Response::new(body) }).await.into_body();
        // Waiting on the origin (polled, pending) for longer than the stall limit.
        let early = futures_util::FutureExt::now_or_never(body.frame());
        assert!(early.is_none());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(matches!(watch.sweep(Instant::now()), Verdict::Active));
        assert!(!dropped.load(Ordering::SeqCst));
        // One frame handed to the "visitor", then no further poll.
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        let frame = body.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), "x");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(matches!(watch.sweep(Instant::now()), Verdict::OnlyStalled), "a stalled body is not activity");
        assert!(dropped.load(Ordering::SeqCst), "the origin side is released at once");
        assert!(body.frame().await.unwrap().is_err(), "the cut response fails rather than ending cleanly");
        assert_eq!(body.size_hint().exact(), Some(0));
    }

    #[tokio::test]
    async fn a_body_hyper_never_polls_or_whose_last_frame_is_never_taken_is_a_stall() {
        let watch = ConnWatch::new(short());
        // Never polled (an HTTP/2 stream window of zero before the first frame).
        let (_tx, body, dropped) = fed();
        let never = watch.respond(async { Response::new(body) }).await.into_body();
        // A complete body whose only frame hyper took but cannot deliver.
        let mut last = watch.respond(async { Response::new(crate::util::full("x")) }).await.into_body();
        assert!(last.frame().await.unwrap().is_ok());
        assert!(last.is_end_stream());
        assert!(matches!(watch.sweep(Instant::now()), Verdict::Active));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(matches!(watch.sweep(Instant::now()), Verdict::OnlyStalled), "neither counts as activity");
        assert!(dropped.load(Ordering::SeqCst));
        drop((never, last));
    }

    #[tokio::test]
    async fn data_hyper_still_queues_after_the_body_is_gone_is_watched() {
        let watch = ConnWatch::new(short());
        let mut body = watch.respond(async { Response::new(crate::util::full("queued")) }).await.into_body();
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        // hyper finished with the body but still holds the chunk (h2 send queue).
        drop(body);
        assert!(matches!(watch.sweep(Instant::now()), Verdict::Active), "data waiting for the visitor");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(matches!(watch.sweep(Instant::now()), Verdict::OnlyStalled), "stalled once the limit passed");
        assert_eq!(&data[..], b"queued");
        drop(data);
        assert!(matches!(watch.sweep(Instant::now()), Verdict::IdleSince(_)));
        assert!(watch.lock().bodies.is_empty(), "forgotten once delivered");
    }

    #[tokio::test]
    async fn a_poll_racing_the_sweep_keeps_its_response() {
        let watch = ConnWatch::new(short());
        let (tx, body, dropped) = fed();
        let mut body = watch.respond(async { Response::new(body) }).await.into_body();
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        body.frame().await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        // The stamp is stale, but the body is being polled (lock held) when
        // the sweep comes: the sweep must not cut it, and once the poll has
        // moved the stamp, a later sweep must not either.
        let slot = watch.lock().bodies[0].upgrade().unwrap();
        {
            let _polling = slot.body.lock().unwrap();
            assert!(matches!(watch.sweep(Instant::now()), Verdict::Active));
            slot.handed_at.store(NOT_HANDED, Ordering::Release);
        }
        assert!(matches!(watch.sweep(Instant::now()), Verdict::Active));
        assert!(!dropped.load(Ordering::SeqCst));
        drop(slot);
        let pending = futures_util::FutureExt::now_or_never(body.frame());
        assert!(pending.is_none(), "still streaming");
    }

    #[tokio::test]
    async fn a_finished_body_releases_its_origin_and_leaves_the_watch() {
        let watch = ConnWatch::new(short());
        let (tx, body, dropped) = fed();
        let mut body = watch.respond(async { Response::new(body) }).await.into_body();
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        drop(tx);
        assert!(body.frame().await.unwrap().is_ok());
        assert!(body.frame().await.is_none());
        assert!(dropped.load(Ordering::SeqCst));
        drop(body);
        assert!(matches!(watch.sweep(Instant::now()), Verdict::IdleSince(_)));
        assert!(watch.lock().bodies.is_empty());
    }

    #[tokio::test]
    async fn complete_bodies_are_not_tracked_and_busy_marks_activity() {
        let watch = ConnWatch::new(short());
        let response = watch.respond(async { Response::new(crate::util::empty()) }).await;
        assert!(response.body().is_end_stream());
        assert!(watch.lock().bodies.is_empty());
        let busy = watch.busy();
        assert!(matches!(watch.sweep(Instant::now()), Verdict::Active));
        drop(busy);
        assert!(matches!(watch.sweep(Instant::now()), Verdict::IdleSince(_)));
    }

    #[tokio::test]
    async fn too_many_stalled_responses_drop_the_connection() {
        let watch = ConnWatch::new(short());
        let mut keep = Vec::new();
        for _ in 0..=MAX_STALLED {
            let (tx, body, _) = fed();
            let mut body = watch.respond(async { Response::new(body) }).await.into_body();
            tx.send(Bytes::from_static(b"x")).await.unwrap();
            body.frame().await.unwrap().unwrap();
            keep.push((tx, body));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(matches!(watch.sweep(Instant::now()), Verdict::TooManyStalled));
    }

    #[tokio::test]
    async fn an_upload_that_stops_arriving_fails_but_a_slow_one_does_not() {
        let (tx, body, _) = fed();
        let mut body = upload_idle_limit(body, Duration::from_millis(200), None);
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            tx.send(Bytes::from_static(b"x")).await.unwrap();
            assert!(body.frame().await.unwrap().is_ok(), "every chunk within the limit resets it");
        }
        let started = Instant::now();
        assert!(body.frame().await.unwrap().is_err());
        assert!(started.elapsed() >= Duration::from_millis(200));
        // Not polled (the origin stopped reading) for longer: nothing fails.
        let (tx, body, _) = fed();
        let mut body = upload_idle_limit(body, Duration::from_millis(100), None);
        tokio::time::sleep(Duration::from_millis(300)).await;
        tx.send(Bytes::from_static(b"y")).await.unwrap();
        assert!(body.frame().await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn an_idle_connection_is_shut_down_then_dropped_after_the_grace() {
        let watch = ConnWatch::new(short());
        let started = Instant::now();
        assert_eq!(watch.until_limit().await, Limit::Shutdown);
        let idle = started.elapsed();
        assert!(idle >= Duration::from_millis(300) && idle < Duration::from_secs(2), "{idle:?}");
        watch.closing().await;
        let total = started.elapsed();
        assert!(total >= Duration::from_millis(500) && total < Duration::from_secs(3), "{total:?}");
    }

    #[tokio::test]
    async fn a_connection_left_with_only_stalled_responses_shuts_down_without_waiting_out_the_idle_limit() {
        let watch = ConnWatch::new(Timeouts { idle: Duration::from_secs(30), ..short() });
        let (tx, body, dropped) = fed();
        let mut body = watch.respond(async { Response::new(body) }).await.into_body();
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        body.frame().await.unwrap().unwrap();
        let started = Instant::now();
        let limit = tokio::time::timeout(Duration::from_secs(5), watch.until_limit()).await.expect("no idle wait");
        assert_eq!(limit, Limit::Shutdown);
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(200) && waited < Duration::from_secs(2), "{waited:?}");
        assert!(dropped.load(Ordering::SeqCst));
        drop((tx, body));
    }

    #[tokio::test]
    async fn a_stalled_response_beside_live_work_does_not_shut_the_connection_down() {
        let watch = ConnWatch::new(Timeouts { idle: Duration::from_secs(30), ..short() });
        let (tx, body, _) = fed();
        let mut stalled = watch.respond(async { Response::new(body) }).await.into_body();
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        stalled.frame().await.unwrap().unwrap();
        // A silent stream (waiting on its origin), then a WebSocket.
        let (live_tx, live, live_dropped) = fed();
        let mut live = watch.respond(async { Response::new(live) }).await.into_body();
        assert!(futures_util::FutureExt::now_or_never(live.frame()).is_none());
        let waited = tokio::time::timeout(Duration::from_millis(700), watch.until_limit()).await;
        assert!(waited.is_err(), "live streams keep the connection");
        assert!(!live_dropped.load(Ordering::SeqCst));
        drop((live_tx, live));
        let socket = watch.busy();
        let waited = tokio::time::timeout(Duration::from_millis(300), watch.until_limit()).await;
        assert!(waited.is_err(), "a WebSocket keeps the connection");
        drop(socket);
        assert_eq!(watch.until_limit().await, Limit::Shutdown);
        drop((tx, stalled));
    }

    #[tokio::test]
    async fn a_request_hyper_accepted_but_has_not_polled_yet_keeps_the_connection() {
        let watch = ConnWatch::new(Timeouts { idle: Duration::from_secs(30), ..short() });
        let (tx, body, _) = fed();
        let mut stalled = watch.respond(async { Response::new(body) }).await.into_body();
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        stalled.frame().await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(matches!(watch.sweep(Instant::now()), Verdict::OnlyStalled));
        // Called (as hyper's service does), not yet polled.
        let accepted = watch.respond(async { Response::new(crate::util::empty()) });
        assert!(matches!(watch.sweep(Instant::now()), Verdict::Active));
        assert!(accepted.await.body().is_end_stream());
        assert!(matches!(watch.sweep(Instant::now()), Verdict::OnlyStalled));
        drop((tx, stalled));
    }

    #[tokio::test]
    async fn a_busy_connection_reaches_no_limit() {
        let watch = ConnWatch::new(short());
        let busy = watch.busy();
        let waited = tokio::time::timeout(Duration::from_millis(700), watch.until_limit()).await;
        assert!(waited.is_err(), "busy connections are not shut down");
        drop(busy);
        assert_eq!(watch.until_limit().await, Limit::Shutdown);
    }
}
