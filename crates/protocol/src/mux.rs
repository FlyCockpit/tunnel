//! Stream multiplexing over the tunnel transport: Yamux (rust-yamux) behind a
//! small tokio-friendly handle.
//!
//! rust-yamux keeps reading frames for every stream regardless of whether a
//! given stream's reader is keeping up (each stream buffers at most its flow
//! control window), so one visitor who stops reading cannot stall the other
//! streams of the tunnel.
//!
//! A driver task owns the connection. [`Control`] asks it to open streams or
//! close; [`Session::next`] yields streams the peer opened. Dropping the
//! `Session` stops the driver and closes the transport.

use std::collections::VecDeque;
use std::io;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// A multiplexed stream with tokio `AsyncRead`/`AsyncWrite`.
pub type Stream = Compat<yamux::Stream>;

/// Streams open at once per connection (both directions). Covers the
/// server's 128 in-progress requests per tunnel, its idle origin pool (32),
/// the control stream, and streams still closing.
pub const MAX_STREAMS: usize = 192;
/// What one stream may buffer before the sender waits: Yamux's fixed initial
/// window (the protocol's minimum).
pub const STREAM_WINDOW: usize = yamux::DEFAULT_CREDIT as usize;
/// Extra receive window busy streams may grow into (shared by the whole
/// connection; Yamux grows a stream's window only while its reader keeps
/// up), so one large download is not capped at 256 KiB per round trip
/// (2.5 MB/s at 100 ms). Measured (`window_throughput`, one stream): 43 MB/s
/// at 100 ms, 125 MB/s at 50 ms. Bounds a connection's buffers at
/// `MAX_STREAMS * STREAM_WINDOW + AUTOTUNE_HEADROOM` (56 MiB; was 150 MiB).
pub const AUTOTUNE_HEADROOM: usize = 8 << 20;
/// Inbound streams waiting to be picked up by `Session::next`.
const INBOUND_BACKLOG: usize = 256;

fn config() -> yamux::Config {
    window_config(MAX_STREAMS, AUTOTUNE_HEADROOM)
}

fn window_config(streams: usize, headroom: usize) -> yamux::Config {
    let mut cfg = yamux::Config::default();
    // In this order: each setter checks the window covers every stream.
    cfg.set_max_num_streams(streams);
    cfg.set_max_connection_receive_window(Some(streams * STREAM_WINDOW + headroom));
    cfg
}

enum Cmd {
    Open(oneshot::Sender<io::Result<Stream>>),
    Close(oneshot::Sender<()>),
}

/// Cheap to clone; every clone talks to the same driver.
#[derive(Clone)]
pub struct Control {
    tx: mpsc::Sender<Cmd>,
}

impl Control {
    pub async fn open_stream(&mut self) -> io::Result<Stream> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::Open(tx)).await.map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        rx.await.map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?
    }

    /// Close the connection gracefully (GoAway) and stop the driver.
    pub async fn close(&mut self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Close(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

pub struct Session {
    control: Control,
    inbound: mpsc::Receiver<Stream>,
    driver: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Session {
    pub fn new_client<T>(io: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(io, yamux::Mode::Client)
    }

    pub fn new_server<T>(io: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(io, yamux::Mode::Server)
    }

    fn new<T>(io: T, mode: yamux::Mode) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::with_config(io, mode, config())
    }

    fn with_config<T>(io: T, mode: yamux::Mode, cfg: yamux::Config) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let conn = yamux::Connection::new(io.compat(), cfg, mode);
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (in_tx, in_rx) = mpsc::channel(INBOUND_BACKLOG);
        let driver = tokio::spawn(drive(conn, cmd_rx, in_tx));
        Self { control: Control { tx: cmd_tx }, inbound: in_rx, driver }
    }

    pub fn control(&self) -> Control {
        self.control.clone()
    }

    /// The next stream the peer opened; `None` once the connection ended.
    pub async fn next(&mut self) -> Option<Stream> {
        self.inbound.recv().await
    }
}

async fn drive<T>(mut conn: yamux::Connection<T>, mut cmds: mpsc::Receiver<Cmd>, inbound: mpsc::Sender<Stream>)
where
    T: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin,
{
    let mut opening: VecDeque<oneshot::Sender<io::Result<Stream>>> = VecDeque::new();
    let mut closing: Option<oneshot::Sender<()>> = None;
    let mut cmds_done = false;
    std::future::poll_fn(|cx| step(cx, &mut conn, &mut cmds, &mut cmds_done, &inbound, &mut opening, &mut closing))
        .await;
    if let Some(done) = closing {
        let _ = done.send(());
    }
}

fn step<T>(
    cx: &mut Context<'_>,
    conn: &mut yamux::Connection<T>,
    cmds: &mut mpsc::Receiver<Cmd>,
    cmds_done: &mut bool,
    inbound: &mpsc::Sender<Stream>,
    opening: &mut VecDeque<oneshot::Sender<io::Result<Stream>>>,
    closing: &mut Option<oneshot::Sender<()>>,
) -> Poll<()>
where
    T: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin,
{
    loop {
        if closing.is_some() {
            return conn.poll_close(cx).map(|_| ());
        }
        let mut progress = false;

        while !*cmds_done {
            let Poll::Ready(cmd) = cmds.poll_recv(cx) else { break };
            match cmd {
                Some(Cmd::Open(reply)) => opening.push_back(reply),
                Some(Cmd::Close(done)) => {
                    *closing = Some(done);
                    break;
                }
                // Every Control is gone: nobody can open streams any more,
                // but inbound streams and open ones keep working.
                None => *cmds_done = true,
            }
        }
        if closing.is_some() {
            continue;
        }

        if !opening.is_empty()
            && let Poll::Ready(result) = conn.poll_new_outbound(cx)
        {
            let reply = opening.pop_front().expect("checked non-empty");
            let failed = result.is_err();
            let _ = reply.send(result.map(FuturesAsyncReadCompatExt::compat).map_err(io::Error::other));
            if failed {
                for r in opening.drain(..) {
                    let _ = r.send(Err(io::ErrorKind::NotConnected.into()));
                }
                return Poll::Ready(());
            }
            progress = true;
        }

        // Always polled: this is what reads frames for every stream.
        match conn.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(stream))) => {
                // A full backlog drops (resets) the stream rather than block the connection.
                let _ = inbound.try_send(stream.compat());
                progress = true;
            }
            Poll::Ready(Some(Err(e))) => {
                tracing::debug!(error = %e, "yamux connection error");
                return Poll::Ready(());
            }
            Poll::Ready(None) => return Poll::Ready(()),
            Poll::Pending => {}
        }

        if !progress {
            return Poll::Pending;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pair() -> (Session, Session) {
        let (a, b) = tokio::io::duplex(1 << 20);
        (Session::new_client(a), Session::new_server(b))
    }

    #[tokio::test]
    async fn open_echo_and_close() {
        let (client, mut server) = pair();
        tokio::spawn(async move {
            while let Some(mut s) = server.next().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 300_000];
                    s.read_exact(&mut buf).await.unwrap();
                    s.write_all(&buf).await.unwrap();
                    s.flush().await.unwrap();
                });
            }
        });
        let mut ctl = client.control();
        let s = ctl.open_stream().await.unwrap();
        let (mut rd, mut wr) = tokio::io::split(s);
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let sent = data.clone();
        let w = tokio::spawn(async move {
            wr.write_all(&sent).await.unwrap();
            wr.flush().await.unwrap();
            wr
        });
        let mut back = vec![0u8; data.len()];
        rd.read_exact(&mut back).await.unwrap();
        assert_eq!(back, data);
        drop(w.await);
        tokio::time::timeout(Duration::from_secs(2), ctl.close()).await.unwrap();
        assert!(ctl.open_stream().await.is_err());
    }

    #[test]
    fn the_window_is_much_smaller_than_before() {
        // Was 600 streams at 256 KiB (150 MiB).
        assert_eq!(MAX_STREAMS * STREAM_WINDOW + AUTOTUNE_HEADROOM, 56 << 20);
        let _ = config(); // the setters' own checks pass
    }

    /// Two loopback TCP sockets joined by a relay that delays every chunk by
    /// `one_way` in each direction, with no bandwidth limit: a stream's
    /// throughput is then bounded by its window and the round trip.
    async fn delayed_link(one_way: Duration) -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        async fn connected() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let near = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (far, _) = listener.accept().await.unwrap();
            near.set_nodelay(true).unwrap();
            far.set_nodelay(true).unwrap();
            (near, far)
        }
        fn pipe(mut from: tokio::net::tcp::OwnedReadHalf, mut to: tokio::net::tcp::OwnedWriteHalf, one_way: Duration) {
            let (tx, mut rx) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                while let Ok(n) = from.read(&mut buf).await {
                    if n == 0 || tx.send((tokio::time::Instant::now() + one_way, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                while let Some((at, chunk)) = rx.recv().await {
                    tokio::time::sleep_until(at).await;
                    if to.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
        }
        let (a, a_relay) = connected().await;
        let (b, b_relay) = connected().await;
        let (ar, aw) = a_relay.into_split();
        let (br, bw) = b_relay.into_split();
        pipe(ar, bw, one_way);
        pipe(br, aw, one_way);
        (a, b)
    }

    /// Bytes per second of `streams` parallel downloads (the client side
    /// writes, the server side reads, as for origin responses), measured
    /// over `measure` after `warmup`.
    async fn download_rate(rtt: Duration, cfg: fn() -> yamux::Config, streams: usize) -> f64 {
        let (warmup, measure) = (Duration::from_secs(2), Duration::from_secs(3));
        let (server_io, client_io) = delayed_link(rtt / 2).await;
        let server = Session::with_config(server_io, yamux::Mode::Server, cfg());
        let mut client = Session::with_config(client_io, yamux::Mode::Client, cfg());
        tokio::spawn(async move {
            while let Some(mut s) = client.next().await {
                tokio::spawn(async move {
                    let chunk = vec![7u8; 64 * 1024];
                    while s.write_all(&chunk).await.is_ok() {}
                });
            }
        });
        let counted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        for _ in 0..streams {
            let mut s = server.control().open_stream().await.unwrap();
            // Yamux opens lazily: the first write announces the stream.
            s.write_all(b"go").await.unwrap();
            let counted = counted.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    counted.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
        tokio::time::sleep(warmup).await;
        let before = counted.load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(measure).await;
        let after = counted.load(std::sync::atomic::Ordering::Relaxed);
        drop(server);
        (after - before) as f64 / measure.as_secs_f64()
    }

    /// Throughput by window and round trip (`cargo test -p tunnel-protocol
    /// --release -- --ignored --nocapture window_throughput`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "measurement, takes about a minute"]
    async fn window_throughput() {
        type Named = (&'static str, fn() -> yamux::Config);
        let configs: [Named; 4] = [
            ("before: 600 streams, no headroom", || window_config(600, 0)),
            ("192 streams, no headroom", || window_config(192, 0)),
            ("192 streams, 2 MiB headroom", || window_config(192, 2 << 20)),
            ("now: 192 streams, 8 MiB headroom", config),
        ];
        for rtt_ms in [10u64, 50, 100] {
            let rtt = Duration::from_millis(rtt_ms);
            for (name, cfg) in configs {
                let one = download_rate(rtt, cfg, 1).await / 1e6;
                let four = download_rate(rtt, cfg, 4).await / 1e6;
                println!("rtt {rtt_ms:>3} ms | {name:<34} | 1 stream {one:>7.1} MB/s | 4 streams {four:>7.1} MB/s");
            }
        }
    }

    #[tokio::test]
    async fn dropping_the_session_ends_the_peer() {
        let (client, mut server) = pair();
        drop(client);
        assert!(tokio::time::timeout(Duration::from_secs(2), server.next()).await.unwrap().is_none());
    }
}
