//! Stalled HTTP/2 visitors over real TLS sockets, as on `:443`: the
//! production TLS config (ALPN `h2`), `serve_watched` and the real router,
//! with an idle limit far longer than the stall limit, so the close timing
//! after a stall is measured on its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::tests::{OriginStream, PREVIEW, create_tunnel, live_streams, streaming_sandbox, test_state};
use super::*;
use crate::db::AccessMode;

const STALL: Duration = Duration::from_millis(300);
const GRACE: Duration = Duration::from_secs(1);
/// Far longer than the test may take: an idle close never explains a close here.
const IDLE: Duration = Duration::from_secs(30);

fn timeouts() -> Timeouts {
    Timeouts { idle: IDLE, stall: STALL, close_grace: GRACE, tick: Duration::from_millis(25) }
}

/// A self-signed certificate for the preview zone, loaded the way the server
/// loads its own (files in a directory, `CertStore`), and its root.
struct Cert {
    store: Arc<tls::CertStore>,
    root: rustls::pki_types::CertificateDer<'static>,
    dir: std::path::PathBuf,
}

impl Drop for Cert {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cert() -> Cert {
    let dir = std::env::temp_dir().join("tunnel-test-stall-tls").join(format!(
        "{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let names = vec![PREVIEW.to_string(), "turn.example.com".into()];
    let generated = rcgen::generate_simple_self_signed(names.clone()).unwrap();
    tls::write_cert_files(&dir, &generated.cert.pem(), &generated.signing_key.serialize_pem(), &names).unwrap();
    let store = tls::CertStore::new(dir.clone());
    assert!(store.reload().unwrap());
    Cert { store, root: generated.cert.der().clone(), dir }
}

struct TlsPreview {
    state: Arc<AppState>,
    _session: tunnel_protocol::mux::Session,
    origins: tokio::sync::mpsc::UnboundedReceiver<OriginStream>,
    addr: SocketAddr,
    cert: Cert,
    /// One message per visitor connection the server finished with.
    ended: tokio::sync::mpsc::UnboundedReceiver<()>,
}

/// A public preview behind a TLS listener whose sockets have small buffers.
async fn tls_preview() -> TlsPreview {
    let state = test_state(&[]);
    create_tunnel(&state, AccessMode::Public).await;
    let (session, origins) = streaming_sandbox(&state).await;
    let cert = cert();
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(16 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener: TcpListener = socket.listen(64).unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(cert.store.clone())));
    let (ended_tx, ended) = tokio::sync::mpsc::unbounded_channel();
    let serving = state.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = listener.accept().await.unwrap();
            let (state, acceptor, ended_tx) = (serving.clone(), acceptor.clone(), ended_tx.clone());
            tokio::spawn(async move {
                let tls = acceptor.accept(tcp).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                let hosts = Arc::new(Hosts::new(&state));
                let _ = serve_watched(tls, ConnWatch::new(timeouts()), move |req| {
                    let state = state.clone();
                    let hosts = hosts.clone();
                    async move { route(state, &hosts, peer, req).await }
                })
                .await;
                let _ = ended_tx.send(());
            });
        }
    });
    TlsPreview { state, _session: session, origins, addr, cert, ended }
}

/// An HTTP/2-over-TLS visitor that grants each stream a one-byte window and
/// gives window back only for the bodies it reads. The returned handle ends
/// when the server has closed the connection.
async fn visitor(p: &TlsPreview) -> (hyper::client::conn::http2::SendRequest<Body>, tokio::task::JoinHandle<()>) {
    let tls = tls_connect(p).await;
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1)
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let conn = tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender, conn)
}

/// A TLS connection to the preview listener that offers only `h2`.
async fn tls_connect(p: &TlsPreview) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(p.cert.root.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(tunnel_protocol::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    let tcp: TcpStream = socket.connect(p.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(PREVIEW).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp).await.unwrap()
}

fn get(path: &str) -> Request<Body> {
    Request::builder().uri(format!("https://{PREVIEW}{path}")).body(crate::util::empty()).unwrap()
}

/// Push to a response until its origin side is gone (the stall cut it):
/// the one-byte window holds everything after the first chunk.
async fn until_cut(origin: &tokio::sync::mpsc::Sender<bytes::Bytes>) -> Instant {
    let chunk = bytes::Bytes::from(vec![b'x'; 16 * 1024]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        // A send that waits (the path is full) or went through: keep pushing.
        if let Ok(Err(_)) = tokio::time::timeout(Duration::from_millis(50), origin.send(chunk.clone())).await {
            return Instant::now();
        }
    }
    panic!("the stalled response was not cut");
}

async fn wait_for_no_streams(state: &AppState) {
    for _ in 0..100 {
        if live_streams(state) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("origin streams still open: {}", live_streams(state));
}

#[tokio::test]
async fn a_visitor_left_with_only_a_stalled_response_is_shut_down_soon_after_the_stall() {
    let mut p = tls_preview().await;
    let (mut sender, conn) = visitor(&p).await;
    let started = Instant::now();
    let resp = sender.send_request(get("/download")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Kept but never read: no window is given back.
    let _unread = resp.into_body();
    let (_, origin, _) = p.origins.recv().await.unwrap();
    let cut = until_cut(&origin).await;
    wait_for_no_streams(&p.state).await;
    // Closed soon after the cut (see the wire-level test below for GOAWAY
    // and the grace): well before any idle limit.
    tokio::time::timeout(GRACE + Duration::from_secs(2), p.ended.recv()).await.expect("server closed it").unwrap();
    tokio::time::timeout(Duration::from_secs(2), conn).await.expect("visitor saw the connection end").unwrap();
    assert!(cut.duration_since(started) >= STALL, "not cut before the stall limit");
    assert!(started.elapsed() < IDLE / 4, "closed {:?} after the request, not an idle period later", started.elapsed());
}

#[tokio::test]
async fn a_stalled_stream_does_not_end_the_streams_beside_it_and_the_close_follows_the_last() {
    let mut p = tls_preview().await;
    let (mut sender, conn) = visitor(&p).await;
    let stalled = sender.send_request(get("/download")).await.unwrap();
    let _unread = stalled.into_body();
    let (_, stalled_origin, _) = p.origins.recv().await.unwrap();
    let events = sender.send_request(get("/events")).await.unwrap();
    assert_eq!(events.status(), StatusCode::OK);
    let mut events = events.into_body();
    let (_, events_origin, _) = p.origins.recv().await.unwrap();
    until_cut(&stalled_origin).await;
    // A silent stream beside the cut one keeps the connection, for longer
    // than the stall and many ticks …
    tokio::time::sleep(STALL * 3).await;
    assert!(p.ended.try_recv().is_err(), "the connection stayed open");
    // … and it still streams: reading gives its window back.
    events_origin.send(bytes::Bytes::from_static(b"data: 1\n\n")).await.unwrap();
    let mut got = Vec::new();
    while got.len() < 9 {
        let frame = tokio::time::timeout(Duration::from_secs(2), events.frame()).await.unwrap().unwrap().unwrap();
        got.extend_from_slice(&frame.into_data().unwrap());
    }
    assert_eq!(got, b"data: 1\n\n");
    assert_eq!(live_streams(&p.state), 1, "only the stalled response's origin stream was released");
    // A new request on the same connection still works.
    let missing = sender
        .send_request(Request::builder().uri("https://unknown.example.org/").body(crate::util::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    drop(missing);
    // Once the live stream ends, only the stalled one is left: closed soon.
    drop(events_origin);
    while tokio::time::timeout(Duration::from_secs(2), events.frame()).await.unwrap().is_some() {}
    let ended_at = Instant::now();
    tokio::time::timeout(GRACE + Duration::from_secs(2), p.ended.recv()).await.expect("closed").unwrap();
    tokio::time::timeout(Duration::from_secs(2), conn).await.expect("visitor saw the connection end").unwrap();
    assert!(ended_at.elapsed() < IDLE / 4);
}

/// One HTTP/2 frame: type, flags, stream, payload.
async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    use tokio::io::AsyncWriteExt;
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut frame = vec![len[1], len[2], len[3], kind, flags];
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame).await.unwrap();
    w.flush().await.unwrap();
}

/// A visitor speaking raw HTTP/2, as e2e11's wire probe did: a one-byte
/// stream window, never a WINDOW_UPDATE, every PING and SETTINGS
/// acknowledged, and it never hangs up by itself (unlike hyper's client,
/// which closes on GOAWAY). Shows what the server sends and when.
#[tokio::test]
async fn on_the_wire_goaway_comes_right_after_the_stall_and_the_close_after_the_grace() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const DATA: u8 = 0x0;
    const HEADERS: u8 = 0x1;
    const SETTINGS: u8 = 0x4;
    const PING: u8 = 0x6;
    const GOAWAY: u8 = 0x7;
    let mut p = tls_preview().await;
    let tls = tls_connect(&p).await;
    let (mut rd, mut wr) = tokio::io::split(tls);
    wr.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
    // SETTINGS_INITIAL_WINDOW_SIZE (4) = 1.
    write_frame(&mut wr, SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1]).await;
    // HPACK literals without indexing or Huffman coding.
    let mut block = Vec::new();
    for (name, value) in [(":method", "GET"), (":scheme", "https"), (":authority", PREVIEW), (":path", "/download")] {
        block.push(0);
        block.push(u8::try_from(name.len()).unwrap());
        block.extend_from_slice(name.as_bytes());
        block.push(u8::try_from(value.len()).unwrap());
        block.extend_from_slice(value.as_bytes());
    }
    // END_STREAM | END_HEADERS on stream 1.
    write_frame(&mut wr, HEADERS, 0x5, 1, &block).await;
    let (_, origin, _) = p.origins.recv().await.unwrap();
    let pushing = tokio::spawn(async move { until_cut(&origin).await });
    let mut goaway = None;
    let mut data = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let eof = loop {
        let mut head = [0u8; 9];
        if tokio::time::timeout_at(deadline, rd.read_exact(&mut head)).await.expect("closed in time").is_err() {
            break Instant::now();
        }
        let len = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
        let mut payload = vec![0u8; len];
        if rd.read_exact(&mut payload).await.is_err() {
            break Instant::now();
        }
        match (head[3], head[4] & 1) {
            (SETTINGS, 0) => write_frame(&mut wr, SETTINGS, 1, 0, &[]).await,
            (PING, 0) => write_frame(&mut wr, PING, 1, 0, &payload).await,
            (GOAWAY, _) => {
                let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                assert_eq!(code, 0, "NO_ERROR");
                goaway.get_or_insert(Instant::now());
            }
            (DATA, _) => data += len,
            _ => {}
        }
    };
    let cut = pushing.await.unwrap();
    let goaway = goaway.expect("GOAWAY before the close");
    assert!(data <= 1, "the one-byte window held: {data} bytes");
    // GOAWAY at the sweep that cut the response (the origin side notices the
    // cut a little later, so either may come first) …
    let after_cut = goaway.saturating_duration_since(cut);
    assert!(goaway + Duration::from_millis(500) >= cut && after_cut < Duration::from_millis(500), "{after_cut:?}");
    // … and the socket is closed when the grace runs out, not before.
    let grace = eof.duration_since(goaway);
    assert!(grace >= GRACE - Duration::from_millis(100) && grace < GRACE + Duration::from_secs(1), "{grace:?}");
    tokio::time::timeout(Duration::from_secs(1), p.ended.recv()).await.unwrap().unwrap();
}

#[path = "tls_negotiation_tests.rs"]
mod negotiation_tests;
