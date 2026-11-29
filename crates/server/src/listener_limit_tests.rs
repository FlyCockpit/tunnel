//! Resource limits of the public listeners, over real sockets: connection
//! caps, idle and stalled-visitor timeouts, the proxy buffer budget, rate
//! limits that run before a body is read, and `Host` validation.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::tests::{
    ID, OriginStream, PREVIEW, body_text, create_tunnel, live_streams, streaming_sandbox, test_state, test_state_with,
};
use super::*;
use crate::db::AccessMode;
use crate::util::full;

fn short() -> Timeouts {
    Timeouts {
        idle: Duration::from_millis(300),
        stall: Duration::from_millis(300),
        close_grace: Duration::from_millis(300),
        tick: Duration::from_millis(25),
    }
}

/// A listener on loopback whose accepted sockets have a small send buffer,
/// so a visitor that stops reading backs up quickly.
fn small_buffer_listener() -> TcpListener {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(16 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket.listen(64).unwrap()
}

async fn small_buffer_connect(addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    socket.connect(addr).await.unwrap()
}

/// Serve every accepted connection with `serve_watched` (`short` limits) and
/// the real router, as the `:443` listener does after TLS. Yields once per
/// connection the server finished with.
fn serve_routed(state: &Arc<AppState>, listener: TcpListener) -> tokio::sync::mpsc::UnboundedReceiver<()> {
    let state = state.clone();
    let (ended_tx, ended) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = listener.accept().await.unwrap();
            let state = state.clone();
            let ended_tx = ended_tx.clone();
            tokio::spawn(async move {
                let hosts = Arc::new(Hosts::new(&state));
                let _ = serve_watched(tcp, ConnWatch::new(short()), move |req| {
                    let state = state.clone();
                    let hosts = hosts.clone();
                    async move { route(state, &hosts, peer, req).await }
                })
                .await;
                let _ = ended_tx.send(());
            });
        }
    });
    ended
}

/// Whether the peer closed `tcp` within `within` (EOF or reset).
async fn closed_within(tcp: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, tcp.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

// ------------------------------------------------------------ connections

#[tokio::test]
async fn connections_over_the_per_address_cap_are_closed_at_accept_on_both_listeners() {
    let state = test_state_with(&[], |c| c.limits.max_connections_per_ip = 2);
    let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https.local_addr().unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    tokio::spawn(serve_https(state.clone(), https));
    tokio::spawn(serve_http_redirect(state.clone(), http));

    // Two held connections (a TLS handshake that never starts, an idle :80).
    let mut first = TcpStream::connect(https_addr).await.unwrap();
    let _second = TcpStream::connect(http_addr).await.unwrap();
    assert!(!closed_within(&mut first, Duration::from_millis(300)).await, "under the cap: kept");
    let mut third = TcpStream::connect(https_addr).await.unwrap();
    assert!(closed_within(&mut third, Duration::from_secs(2)).await, "over the cap: closed at once");
    let mut fourth = TcpStream::connect(http_addr).await.unwrap();
    assert!(closed_within(&mut fourth, Duration::from_secs(2)).await, ":80 shares the count");

    // Closing one frees its place.
    drop(first);
    let mut served = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut again = TcpStream::connect(http_addr).await.unwrap();
        again.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), again.read(&mut buf)).await
            && n > 0
        {
            assert!(buf.starts_with(b"HTTP/1.1 308"), "{:?}", String::from_utf8_lossy(&buf[..n]));
            served = true;
            break;
        }
    }
    assert!(served, "a released place is reused");
}

#[tokio::test]
async fn the_server_wide_cap_counts_every_address() {
    let state = test_state_with(&[], |c| c.limits.max_connections = 1);
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = http.local_addr().unwrap();
    tokio::spawn(serve_http_redirect(state.clone(), http));
    let mut kept = TcpStream::connect(addr).await.unwrap();
    let mut refused = TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut refused, Duration::from_secs(2)).await);
    assert!(!closed_within(&mut kept, Duration::from_millis(200)).await);
}

/// A small plain-HTTP server under `serve_watched` answering "ok".
async fn ok_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(serve_watched(tcp, ConnWatch::new(short()), |_req| async { Response::new(full("ok")) }));
        }
    });
    addr
}

#[tokio::test]
async fn an_idle_http1_keep_alive_connection_is_closed() {
    let addr = ok_server().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    let conn = tokio::spawn(conn);
    let req = Request::builder().uri("/").header(header::HOST, "x").body(crate::util::empty()).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "ok");
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(3), conn).await.expect("closed when idle").unwrap().unwrap();
    assert!(started.elapsed() >= Duration::from_millis(250), "{:?}", started.elapsed());
}

#[tokio::test]
async fn an_idle_http2_connection_gets_goaway_and_is_closed() {
    let addr = ok_server().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)).await.unwrap();
    let conn = tokio::spawn(conn);
    let req = Request::builder().uri("http://x/").body(crate::util::empty()).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "ok");
    tokio::time::timeout(Duration::from_secs(3), conn).await.expect("closed when idle").unwrap().unwrap();
}

#[tokio::test]
async fn a_connection_that_never_sends_a_request_is_closed() {
    let addr = ok_server().await;
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut tcp, Duration::from_secs(3)).await);
}

// ------------------------------------------------- stalled visitors (proxy)

/// Push chunks to the origin side of a response until the path to the
/// visitor is full (a send waits) or the response was cut (the origin's
/// body is gone), so the visitor's stall is real.
async fn fill(origin: &tokio::sync::mpsc::Sender<bytes::Bytes>) {
    let chunk = bytes::Bytes::from(vec![b'x'; 16 * 1024]);
    for _ in 0..2048 {
        match tokio::time::timeout(Duration::from_millis(500), origin.send(chunk.clone())).await {
            Ok(Ok(())) => {}
            Err(_) | Ok(Err(_)) => return,
        }
    }
    panic!("32 MiB went through a visitor that does not read");
}

struct Preview {
    state: Arc<AppState>,
    _session: tunnel_protocol::mux::Session,
    origins: tokio::sync::mpsc::UnboundedReceiver<OriginStream>,
    addr: SocketAddr,
    /// One message per visitor connection the server finished with.
    ended: tokio::sync::mpsc::UnboundedReceiver<()>,
}

async fn public_preview() -> Preview {
    let state = test_state(&[]);
    create_tunnel(&state, AccessMode::Public).await;
    let (session, origins) = streaming_sandbox(&state).await;
    let listener = small_buffer_listener();
    let addr = listener.local_addr().unwrap();
    let ended = serve_routed(&state, listener);
    Preview { state, _session: session, origins, addr, ended }
}

fn preview_get(path: &str, h2: bool) -> Request<Body> {
    let mut req = Request::builder().uri(if h2 { format!("https://{PREVIEW}{path}") } else { path.to_string() });
    if !h2 {
        req = req.header(header::HOST, PREVIEW);
    }
    req.body(crate::util::empty()).unwrap()
}

async fn stalled_visitor_is_cut(h2: bool) {
    let Preview { state, _session, mut origins, addr, mut ended } = public_preview().await;
    let tcp = small_buffer_connect(addr).await;
    // The response body is kept but never read: no TCP reads (HTTP/1.1), no
    // stream window given back (HTTP/2).
    let status = if h2 {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let resp = sender.send_request(preview_get("/events", true)).await.unwrap();
        let status = resp.status();
        std::mem::forget(resp.into_body());
        std::mem::forget(sender);
        status
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let resp = sender.send_request(preview_get("/events", false)).await.unwrap();
        let status = resp.status();
        std::mem::forget(resp.into_body());
        std::mem::forget(sender);
        status
    };
    assert_eq!(status, StatusCode::OK);
    let (_, origin, _) = origins.recv().await.unwrap();
    assert_eq!(live_streams(&state), 1);
    fill(&origin).await;
    // The stall limit releases the origin stream and the request slot …
    tokio::time::timeout(Duration::from_secs(5), origin.closed()).await.expect("origin released");
    for _ in 0..100 {
        if live_streams(&state) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(live_streams(&state), 0, "slot released");
    // … and the connection, now holding only a stalled response, is closed.
    tokio::time::timeout(Duration::from_secs(5), ended.recv()).await.expect("visitor connection closed");
}

#[tokio::test]
async fn an_http1_visitor_that_stops_reading_releases_the_origin_the_slot_and_the_connection() {
    stalled_visitor_is_cut(false).await;
}

#[tokio::test]
async fn an_http2_visitor_that_grants_no_window_releases_the_origin_the_slot_and_the_connection() {
    stalled_visitor_is_cut(true).await;
}

#[tokio::test]
async fn a_silent_origin_is_not_a_stall() {
    let Preview { state, _session, mut origins, addr, mut ended } = public_preview().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let resp = sender.send_request(preview_get("/events", false)).await.unwrap();
    let mut body = resp.into_body();
    let (_, origin, _) = origins.recv().await.unwrap();
    origin.send(bytes::Bytes::from_static(b"data: 1\n\n")).await.unwrap();
    assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap(), "data: 1\n\n");
    // Longer than the stall, idle and grace limits together.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    origin.send(bytes::Bytes::from_static(b"data: 2\n\n")).await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(2), body.frame()).await.unwrap().unwrap().unwrap();
    assert_eq!(next.into_data().unwrap(), "data: 2\n\n");
    assert_eq!(live_streams(&state), 1);
    assert!(ended.try_recv().is_err(), "the connection stayed open");
}

// ------------------------------------------------------ proxy buffer budget

/// Open an SSE response on the preview from `peer` (its own connection).
async fn open_events(
    state: &Arc<AppState>,
    origins: &mut tokio::sync::mpsc::UnboundedReceiver<OriginStream>,
    peer: &str,
) -> (StatusCode, Option<(Incoming, tokio::sync::mpsc::Sender<bytes::Bytes>)>) {
    let peer: SocketAddr = peer.parse().unwrap();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let service_state = state.clone();
    tokio::spawn(async move {
        let svc = service_fn(move |req| {
            let state = service_state.clone();
            let hosts = Hosts::new(&state);
            async move { Ok::<_, Infallible>(route(state, &hosts, peer, req).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(server), svc).await;
    });
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client)).await.unwrap();
    tokio::spawn(conn);
    let resp = sender.send_request(preview_get("/events", false)).await.unwrap();
    let status = resp.status();
    if status != StatusCode::OK {
        return (status, None);
    }
    // The origin's sender keeps the response open.
    let (_, origin, _) = origins.recv().await.unwrap();
    (status, Some((resp.into_body(), origin)))
}

#[tokio::test]
async fn one_address_gets_only_its_share_of_proxied_requests() {
    let state = test_state_with(&[], |c| c.limits.max_proxy_requests_per_ip = 2);
    create_tunnel(&state, AccessMode::Public).await;
    let (_session, mut origins) = streaming_sandbox(&state).await;
    let a = open_events(&state, &mut origins, "203.0.113.5:1000").await;
    let b = open_events(&state, &mut origins, "203.0.113.5:1001").await;
    assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK));
    let over = open_events(&state, &mut origins, "203.0.113.5:1002").await;
    assert_eq!(over.0, StatusCode::SERVICE_UNAVAILABLE);
    // Same /64 for IPv6; another address is unaffected.
    let other = open_events(&state, &mut origins, "198.51.100.9:1000").await;
    assert_eq!(other.0, StatusCode::OK);
    drop(a);
    for _ in 0..100 {
        if live_streams(&state) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let again = open_events(&state, &mut origins, "203.0.113.5:1003").await;
    assert_eq!(again.0, StatusCode::OK, "a finished request frees its share");
}

#[tokio::test]
async fn the_server_wide_buffer_budget_sheds_with_server_busy() {
    // 1 MiB buys three streams of `PROXY_BYTES_PER_STREAM` (320 KiB).
    assert_eq!((1 << 20) / crate::admission::PROXY_BYTES_PER_STREAM, 3);
    let state = test_state_with(&[], |c| c.limits.proxy_memory_mib = 1);
    create_tunnel(&state, AccessMode::Public).await;
    let (_session, mut origins) = streaming_sandbox(&state).await;
    let mut held = Vec::new();
    for i in 0..3 {
        let (status, body) = open_events(&state, &mut origins, &format!("198.51.100.{i}:1")).await;
        assert_eq!(status, StatusCode::OK);
        held.push(body);
    }
    let (status, _) = open_events(&state, &mut origins, "198.51.100.200:1").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

// --------------------------------------------- limits before a body is read

#[tokio::test]
async fn device_polls_over_the_limit_are_slowed_down_before_the_body_arrives() {
    let state = test_state(&[]);
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    while state.ui.device_token_limiter.check(ip) {}
    let (client, server) = tokio::io::duplex(64 * 1024);
    let service_state = state.clone();
    tokio::spawn(async move {
        let svc = service_fn(move |req| {
            let state = service_state.clone();
            let hosts = Hosts::new(&state);
            async move { Ok::<_, Infallible>(route(state, &hosts, "127.0.0.1:1".parse().unwrap(), req).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(server), svc).await;
    });
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client)).await.unwrap();
    tokio::spawn(conn);
    // A body that never finishes.
    use futures_util::StreamExt;
    let first: Result<http_body::Frame<bytes::Bytes>, crate::util::BoxError> =
        Ok(http_body::Frame::data(bytes::Bytes::from_static(b"{\"device_code\":")));
    let body =
        http_body_util::StreamBody::new(futures_util::stream::iter([first]).chain(futures_util::stream::pending()));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/device/token")
        .header(header::HOST, "api.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "100")
        .body(body)
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req))
        .await
        .expect("answered at once")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("\"slow_down\""), "{body}");
}

#[tokio::test]
async fn session_checks_are_rate_limited_per_address() {
    let state = test_state_with(&[], |c| c.ui_host = Some("ui.example.com".into()));
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    while state.ui.session_lookup.address(ip).is_ok() {}
    let resp = super::tests::request_from(
        &state,
        "127.0.0.1:9".parse().unwrap(),
        "ui.example.com",
        "/ui/api/session",
        Method::GET,
        &[("x-tunnel-csrf", "1")],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key(header::RETRY_AFTER));
    assert!(body_text(resp).await.contains("rate_limited"));
    // Another address still gets its answer.
    let other = super::tests::request_from(
        &state,
        "198.51.100.1:9".parse().unwrap(),
        "ui.example.com",
        "/ui/api/session",
        Method::GET,
        &[("x-tunnel-csrf", "1")],
    )
    .await;
    assert_ne!(other.status(), StatusCode::TOO_MANY_REQUESTS);
}

// ------------------------------------------------------------------ Host

#[test]
fn only_one_dns_label_in_front_of_the_zone_is_a_preview() {
    let state = test_state(&[]);
    let hosts = Hosts::new(&state);
    assert_eq!(hosts.preview_label(PREVIEW), Some(&*format!("3000-{ID}")));
    for bad in [
        "evil.example/.previews.example.com",
        "a.b.previews.example.com",
        "-x.previews.example.com",
        "x-.previews.example.com",
        "a@b.previews.example.com",
        ".previews.example.com",
        &format!("{}.previews.example.com", "a".repeat(64)),
    ] {
        assert_eq!(hosts.preview_label(bad), None, "{bad}");
    }
    assert!(is_dns_label(&"a".repeat(63)));
}

#[test]
fn the_port_80_redirect_never_echoes_a_raw_host() {
    let state = test_state(&[]);
    let hosts = Hosts::new(&state);
    let redirect_for = |host: &str| {
        let req = Request::builder().uri("/p?q=1").header(header::HOST, host).body(()).unwrap();
        redirect(&hosts, &req)
    };
    let ok = redirect_for(PREVIEW);
    assert_eq!(ok.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(ok.headers()[header::LOCATION], format!("https://{PREVIEW}/p?q=1"));
    for bad in ["evil.example/.previews.example.com", "a.b.previews.example.com"] {
        let resp = redirect_for(bad);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert!(resp.headers().get(header::LOCATION).is_none());
    }
}

#[tokio::test]
async fn a_preview_body_larger_than_the_window_still_arrives_whole() {
    // A reading visitor is never cut, however long the download.
    let Preview { _session, mut origins, addr, .. } = public_preview().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let resp = sender.send_request(preview_get("/events", false)).await.unwrap();
    let mut body = resp.into_body();
    let (_, origin, _) = origins.recv().await.unwrap();
    let total = 8 << 20;
    tokio::spawn(async move {
        let chunk = bytes::Bytes::from(vec![b'y'; 64 * 1024]);
        for _ in 0..total / chunk.len() {
            origin.send(chunk.clone()).await.unwrap();
            // Slower than the stall limit overall, never stalled per chunk.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let mut got = 0;
    while got < total {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap();
        got += frame.into_data().unwrap().len();
    }
    assert_eq!(got, total);
}

#[tokio::test]
async fn the_icon_answers_head_without_a_body_over_http2() {
    let Preview { addr, _session, .. } = public_preview().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method(Method::HEAD)
        .uri(format!("https://{PREVIEW}{}", pages::icon_svg_path()))
        .body(crate::util::empty())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()[header::CONTENT_LENGTH].to_str().unwrap().parse::<usize>().unwrap() > 1000);
    // The h2 client fails a HEAD response that carries DATA.
    assert!(resp.into_body().collect().await.unwrap().to_bytes().is_empty());
}

#[tokio::test]
async fn an_upload_keeps_its_slot_after_an_early_response() {
    // `/accept` answers at once with an empty body while the upload goes on.
    let Preview { state, _session, mut origins, addr, mut ended } = public_preview().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let (up_tx, up_rx) = tokio::sync::mpsc::channel::<Result<http_body::Frame<bytes::Bytes>, crate::util::BoxError>>(4);
    let upload = http_body_util::StreamBody::new(futures_util::stream::unfold(up_rx, |mut rx| async {
        rx.recv().await.map(|f| (f, rx))
    }));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/accept")
        .header(header::HOST, PREVIEW)
        .body(Body::new(upload))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.into_body().collect().await.unwrap().to_bytes().is_empty());
    let (_, _origin, mut seen) = origins.recv().await.unwrap();
    up_tx.send(Ok(http_body::Frame::data(bytes::Bytes::from_static(b"part")))).await.unwrap();
    assert_eq!(seen.frame().await.unwrap().unwrap().into_data().unwrap(), "part");
    // The response is done, the upload is not: the slot stays taken and the
    // connection stays open past the idle and grace limits.
    tokio::time::sleep(Duration::from_millis(400)).await;
    up_tx.send(Ok(http_body::Frame::data(bytes::Bytes::from_static(b"more")))).await.unwrap();
    assert_eq!(seen.frame().await.unwrap().unwrap().into_data().unwrap(), "more");
    tokio::time::sleep(Duration::from_millis(400)).await;
    up_tx.send(Ok(http_body::Frame::data(bytes::Bytes::from_static(b"end")))).await.unwrap();
    assert_eq!(seen.frame().await.unwrap().unwrap().into_data().unwrap(), "end");
    assert_eq!(live_streams(&state), 1, "the upload still holds its slot");
    assert!(ended.try_recv().is_err(), "the connection stayed open during the upload");
    drop(up_tx);
    assert!(seen.frame().await.is_none(), "the upload completed");
    for _ in 0..100 {
        if live_streams(&state) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(live_streams(&state), 0, "released once both directions are done");
}

#[tokio::test]
async fn finished_responses_h2_still_queues_count_as_stalled() {
    // A one-byte stream window: every page is queued after its first byte,
    // its body done and dropped. A silent SSE stream keeps the connection
    // active, so only the stalled-response limit can close it.
    let Preview { _session, mut origins, addr, mut ended, .. } = public_preview().await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1)
        .handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let events = sender.send_request(preview_get("/events", true)).await.unwrap();
    let _origin = origins.recv().await.unwrap();
    let mut stuck = Vec::new();
    for _ in 0..=crate::conn_watch::MAX_STALLED {
        let req = Request::builder().uri("https://unknown.example.org/").body(crate::util::empty()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        stuck.push(resp);
    }
    tokio::time::timeout(Duration::from_secs(5), ended.recv()).await.expect("connection closed");
    drop((events, stuck));
}

/// `POST` `body` to `host` `path` through the router from 127.0.0.1.
async fn post(state: &Arc<AppState>, host: &str, path: &str, body: Body) -> Response<Incoming> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let service_state = state.clone();
    tokio::spawn(async move {
        let svc = service_fn(move |req| {
            let state = service_state.clone();
            let hosts = Hosts::new(&state);
            async move { Ok::<_, Infallible>(route(state, &hosts, "127.0.0.1:7".parse().unwrap(), req).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(server), svc).await;
    });
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client)).await.unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), sender.send_request(req)).await.unwrap().unwrap()
}

#[tokio::test]
async fn sign_in_forms_hold_a_place_in_the_body_budget_and_may_arrive_in_tiny_frames() {
    let state = test_state(&[]);
    create_tunnel(&state, AccessMode::Password).await;
    let zone = "previews.example.com";
    let form = b"to=3000-zzzzzzzzzz&username=visitor&password=wrong";
    let tiny = || {
        let frames = futures_util::stream::iter(
            form.iter().map(|b| Ok::<_, crate::util::BoxError>(http_body::Frame::data(bytes::Bytes::from(vec![*b])))),
        );
        Body::new(http_body_util::StreamBody::new(frames))
    };
    // Read whole from one-byte frames: an unknown preview, not a broken form.
    assert_eq!(post(&state, zone, "/__login", tiny()).await.status(), StatusCode::NOT_FOUND);
    // An address whose share of bodies is taken waits its turn.
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let held: Vec<_> = (0..crate::admission::BODIES_IN_FLIGHT_PER_IP).map(|_| state.admit_body(ip).unwrap()).collect();
    let busy = post(&state, zone, "/__login", tiny()).await;
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(held);
    assert_eq!(post(&state, zone, "/__login", tiny()).await.status(), StatusCode::NOT_FOUND);
    // Too large is still refused.
    let big = post(&state, zone, "/__login", crate::util::full(vec![b'a'; 9 * 1024])).await;
    assert_eq!(big.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
