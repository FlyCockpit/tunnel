//! Request bodies of the API and the web UI, read in full before routing:
//! bounded in size, in time, and in how many are held at once (server-wide
//! and per address), so slow, endless or parallel bodies cannot pile up.

use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};

use crate::admission::{Permit, Refused};
use crate::api::{ApiError, PeerAddr};
use crate::state::AppState;
use crate::util::{BoxError, Unbounded};

/// Largest body accepted. The largest real bodies (a tunnel's 16 KiB of
/// metadata, JSON-escaped) fit several times over.
pub const BODY_LIMIT: usize = 256 * 1024;
/// The whole body must arrive within this long.
pub const BODY_DEADLINE: Duration = Duration::from_secs(10);

/// The request with its body read, and its place in the server's body
/// budget (`AppState::admit_body`), held until the caller drops it (after
/// the handler ran).
pub type Read = (Request<axum::body::Body>, Option<Permit>);

pub async fn read<B>(state: &AppState, req: Request<B>) -> Result<Read, ApiError>
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    read_within(|ip| state.admit_body(ip), req, BODY_DEADLINE).await
}

async fn read_within<B>(
    admit: impl FnOnce(IpAddr) -> Result<Permit, Refused>,
    req: Request<B>,
    deadline: Duration,
) -> Result<Read, ApiError>
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let (parts, body) = req.into_parts();
    if body.is_end_stream() {
        return Ok((Request::from_parts(parts, axum::body::Body::empty()), None));
    }
    // A declared length over the limit is refused before anything is read.
    if body.size_hint().lower() > BODY_LIMIT as u64 {
        return Err(too_large());
    }
    let permit = match parts.extensions.get::<PeerAddr>() {
        Some(PeerAddr(peer)) => Some(admit(peer.ip()).map_err(|_| {
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "Too many requests in progress; try again shortly")
        })?),
        None => None,
    };
    match tokio::time::timeout(deadline, collect(body)).await {
        Ok(Ok(bytes)) => Ok((Request::from_parts(parts, axum::body::Body::from(bytes)), permit)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "The request body took too long to arrive; send it again",
        )),
    }
}

async fn collect<B>(body: B) -> Result<Bytes, ApiError>
where
    B: http_body::Body<Data = Bytes>,
{
    crate::util::collect_bounded(body, BODY_LIMIT).await.map_err(|e| match e {
        Unbounded::TooLarge => too_large(),
        Unbounded::Unreadable => {
            ApiError::new(StatusCode::BAD_REQUEST, "bad_request", "The request body could not be read")
        }
    })
}

fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        format!("The request body is larger than {} KiB", BODY_LIMIT >> 10),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full, StreamBody};

    fn request<B>(body: B) -> Request<B> {
        let mut req = Request::builder().uri("/v1/x").body(body).unwrap();
        req.extensions_mut().insert(PeerAddr("203.0.113.9:1".parse().unwrap()));
        req
    }

    fn budget() -> std::sync::Arc<crate::admission::Admission> {
        crate::admission::Admission::new(crate::admission::BODIES_IN_FLIGHT, crate::admission::BODIES_IN_FLIGHT_PER_IP)
    }

    async fn read<B>(budget: &std::sync::Arc<crate::admission::Admission>, req: Request<B>) -> Result<Read, ApiError>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        read_within(|ip| budget.try_admit(ip), req, BODY_DEADLINE).await
    }

    #[tokio::test]
    async fn reads_small_bodies_and_refuses_large_ones() {
        let budget = budget();
        let (ok, permit) = read(&budget, request(Full::new(Bytes::from_static(b"{}")))).await.unwrap();
        assert_eq!(ok.into_body().collect().await.unwrap().to_bytes(), "{}");
        assert!(permit.is_some());
        let big = read(&budget, request(Full::new(Bytes::from(vec![b' '; BODY_LIMIT + 1])))).await.err().unwrap();
        assert_eq!((big.status, big.code), (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"));
        // Bodies without a declared length are cut at the limit too.
        let chunks = futures_util::stream::iter(
            (0..5).map(|_| Ok::<_, BoxError>(http_body::Frame::data(Bytes::from(vec![b' '; BODY_LIMIT / 4])))),
        );
        let streamed = read(&budget, request(StreamBody::new(chunks))).await.err().unwrap();
        assert_eq!(streamed.status, StatusCode::PAYLOAD_TOO_LARGE);
        // Empty bodies take no place.
        let (_, none) = read(&budget, request(http_body_util::Empty::<Bytes>::new())).await.unwrap();
        assert!(none.is_none());
    }

    #[tokio::test]
    async fn a_body_of_tiny_frames_arrives_as_one_buffer() {
        let frames = futures_util::stream::iter(
            (0..10_000u32).map(|i| Ok::<_, BoxError>(http_body::Frame::data(Bytes::from(vec![b'a' + (i % 26) as u8])))),
        );
        let (req, _) = read(&budget(), request(StreamBody::new(frames))).await.unwrap();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), 10_000);
        assert_eq!(&body[..3], b"abc");
    }

    #[tokio::test]
    async fn one_address_holds_only_its_share_of_bodies() {
        let budget = budget();
        let mut held = Vec::new();
        for _ in 0..crate::admission::BODIES_IN_FLIGHT_PER_IP {
            held.push(read(&budget, request(Full::new(Bytes::from_static(b"{}")))).await.unwrap().1);
        }
        let over = read(&budget, request(Full::new(Bytes::from_static(b"{}")))).await.err().unwrap();
        assert_eq!((over.status, over.code), (StatusCode::SERVICE_UNAVAILABLE, "busy"));
        held.pop();
        assert!(read(&budget, request(Full::new(Bytes::from_static(b"{}")))).await.is_ok());
    }

    #[tokio::test]
    async fn a_body_that_stops_arriving_times_out() {
        use futures_util::StreamExt;
        let first: Result<http_body::Frame<Bytes>, BoxError> = Ok(http_body::Frame::data(Bytes::from_static(b"{")));
        let body = StreamBody::new(futures_util::stream::iter([first]).chain(futures_util::stream::pending()));
        let started = std::time::Instant::now();
        let budget = budget();
        let slow =
            read_within(|ip| budget.try_admit(ip), request(body), Duration::from_millis(200)).await.err().unwrap();
        assert_eq!((slow.status, slow.code), (StatusCode::REQUEST_TIMEOUT, "request_timeout"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
