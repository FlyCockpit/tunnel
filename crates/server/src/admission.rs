//! Counting admission: at most `global` holders at once, and at most
//! `per_ip` per client address (IPv4, or IPv6 per /64, as the rate limiters
//! bucket them). Used for public connections and for proxied requests.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What hyper buffers per HTTP/2 stream for a visitor that grants no window
/// (hyper's default is 400 KiB).
pub const H2_SEND_BUFFER: usize = 64 * 1024;
/// What one proxied request or WebSocket in progress may buffer for a slow
/// visitor: its tunnel stream's window and the visitor's HTTP/2 send buffer.
/// `limits.proxy_memory_mib` is divided by it.
pub const PROXY_BYTES_PER_STREAM: usize = tunnel_protocol::mux::STREAM_WINDOW + H2_SEND_BUFFER;

/// API, web UI and sign-in form bodies being read or handled at once,
/// server-wide (at most 256 MiB at the API's 256 KiB limit)…
pub const BODIES_IN_FLIGHT: usize = 1024;
/// …and per client address.
pub const BODIES_IN_FLIGHT_PER_IP: usize = 32;

pub struct Admission {
    global: usize,
    per_ip: usize,
    counts: Mutex<Counts>,
}

#[derive(Default)]
struct Counts {
    total: usize,
    by_ip: HashMap<IpAddr, usize>,
}

/// Why a holder was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Global,
    PerIp,
}

/// One admitted holder; released on drop.
pub struct Permit {
    admission: Arc<Admission>,
    ip: IpAddr,
}

impl Admission {
    /// `0` disables that bound.
    pub fn new(global: usize, per_ip: usize) -> Arc<Self> {
        Arc::new(Self { global, per_ip, counts: Mutex::new(Counts::default()) })
    }

    pub fn try_admit(self: &Arc<Self>, ip: IpAddr) -> Result<Permit, Refused> {
        let ip = crate::ratelimit::bucket(ip);
        let mut counts = self.lock();
        if self.global != 0 && counts.total >= self.global {
            return Err(Refused::Global);
        }
        let held = counts.by_ip.get(&ip).copied().unwrap_or(0);
        if self.per_ip != 0 && held >= self.per_ip {
            return Err(Refused::PerIp);
        }
        counts.total += 1;
        counts.by_ip.insert(ip, held + 1);
        Ok(Permit { admission: self.clone(), ip })
    }

    /// Holders right now (all addresses).
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.lock().total
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.admission.lock();
        counts.total -= 1;
        if let Some(n) = counts.by_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.by_ip.remove(&self.ip);
            }
        }
    }
}

/// A connection's stream with its [`Permit`], released when the stream is
/// dropped, also after an HTTP upgrade hands it to a WebSocket.
pub struct Held<T> {
    io: T,
    _permit: Permit,
}

impl<T> Held<T> {
    pub fn new(io: T, permit: Permit) -> Self {
        Self { io, _permit: permit }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Held<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Held<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bounds_per_address_and_overall_and_releases_on_drop() {
        let a = Admission::new(3, 2);
        let first = a.try_admit(ip("203.0.113.1")).unwrap();
        let _second = a.try_admit(ip("203.0.113.1")).unwrap();
        assert_eq!(a.try_admit(ip("203.0.113.1")).err(), Some(Refused::PerIp));
        let _third = a.try_admit(ip("203.0.113.2")).unwrap();
        assert_eq!(a.try_admit(ip("203.0.113.3")).err(), Some(Refused::Global));
        drop(first);
        assert_eq!(a.held(), 2);
        let _again = a.try_admit(ip("203.0.113.1")).unwrap();
        assert!(a.lock().by_ip.len() == 2);
    }

    #[test]
    fn ipv6_counts_per_64_and_mapped_ipv4_as_ipv4() {
        let a = Admission::new(0, 1);
        let _one = a.try_admit(ip("2001:db8::1")).unwrap();
        assert_eq!(a.try_admit(ip("2001:db8::ffff:2")).err(), Some(Refused::PerIp));
        let _other = a.try_admit(ip("2001:db8:0:1::1")).unwrap();
        let _v4 = a.try_admit(ip("198.51.100.7")).unwrap();
        assert_eq!(a.try_admit(ip("::ffff:198.51.100.7")).err(), Some(Refused::PerIp));
    }

    #[test]
    fn released_addresses_leave_no_entries() {
        let a = Admission::new(0, 0);
        let permits: Vec<_> = (0..100).map(|i| a.try_admit(ip(&format!("10.0.0.{i}"))).unwrap()).collect();
        drop(permits);
        assert_eq!(a.held(), 0);
        assert!(a.lock().by_ip.is_empty());
    }
}
