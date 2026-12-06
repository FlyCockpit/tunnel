//! Read the SNI from a TLS ClientHello without losing any bytes for the
//! subsequent handshake, reassembling ClientHellos fragmented across multiple
//! TLS records, so the connection can be routed to the TURN relay or the HTTPS
//! stack before the handshake.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// Largest TLS plaintext record payload (RFC 8446 §5.1, 2^14).
const MAX_RECORD_PAYLOAD: usize = 16_384;
/// Largest ClientHello handshake message (4-byte handshake header + body).
const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;
/// Largest total wire bytes read while reassembling a ClientHello (records + headers).
const MAX_WIRE_BYTES: usize = 68 * 1024;
/// Bytes read per syscall while collecting the ClientHello.
const READ_CHUNK: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniPeek {
    /// Lowercased host name, trailing dot removed.
    Sni(String),
    /// A ClientHello without a host_name server_name entry.
    NoSni,
    /// Not a TLS handshake (or a malformed/oversized one).
    NotTls,
}

/// An I/O stream that replays bytes read during SNI inspection before reading
/// from the inner stream. The prefix buffer is freed as soon as it is drained.
pub struct Prefixed<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> Prefixed<S> {
    pub fn empty(inner: S) -> Self {
        Self { inner, prefix: Vec::new(), pos: 0 }
    }

    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix, pos: 0 }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read until the ClientHello handshake message is complete (reassembling across
/// TLS records if fragmented) or rejected, returning a replay stream that yields
/// every byte read verbatim. Errors with `TimedOut` if the ClientHello does not
/// arrive within `timeout`, `UnexpectedEof` if the peer closes first.
pub async fn peek_sni<S: AsyncRead + Unpin>(mut stream: S, timeout: Duration) -> io::Result<(SniPeek, Prefixed<S>)> {
    let deadline = Instant::now() + timeout;
    let mut prefix = Vec::new();
    let mut reassembler = Reassembler::new();
    let mut scratch = [0u8; READ_CHUNK];
    loop {
        let budget = MAX_WIRE_BYTES.saturating_sub(prefix.len());
        if budget == 0 {
            return Ok((SniPeek::NotTls, Prefixed::new(stream, prefix)));
        }
        let want = budget.min(scratch.len());
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut scratch[..want])).await {
            Ok(res) => res?,
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for ClientHello")),
        };
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed before ClientHello"));
        }
        prefix.extend_from_slice(&scratch[..n]);
        if let Some(result) = reassembler.push(&scratch[..n]) {
            return Ok((result, Prefixed::new(stream, prefix)));
        }
    }
}

/// Incremental, bounded TLS record deframer for a single ClientHello message.
struct Reassembler {
    header: [u8; 5],
    header_len: usize,
    record_remaining: usize,
    handshake: Vec<u8>,
    expected_handshake: Option<usize>,
    wire_bytes: usize,
}

impl Reassembler {
    fn new() -> Self {
        Self {
            header: [0; 5],
            header_len: 0,
            record_remaining: 0,
            handshake: Vec::new(),
            expected_handshake: None,
            wire_bytes: 0,
        }
    }

    /// Feed wire bytes. Returns `None` when more bytes are needed.
    fn push(&mut self, mut input: &[u8]) -> Option<SniPeek> {
        while !input.is_empty() {
            let budget = MAX_WIRE_BYTES.saturating_sub(self.wire_bytes);
            if budget == 0 {
                return Some(SniPeek::NotTls);
            }
            if self.record_remaining == 0 {
                let need = 5 - self.header_len;
                let take = need.min(input.len()).min(budget);
                self.header[self.header_len..self.header_len + take].copy_from_slice(&input[..take]);
                self.header_len += take;
                self.wire_bytes += take;
                input = &input[take..];

                if self.header[0] != 0x16 {
                    return Some(SniPeek::NotTls);
                }
                if self.header_len >= 2 && self.header[1] != 0x03 {
                    return Some(SniPeek::NotTls);
                }
                if self.header_len < 5 {
                    if self.wire_bytes >= MAX_WIRE_BYTES {
                        return Some(SniPeek::NotTls);
                    }
                    return None;
                }
                let record_len = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                self.header_len = 0;
                if record_len == 0 || record_len > MAX_RECORD_PAYLOAD {
                    return Some(SniPeek::NotTls);
                }
                self.record_remaining = record_len;
                if self.wire_bytes >= MAX_WIRE_BYTES {
                    return Some(SniPeek::NotTls);
                }
                continue;
            }

            let take = self.record_remaining.min(input.len()).min(budget);
            let (mut chunk, rest) = input.split_at(take);
            input = rest;
            self.record_remaining -= take;
            self.wire_bytes += take;

            if self.expected_handshake.is_none() {
                let need_hdr = 4 - self.handshake.len();
                let copy_hdr = need_hdr.min(chunk.len());
                self.handshake.extend_from_slice(&chunk[..copy_hdr]);
                chunk = &chunk[copy_hdr..];
                if !self.handshake.is_empty() && self.handshake[0] != 1 {
                    return Some(SniPeek::NotTls);
                }
                if self.handshake.len() == 4 {
                    let hs_len = ((self.handshake[1] as usize) << 16)
                        | ((self.handshake[2] as usize) << 8)
                        | (self.handshake[3] as usize);
                    let total = match 4usize.checked_add(hs_len) {
                        Some(t) if hs_len > 0 && t <= MAX_HANDSHAKE_BYTES => t,
                        _ => return Some(SniPeek::NotTls),
                    };
                    self.expected_handshake = Some(total);
                }
            }
            if let Some(total) = self.expected_handshake {
                let need = total.saturating_sub(self.handshake.len());
                let copy = need.min(chunk.len());
                self.handshake.extend_from_slice(&chunk[..copy]);
                if self.handshake.len() == total {
                    return Some(match parse_client_hello(&self.handshake[4..total]) {
                        Ok(peek) => peek,
                        Err(()) => SniPeek::NotTls,
                    });
                }
            }
            if self.wire_bytes >= MAX_WIRE_BYTES {
                return Some(SniPeek::NotTls);
            }
        }
        None
    }
}

#[cfg(test)]
fn parse(buf: &[u8]) -> Option<SniPeek> {
    let mut r = Reassembler::new();
    r.push(buf)
}

fn parse_client_hello(body: &[u8]) -> Result<SniPeek, ()> {
    let mut r = Reader(body);
    r.skip(2)?; // legacy_version
    r.skip(32)?; // random
    let sid = r.u8().ok_or(())? as usize;
    if sid > 32 {
        return Err(());
    }
    r.skip(sid)?;
    let suites = r.u16().ok_or(())? as usize;
    if suites == 0 || !suites.is_multiple_of(2) {
        return Err(());
    }
    r.skip(suites)?;
    let compression = r.u8().ok_or(())? as usize;
    if compression == 0 {
        return Err(());
    }
    r.skip(compression)?;
    if r.0.is_empty() {
        return Ok(SniPeek::NoSni);
    }
    let ext_len = r.u16().ok_or(())? as usize;
    let mut exts = Reader(r.take(ext_len)?);
    if !r.0.is_empty() {
        return Err(());
    }
    let mut sni: Option<SniPeek> = None;
    while !exts.0.is_empty() {
        let ext_type = exts.u16().ok_or(())?;
        let len = exts.u16().ok_or(())? as usize;
        let data = exts.take(len)?;
        if ext_type == 0 {
            if sni.is_some() {
                return Err(());
            }
            sni = Some(parse_server_name(data)?);
        }
    }
    Ok(sni.unwrap_or(SniPeek::NoSni))
}

fn parse_server_name(data: &[u8]) -> Result<SniPeek, ()> {
    let mut r = Reader(data);
    let list_len = r.u16().ok_or(())? as usize;
    let mut list = Reader(r.take(list_len)?);
    if !r.0.is_empty() {
        return Err(());
    }
    let mut host: Option<String> = None;
    while !list.0.is_empty() {
        let name_type = list.u8().ok_or(())?;
        let len = list.u16().ok_or(())? as usize;
        let name = list.take(len)?;
        if name_type == 0 {
            if host.is_some() {
                return Err(());
            }
            let name = std::str::from_utf8(name).map_err(|_| ())?;
            let trimmed = name.strip_suffix('.').unwrap_or(name);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(());
            }
            host = Some(trimmed.to_ascii_lowercase());
        }
    }
    Ok(host.map_or(SniPeek::NoSni, SniPeek::Sni))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ()> {
        if self.0.len() < n {
            return Err(());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn skip(&mut self, n: usize) -> Result<(), ()> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).ok().map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).ok().map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sni_extension(name: &str) -> Vec<u8> {
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&entry);
        let mut ext = 0u16.to_be_bytes().to_vec();
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&data);
        ext
    }

    fn key_share_extension(group: u16, key_len: usize) -> Vec<u8> {
        let mut entry = group.to_be_bytes().to_vec();
        entry.extend_from_slice(&(key_len as u16).to_be_bytes());
        entry.extend(std::iter::repeat_n(0xab, key_len));
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&entry);
        let mut ext = 51u16.to_be_bytes().to_vec();
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&data);
        ext
    }

    fn handshake_with_extensions(exts: &[u8]) -> Vec<u8> {
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[7u8; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one suite
        hello.extend_from_slice(&[0x01, 0x00]); // null compression
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(exts);

        let mut hs = vec![1u8];
        hs.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&hello);
        hs
    }

    fn wrap_records(handshake: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in handshake.chunks(chunk_size) {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) = sni {
            exts.extend_from_slice(&sni_extension(name));
        }
        // An unrelated extension (supported_versions) before/after SNI doesn't matter.
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        wrap_records(&handshake_with_extensions(&exts), MAX_RECORD_PAYLOAD)
    }

    #[test]
    fn extracts_sni() {
        let rec = client_hello(Some("Turn.Example.com."));
        assert_eq!(parse(&rec), Some(SniPeek::Sni("turn.example.com".into())));
    }

    #[test]
    fn no_sni() {
        assert_eq!(parse(&client_hello(None)), Some(SniPeek::NoSni));
    }

    #[test]
    fn incomplete_needs_more() {
        let rec = client_hello(Some("turn.example.com"));
        for cut in 1..rec.len() {
            assert_eq!(parse(&rec[..cut]), None, "cut at {cut}");
        }
    }

    #[test]
    fn not_tls() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Some(SniPeek::NotTls));
        assert_eq!(parse(&[0x16, 0x01]), Some(SniPeek::NotTls));
        // Zero-length handshake record is forbidden (RFC 8446 §5.1).
        assert_eq!(parse(&[0x16, 0x03, 0x01, 0x00, 0x00]), Some(SniPeek::NotTls));
        // Oversized record (> 2^14).
        assert_eq!(parse(&[0x16, 0x03, 0x01, 0x40, 0x01]), Some(SniPeek::NotTls));
        // Non-ClientHello handshake type.
        assert_eq!(parse(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]), Some(SniPeek::NotTls));
        // Dot-only and control-byte SNIs are invalid.
        assert_eq!(parse(&client_hello(Some("."))), Some(SniPeek::NotTls));
        assert_eq!(parse(&client_hello(Some("bad\x00host"))), Some(SniPeek::NotTls));
        // Duplicate host_name entry in ServerNameList (RFC 6066 §3) is invalid.
        let mut dup_list = Vec::new();
        for name in ["a.example.com", "b.example.com"] {
            dup_list.push(0u8);
            dup_list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            dup_list.extend_from_slice(name.as_bytes());
        }
        let mut dup_data = (dup_list.len() as u16).to_be_bytes().to_vec();
        dup_data.extend_from_slice(&dup_list);
        let mut dup_ext = 0u16.to_be_bytes().to_vec();
        dup_ext.extend_from_slice(&(dup_data.len() as u16).to_be_bytes());
        dup_ext.extend_from_slice(&dup_data);
        assert_eq!(
            parse(&wrap_records(&handshake_with_extensions(&dup_ext), MAX_RECORD_PAYLOAD)),
            Some(SniPeek::NotTls)
        );
        // Trailing malformed extension after valid SNI is rejected.
        let mut trailing_bad = sni_extension("turn.example.com");
        trailing_bad.push(0xff);
        assert_eq!(
            parse(&wrap_records(&handshake_with_extensions(&trailing_bad), MAX_RECORD_PAYLOAD)),
            Some(SniPeek::NotTls)
        );
    }

    #[test]
    fn accepts_any_0x03xx_record_minor_version() {
        for minor in [0x00, 0x01, 0x03, 0x05, 0xff] {
            let mut rec = client_hello(Some("turn.example.com"));
            rec[2] = minor;
            assert_eq!(parse(&rec), Some(SniPeek::Sni("turn.example.com".into())), "minor={minor:#x}");
        }
    }

    #[test]
    fn fragmented_client_hello_with_hybrid_key_share_before_sni() {
        // Place a 1216-byte X25519MLKEM768 key share before SNI, then split
        // across records so SNI lies well past the first record.
        let mut exts = key_share_extension(0x11ec, 1216);
        exts.extend_from_slice(&sni_extension("Turn.Example.com."));
        let hs = handshake_with_extensions(&exts);

        for chunk in [1, 2, 3, 7, 64, 512, 1024] {
            let wire = wrap_records(&hs, chunk);
            assert_eq!(parse(&wire), Some(SniPeek::Sni("turn.example.com".into())), "chunk={chunk}");
            // Feeding byte-by-byte through Reassembler yields the same verdict only at the end.
            let mut r = Reassembler::new();
            for (i, b) in wire.iter().enumerate() {
                let res = r.push(std::slice::from_ref(b));
                if i + 1 < wire.len() {
                    assert_eq!(res, None, "early verdict at byte {i} (chunk={chunk})");
                } else {
                    assert_eq!(res, Some(SniPeek::Sni("turn.example.com".into())), "chunk={chunk}");
                }
            }
        }
    }

    #[test]
    fn fragmented_client_hello_with_pipelined_change_cipher_spec() {
        let mut exts = key_share_extension(0x11ec, 1216);
        exts.extend_from_slice(&sni_extension("turn.example.com"));
        let hs = handshake_with_extensions(&exts);
        let mut wire = wrap_records(&hs, 512);
        // Pipelined TLS 1.3 ChangeCipherSpec record right after ClientHello.
        wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert_eq!(parse(&wire), Some(SniPeek::Sni("turn.example.com".into())));
    }

    #[test]
    fn malformed_second_record_or_oversized_hello_is_rejected() {
        let mut exts = key_share_extension(0x11ec, 1216);
        exts.extend_from_slice(&sni_extension("turn.example.com"));
        let hs = handshake_with_extensions(&exts);
        // First record partial, second record is ApplicationData (0x17).
        let mut bad = wrap_records(&hs[..100], 100);
        bad.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]);
        assert_eq!(parse(&bad), Some(SniPeek::NotTls));

        // First record partial, second record has length 0.
        let mut zero_second = wrap_records(&hs[..100], 100);
        zero_second.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        assert_eq!(parse(&zero_second), Some(SniPeek::NotTls));

        // Declared handshake length exceeding MAX_HANDSHAKE_BYTES.
        let too_big = MAX_HANDSHAKE_BYTES as u32; // 4 + too_big > MAX_HANDSHAKE_BYTES
        let mut hdr = vec![1u8];
        hdr.extend_from_slice(&too_big.to_be_bytes()[1..]);
        assert_eq!(parse(&wrap_records(&hdr, 4)), Some(SniPeek::NotTls));

        // Tiny records exceeding MAX_WIRE_BYTES without finishing the hello.
        let mut tiny = Vec::new();
        let big_hs_len = (MAX_HANDSHAKE_BYTES - 4) as u32;
        let mut prefix = vec![1u8];
        prefix.extend_from_slice(&big_hs_len.to_be_bytes()[1..]);
        tiny.extend_from_slice(&wrap_records(&prefix, 1));
        while tiny.len() <= MAX_WIRE_BYTES + 12 {
            tiny.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x00]);
        }
        assert_eq!(parse(&tiny), Some(SniPeek::NotTls));
    }

    #[test]
    fn real_rustls_client_hello_and_reframed_records() {
        let provider = tunnel_protocol::tls::crypto_provider();
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("turn.example.com").unwrap();
        let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        assert_eq!(parse(&out), Some(SniPeek::Sni("turn.example.com".into())));
        assert!(out.len() > 1216, "a hybrid ClientHello carries a 1216-byte key share");
        let offer = tunnel_protocol::tls::testing::parse_client_hello(&out);
        tunnel_protocol::tls::testing::assert_offers_hybrid_first(&offer);

        // Reframe the real hybrid ClientHello handshake across multiple TLS records.
        let handshake = &out[5..];
        for chunk in [3, 64, 512, 1000] {
            let reframed = wrap_records(handshake, chunk);
            assert_eq!(parse(&reframed), Some(SniPeek::Sni("turn.example.com".into())), "chunk={chunk}");
            let reframed_offer = tunnel_protocol::tls::testing::parse_client_hello(&reframed);
            tunnel_protocol::tls::testing::assert_offers_hybrid_first(&reframed_offer);
        }
    }

    #[tokio::test]
    async fn peek_replays_fragmented_hello_and_trailing_bytes() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut exts = key_share_extension(0x11ec, 1216);
        exts.extend_from_slice(&sni_extension("api.example.com"));
        let mut wire = wrap_records(&handshake_with_extensions(&exts), 400);
        let trailing = b"trailing-after-hello";
        wire.extend_from_slice(trailing);
        let sent = wire.clone();
        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            // Split across both TLS records and TCP writes.
            for chunk in sent.chunks(137) {
                s.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            s
        });
        let (server, _) = listener.accept().await.unwrap();
        let (peek, mut prefixed) = peek_sni(server, Duration::from_secs(5)).await.unwrap();
        assert_eq!(peek, SniPeek::Sni("api.example.com".into()));
        let mut got = vec![0u8; wire.len()];
        prefixed.read_exact(&mut got).await.unwrap();
        assert_eq!(got, wire);
        assert!(prefixed.prefix.is_empty(), "prefix buffer is empty once drained");
        assert_eq!(prefixed.prefix.capacity(), 0, "prefix allocation is released once drained");
        drop(client.await.unwrap());
    }

    #[tokio::test]
    async fn peek_times_out_and_handles_eof_mid_fragmented_hello() {
        use tokio::io::AsyncWriteExt;
        let mut exts = key_share_extension(0x11ec, 1216);
        exts.extend_from_slice(&sni_extension("turn.example.com"));
        let hs = handshake_with_extensions(&exts);
        let first_record = wrap_records(&hs[..300], 300);

        // Stalled between record 1 and record 2 -> TimedOut.
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&first_record).await.unwrap();
        let err = peek_sni(server, Duration::from_millis(80)).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Slow drip-feed: each fragment arrives faster than the timeout, but
        // cumulative time exceeds the single shared deadline -> TimedOut.
        let fragmented = wrap_records(&hs, 100);
        let (mut client, server) = tokio::io::duplex(4096);
        let sender = tokio::spawn(async move {
            for piece in fragmented.chunks(105) {
                if client.write_all(piece).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
        let err = peek_sni(server, Duration::from_millis(120)).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        sender.abort();

        // EOF after record 1 -> UnexpectedEof.
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&first_record).await.unwrap();
        drop(client);
        let err = peek_sni(server, Duration::from_secs(1)).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
