//! The one rustls crypto provider of every Tunnel binary: aws-lc-rs with
//! hybrid post-quantum key exchange preferred, so TLS 1.3 offers and accepts
//! X25519MLKEM768 first, then P-384, X25519 and P-256 for peers without it.
//! A client sends key shares for X25519MLKEM768 and P-384, so a classical-only
//! server needs no HelloRetryRequest.
//!
//! Each binary calls [`install_crypto_provider`] first thing in `main`, before
//! anything opens a TLS connection. Code that builds a rustls config takes
//! [`crypto_provider`] so every config uses that same provider. rustls's `ring`
//! provider is not compiled in, so there is no other provider to fall back to.

use std::sync::Arc;

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;

/// The key exchange group offered and preferred first.
pub const PREFERRED_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Install the process-wide provider. An error means another provider was
/// installed first and it does not prefer [`PREFERRED_GROUP`].
pub fn install_crypto_provider() -> Result<(), String> {
    // Losing an install race is fine as long as the winner is the same kind.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let installed = CryptoProvider::get_default().ok_or("no rustls crypto provider is installed")?;
    check(installed)
}

/// The process-wide provider, installing it if `main` has not yet (tests).
///
/// # Panics
/// If a different provider that does not prefer [`PREFERRED_GROUP`] was
/// installed: TLS must not silently go classical-first.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    if let Err(e) = install_crypto_provider() {
        panic!("{e}");
    }
    CryptoProvider::get_default().cloned().expect("installed above")
}

fn check(provider: &CryptoProvider) -> Result<(), String> {
    match provider.kx_groups.first().map(|g| g.name()) {
        Some(PREFERRED_GROUP) => Ok(()),
        first => Err(format!(
            "the installed rustls crypto provider prefers {first:?}, not {PREFERRED_GROUP:?}; \
             Tunnel needs rustls's aws-lc-rs provider"
        )),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    //! Capture the initial TLS offer without completing a handshake.

    use std::collections::BTreeSet;
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    const LIMIT: usize = 64 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    #[derive(Debug, PartialEq, Eq)]
    pub struct ClientHelloOffer {
        pub supported_groups: Vec<u16>,
        pub key_shares: Vec<(u16, usize)>,
    }

    pub async fn capture_client_hello(listener: TcpListener) -> ClientHelloOffer {
        tokio::time::timeout(TIMEOUT, async {
            let (stream, _) = listener.accept().await.expect("accept ClientHello connection");
            capture(stream).await
        })
        .await
        .expect("timed out accepting or reading ClientHello")
    }

    pub async fn capture_client_hello_on(stream: TcpStream) -> ClientHelloOffer {
        tokio::time::timeout(TIMEOUT, capture(stream)).await.expect("timed out reading ClientHello")
    }

    async fn capture(mut stream: TcpStream) -> ClientHelloOffer {
        let mut hello = HelloBuffer::default();
        loop {
            let mut header = [0; 5];
            stream.read_exact(&mut header).await.expect("malformed ClientHello: truncated TLS record header");
            let len = hello.record_len(&header);
            let mut payload = vec![0; len];
            stream.read_exact(&mut payload).await.expect("malformed ClientHello: truncated TLS record payload");
            if let Some(offer) = hello.push(&payload) {
                return offer;
            }
        }
    }

    /// Parse complete TLS records, including a ClientHello fragmented across records.
    pub fn parse_client_hello(records: &[u8]) -> ClientHelloOffer {
        let mut records = Bytes(records);
        let mut hello = HelloBuffer::default();
        while !records.0.is_empty() {
            let header = records.take(5);
            let len = hello.record_len(header);
            if let Some(offer) = hello.push(records.take(len)) {
                return offer;
            }
        }
        panic!("malformed ClientHello: truncated handshake");
    }

    pub fn assert_offers_hybrid_first(offer: &ClientHelloOffer) {
        assert_eq!(offer.supported_groups.first(), Some(&0x11ec), "{offer:?}");
        assert!(offer.supported_groups.contains(&0x001d), "{offer:?}");
        assert_eq!(offer.key_shares.first(), Some(&(0x11ec, 1216)), "{offer:?}");
        // The classical share for servers without ML-KEM: P-384, uncompressed.
        assert!(offer.key_shares.contains(&(0x0018, 97)), "{offer:?}");
    }

    #[derive(Default)]
    struct HelloBuffer {
        handshake: Vec<u8>,
        wire_len: usize,
    }

    impl HelloBuffer {
        fn record_len(&mut self, header: &[u8]) -> usize {
            assert_eq!(header[0], 22, "malformed ClientHello: expected handshake record");
            assert!(header[1] == 3 && (1..=3).contains(&header[2]), "malformed ClientHello: invalid record version");
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            assert!((1..=16_384).contains(&len), "malformed ClientHello: invalid record length");
            self.wire_len += 5 + len;
            assert!(self.wire_len <= LIMIT, "malformed ClientHello: exceeds 64 KiB");
            len
        }

        fn push(&mut self, payload: &[u8]) -> Option<ClientHelloOffer> {
            self.handshake.extend_from_slice(payload);
            let h = &self.handshake;
            if h.len() < 4 {
                return None;
            }
            assert_eq!(h[0], 1, "malformed ClientHello: expected handshake type 1");
            let len = (usize::from(h[1]) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3]);
            assert!(len <= LIMIT - 4, "malformed ClientHello: exceeds 64 KiB");
            (h.len() >= 4 + len).then(|| parse_body(&h[4..4 + len]))
        }
    }

    struct Bytes<'a>(&'a [u8]);

    impl<'a> Bytes<'a> {
        fn take(&mut self, len: usize) -> &'a [u8] {
            assert!(len <= self.0.len(), "malformed ClientHello: truncated field");
            let (head, tail) = self.0.split_at(len);
            self.0 = tail;
            head
        }

        fn u8(&mut self) -> usize {
            usize::from(self.take(1)[0])
        }

        fn u16(&mut self) -> u16 {
            u16::from_be_bytes(self.take(2).try_into().unwrap())
        }

        fn vector16(&mut self) -> Bytes<'a> {
            let len = usize::from(self.u16());
            Bytes(self.take(len))
        }

        fn end(&self) {
            assert!(self.0.is_empty(), "malformed ClientHello: trailing field bytes");
        }
    }

    fn parse_body(body: &[u8]) -> ClientHelloOffer {
        let mut body = Bytes(body);
        assert_eq!(body.u16(), 0x0303, "malformed ClientHello: invalid legacy version");
        body.take(32);
        let session_len = body.u8();
        assert!(session_len <= 32, "malformed ClientHello: oversized session id");
        body.take(session_len);
        let ciphers = body.vector16();
        assert!(!ciphers.0.is_empty() && ciphers.0.len().is_multiple_of(2), "malformed ClientHello: invalid ciphers");
        let compression_len = body.u8();
        assert!(compression_len > 0, "malformed ClientHello: empty compression methods");
        body.take(compression_len);
        let mut extensions = body.vector16();
        body.end();
        let mut seen = BTreeSet::new();
        let mut offer = ClientHelloOffer { supported_groups: Vec::new(), key_shares: Vec::new() };
        while !extensions.0.is_empty() {
            let kind = extensions.u16();
            assert!(seen.insert(kind), "malformed ClientHello: duplicate extension {kind}");
            let mut ext = extensions.vector16();
            match kind {
                10 => {
                    let mut groups = ext.vector16();
                    ext.end();
                    assert!(!groups.0.is_empty(), "malformed ClientHello: empty supported groups");
                    while !groups.0.is_empty() {
                        offer.supported_groups.push(groups.u16());
                    }
                }
                51 => {
                    let mut shares = ext.vector16();
                    ext.end();
                    while !shares.0.is_empty() {
                        let group = shares.u16();
                        let key = shares.vector16();
                        assert!(!key.0.is_empty(), "malformed ClientHello: empty key share");
                        offer.key_shares.push((group, key.0.len()));
                    }
                }
                _ => {}
            }
        }
        offer
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use tokio::io::AsyncWriteExt;

        fn vector(bytes: &[u8]) -> Vec<u8> {
            let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
            out.extend_from_slice(bytes);
            out
        }

        fn record(bytes: &[u8]) -> Vec<u8> {
            let mut out = vec![22, 3, 1];
            out.extend(vector(bytes));
            out
        }

        fn hello() -> Vec<u8> {
            let mut extensions = vec![0, 10];
            extensions.extend(vector(&vector(&[0x11, 0xec, 0, 0x18, 0, 0x1d])));
            let mut shares = vec![0x11, 0xec];
            shares.extend(vector(&[1; 1216]));
            shares.extend([0, 0x18]);
            shares.extend(vector(&[2; 97]));
            extensions.extend([0, 51]);
            extensions.extend(vector(&vector(&shares)));
            let mut body = vec![3, 3];
            body.extend([0; 32]);
            body.extend([0, 0, 2, 0x13, 1, 1, 0]);
            body.extend(vector(&extensions));
            let mut handshake = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
            handshake.extend(body);
            handshake
        }

        #[tokio::test]
        async fn client_hello_split_across_records_and_tcp_writes() {
            let hello = hello();
            // Split even the handshake length across records.
            let mut wire = record(&hello[..2]);
            wire.extend(record(&hello[2..]));
            assert_offers_hybrid_first(&parse_client_hello(&wire));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let capture = tokio::spawn(capture_client_hello(listener));
            let mut stream = TcpStream::connect(addr).await.unwrap();
            for chunk in wire.chunks(7) {
                stream.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            assert_offers_hybrid_first(&capture.await.unwrap());
        }

        #[test]
        #[should_panic(expected = "malformed ClientHello: truncated")]
        fn truncated_client_hello_panics() {
            let mut wire = record(&hello());
            wire.pop();
            parse_client_hello(&wire);
        }

        #[test]
        fn malformed_client_hello_lengths_panic() {
            let valid = hello();
            for offset in [38, 39, 40, 43, 45, 46, 49, 50, 51, 52] {
                let mut malformed = valid.clone();
                malformed[offset] = 0xff;
                assert!(std::panic::catch_unwind(|| parse_client_hello(&record(&malformed))).is_err(), "{offset}");
            }
            let mut oversized = record(&[1, 1, 0, 0]);
            assert!(std::panic::catch_unwind(|| parse_client_hello(&oversized)).is_err());
            oversized[0] = 23;
            assert!(std::panic::catch_unwind(|| parse_client_hello(&oversized)).is_err());
        }

        #[test]
        fn real_rustls_client_hello_offers_hybrid_first() {
            let config = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut client = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            let offer = parse_client_hello(&wire);
            assert_eq!(offer.supported_groups, [0x11ec, 0x18, 0x1d, 0x17]);
            assert_offers_hybrid_first(&offer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_prefers_hybrid_post_quantum_then_classical_groups() {
        let names: Vec<NamedGroup> = crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            [NamedGroup::X25519MLKEM768, NamedGroup::secp384r1, NamedGroup::X25519, NamedGroup::secp256r1]
        );
        install_crypto_provider().expect("installing again is a no-op");
    }

    #[test]
    fn a_classical_first_provider_is_refused() {
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups.retain(|g| g.name() != PREFERRED_GROUP);
        let err = check(&classical).unwrap_err();
        assert!(err.contains("X25519"), "{err}");
        let mut empty = classical;
        empty.kx_groups.clear();
        assert!(check(&empty).is_err());
    }
}
