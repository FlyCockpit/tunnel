//! Inspect both production SMTP TLS paths after their real protocol prelude.

use super::*;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tunnel_protocol::tls::testing::{assert_offers_hybrid_first, capture_client_hello, capture_client_hello_on};

async fn delivery(port: u16, security: Security) {
    let target =
        Target { host: "127.0.0.1", port, security, credentials: None, hello: "tunnel.example.com", roots: &[] };
    let from = "tunnel@example.com".parse().unwrap();
    let to = "bob@example.com".parse().unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        deliver(&target, &from, &to, b"Subject: test\r\n\r\nbody\r\n", &mut |_| {}),
    )
    .await
    .expect("SMTP delivery reached TLS within the deadline");
    assert_eq!(result.unwrap_err().step, Step::Tls, "capture closes during the TLS handshake");
}

#[tokio::test]
async fn implicit_tls_delivery_offers_hybrid_first() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let capture = tokio::spawn(capture_client_hello(listener));
    delivery(port, Security::ImplicitTls).await;
    assert_offers_hybrid_first(&capture.await.unwrap());
}

#[tokio::test]
async fn starttls_delivery_offers_hybrid_first() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let capture = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"220 smtp.example.com ESMTP\r\n").await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, "EHLO tunnel.example.com\r\n");
            stream.get_mut().write_all(b"250-smtp.example.com\r\n250 STARTTLS\r\n").await.unwrap();
            line.clear();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, "STARTTLS\r\n");
            assert!(stream.buffer().is_empty(), "client waits for the STARTTLS reply before TLS");
            stream.get_mut().write_all(b"220 Ready to start TLS\r\n").await.unwrap();
            capture_client_hello_on(stream.into_inner()).await
        })
        .await
        .expect("SMTP peer reached ClientHello within the deadline")
    });
    delivery(port, Security::StartTls).await;
    assert_offers_hybrid_first(&capture.await.unwrap());
}
