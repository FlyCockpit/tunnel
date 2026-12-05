//! Production TLS configs, including the listener's SNI routing path.

use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rustls::{Connection, NamedGroup, ProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{PREVIEW, cert};
use crate::tls;

fn transfer(from: &mut Connection, to: &mut Connection) {
    let mut wire = Vec::new();
    from.write_tls(&mut wire).unwrap();
    let mut wire = Cursor::new(wire);
    while wire.position() < wire.get_ref().len() as u64 {
        assert!(to.read_tls(&mut wire).unwrap() > 0, "TLS flight made progress");
        to.process_new_packets().unwrap();
    }
}

fn negotiation_matrix(build: fn(Arc<tls::CertStore>) -> rustls::ServerConfig) {
    use NamedGroup::{X25519, X25519MLKEM768, secp256r1};
    let cert = cert();
    for (groups, tls12, expected) in [
        (None, false, X25519MLKEM768),
        (Some(&[X25519][..]), false, X25519),
        (Some(&[secp256r1][..]), false, secp256r1),
        (None, true, X25519),
        // rustls follows the client's order: a hybrid-capable client that
        // prefers X25519 gets it (documented on tls::turn_server_config).
        (Some(&[X25519, X25519MLKEM768][..]), false, X25519),
    ] {
        let provider = match groups {
            None => tunnel_protocol::tls::crypto_provider(),
            Some(groups) => {
                let all = rustls::crypto::aws_lc_rs::default_provider();
                let kx_groups =
                    groups.iter().map(|n| *all.kx_groups.iter().find(|g| g.name() == *n).unwrap()).collect();
                Arc::new(rustls::crypto::CryptoProvider { kx_groups, ..all })
            }
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.root.clone()).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider);
        let builder = if tls12 {
            builder.with_protocol_versions(&[&rustls::version::TLS12]).unwrap()
        } else {
            builder.with_safe_default_protocol_versions().unwrap()
        };
        let client = builder.with_root_certificates(roots).with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(PREVIEW).unwrap();
        let mut client = Connection::Client(rustls::ClientConnection::new(Arc::new(client), name).unwrap());
        let mut server =
            Connection::Server(rustls::ServerConnection::new(Arc::new(build(cert.store.clone()))).unwrap());
        // A fixed flight limit also bounds a broken or stalled handshake.
        for _ in 0..16 {
            transfer(&mut client, &mut server);
            transfer(&mut server, &mut client);
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        let version = if tls12 { ProtocolVersion::TLSv1_2 } else { ProtocolVersion::TLSv1_3 };
        for conn in [&client, &server] {
            assert!(!conn.is_handshaking(), "handshake stalled: {groups:?}, {version:?}");
            assert_eq!(conn.protocol_version(), Some(version));
            assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), expected);
            // Every case gets its group from the first flight: no HelloRetryRequest.
            assert_eq!(conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
        }
        client.writer().write_all(b"client").unwrap();
        transfer(&mut client, &mut server);
        let mut received = [0; 6];
        server.reader().read_exact(&mut received).unwrap();
        assert_eq!(&received, b"client");
        server.writer().write_all(b"server").unwrap();
        transfer(&mut server, &mut client);
        client.reader().read_exact(&mut received).unwrap();
        assert_eq!(&received, b"server");
    }
}

#[test]
fn server_config_negotiates_hybrid_and_classical_groups() {
    negotiation_matrix(tls::server_config);
}

#[test]
fn turn_server_config_negotiates_hybrid_and_classical_groups() {
    negotiation_matrix(tls::turn_server_config);
}

#[tokio::test]
async fn https_listener_negotiates_hybrid_and_routes_turn_sni() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let cert = cert();
        let config = super::super::tests::test_state_with(&[], |cfg| {
            cfg.webrtc.enabled = true;
            cfg.webrtc.stun_port = 0;
            cfg.webrtc.static_auth_secret = "test-secret".into();
            cfg.public_ipv4 = Some("127.0.0.1".parse().unwrap());
        })
        .config
        .clone();
        let state = crate::state::AppState::new(
            config,
            crate::db::Db::open(std::path::Path::new(":memory:")).unwrap(),
            cert.store.clone(),
        );
        let relay = crate::turn_relay::Relay::start(&state.config, &state.metrics).await.unwrap();
        state.install_turn(relay);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(super::super::serve_https(state, listener));
        for (host, alpn) in [(PREVIEW, b"http/1.1".as_slice()), ("turn.example.com", b"stun.turn".as_slice())] {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.root.clone()).unwrap();
            let mut config = rustls::ClientConfig::builder_with_provider(tunnel_protocol::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![alpn.to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let tcp = TcpStream::connect(addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from(host).unwrap();
            let mut stream = connector.connect(name, tcp).await.unwrap();
            assert_eq!(stream.get_ref().1.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(stream.get_ref().1.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
            if host == PREVIEW {
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(alpn));
                stream
                    .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut response = [0; 12];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"HTTP/1.1 404");
            } else {
                // The HTTP acceptor rejects stun.turn. A STUN binding reply
                // additionally proves the connection reached the TURN relay.
                assert_eq!(stream.get_ref().1.alpn_protocol(), None);
                let binding = [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
                stream.write_all(&binding).await.unwrap();
                let mut response = [0; 20];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(&response[..2], &[1, 1]);
                assert_eq!(&response[4..], &binding[4..]);
            }
        }
        serving.abort();
        let _ = serving.await;
    })
    .await
    .expect("listener completed HTTPS and TURN handshakes within the deadline");
}
