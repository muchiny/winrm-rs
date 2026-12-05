use std::time::Duration;

use super::*;
use crate::auth::credssp::tests::no_verify;

#[test]
fn membio_write_appends_to_outgoing_and_read_drains_incoming() {
    use std::io::{Read, Write};
    let mut bio = MemBio {
        incoming: std::collections::VecDeque::new(),
        outgoing: Vec::new(),
    };
    // Write extends outgoing
    assert_eq!(bio.write(b"hello").unwrap(), 5);
    bio.flush().unwrap();
    assert_eq!(bio.outgoing, b"hello");

    // Read on empty incoming returns WouldBlock
    let mut buf = [0u8; 4];
    let err = bio.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

    // Feed incoming and read it back
    bio.incoming.extend(b"abcdef".iter().copied());
    let n = bio.read(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(&buf, b"abcd");
    // Remaining 2 bytes still queued
    assert_eq!(bio.incoming.len(), 2);
}

#[test]
fn openssl_inner_tls_peer_cert_before_handshake_errors() {
    let tls = build_inner_openssl_tls(&no_verify().inner).expect("build inner tls");
    // No handshake completed → no peer cert available
    let err = tls.peer_cert_der().unwrap_err();
    assert!(
        matches!(
            &err,
            WinrmError::Authentication(m)
                if m == "CredSSP inner TLS: the server presented no certificate"
        ),
        "{err:?}"
    );
}

/// What comes in place of the server's TLS flight ends the handshake, and
/// the errors of the inner session all read `CredSSP inner TLS <step>: `.
#[test]
fn openssl_inner_tls_errors_name_the_session_and_the_step() {
    let mut tls = build_inner_openssl_tls(&no_verify().inner).expect("build inner tls");
    assert!(!tls.handshake_step().unwrap());
    tls.drain_outgoing();
    tls.feed_incoming(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    let err = tls.handshake_step().unwrap_err();
    assert!(
        matches!(
            &err,
            WinrmError::Authentication(m) if m.starts_with("CredSSP inner TLS handshake: ")
        ),
        "{err:?}"
    );

    let shown = |e: WinrmError| match e {
        WinrmError::Authentication(m) => m,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        shown(inner_tls_error("read", &"bad\r\n\u{1b}[31m record")),
        r"CredSSP inner TLS read: bad \u{1b}[31m record"
    );
    assert_eq!(
        shown(session_setup_error("into_ssl", &"no memory")),
        "CredSSP inner TLS session set-up (into_ssl): no memory"
    );
}

/// What `ssl_read` refuses is an error of the read; only "nothing to read
/// yet" ends it quietly.
#[test]
fn openssl_inner_tls_read_reports_what_is_not_a_tls_record() {
    let mut tls = build_inner_openssl_tls(&no_verify().inner).expect("build inner tls");
    assert!(!tls.handshake_step().unwrap());
    tls.drain_outgoing();
    assert_eq!(tls.read_plaintext().unwrap(), Vec::<u8>::new());
    tls.feed_incoming(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    let err = tls.read_plaintext().unwrap_err();
    assert!(
        matches!(
            &err,
            WinrmError::Authentication(m) if m.starts_with("CredSSP inner TLS read: ")
        ),
        "{err:?}"
    );
}

#[test]
fn openssl_inner_tls_feed_incoming_then_drain_clears_outgoing() {
    let mut tls = build_inner_openssl_tls(&no_verify().inner).expect("build inner tls");
    let _ = tls.handshake_step();
    let first = tls.drain_outgoing();
    assert!(!first.is_empty());
    // After draining, outgoing buffer should be empty
    assert!(tls.drain_outgoing().is_empty());
    // feed_incoming with garbage doesn't panic
    tls.feed_incoming(&[0u8; 8]);
}

#[test]
fn openssl_inner_tls_handshake_starts() {
    let mut tls = build_inner_openssl_tls(&no_verify().inner).expect("build inner tls");
    let _ = tls.handshake_step();
    let bytes = tls.drain_outgoing();
    assert!(!bytes.is_empty(), "should produce ClientHello bytes");
    // First byte of TLS record is 0x16 (Handshake)
    assert_eq!(bytes[0], 0x16);
}

#[test]
#[tracing_test::traced_test]
fn inner_tls_logs_the_runtime_openssl_version() {
    let _tls = build_inner_openssl_tls(&no_verify().inner).expect("inner TLS builds");
    assert!(logs_contain("CredSSP inner TLS backend"));
    assert!(logs_contain(openssl::version::version()));
    assert!(logs_contain(&format!(
        "openssl_num={:#x}",
        openssl::version::number()
    )));
}

#[test]
fn inner_ssl_comes_from_the_cached_context() {
    let tls = no_verify();
    let a = build_inner_openssl_tls(&tls.inner).unwrap();
    let b = build_inner_openssl_tls(&tls.inner).unwrap();
    assert!(std::ptr::eq(a.ssl.ssl().ssl_context(), tls.inner.context()));
    assert!(std::ptr::eq(b.ssl.ssl().ssl_context(), tls.inner.context()));
}

/// The first TLS record a client with `config` sends to a listener that
/// never answers: its `ClientHello`.
async fn captured_client_hello(config: Arc<rustls::ClientConfig>) -> Vec<u8> {
    use std::io::Read;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let reader = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut record = vec![0u8; 5];
        tcp.read_exact(&mut record).unwrap();
        let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        record.resize(5 + len, 0);
        tcp.read_exact(&mut record[5..]).unwrap();
        record
    });
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await;
    reader.join().unwrap()
}

/// Every extension type of a `ClientHello` record, sorted: rustls shuffles
/// the extension order on every hello.
fn client_hello_extension_types(record: &[u8]) -> Vec<u16> {
    // Record header 5, handshake header 4, version 2, random 32.
    let mut at = 5 + 4 + 2 + 32;
    let session_id = usize::from(record[at]);
    at += 1 + session_id;
    let suites = usize::from(u16::from_be_bytes([record[at], record[at + 1]]));
    at += 2 + suites;
    let compression = usize::from(record[at]);
    at += 1 + compression;
    let total = usize::from(u16::from_be_bytes([record[at], record[at + 1]]));
    at += 2;
    let end = at + total;
    let mut types = Vec::new();
    while at < end {
        types.push(u16::from_be_bytes([record[at], record[at + 1]]));
        let len = usize::from(u16::from_be_bytes([record[at + 2], record[at + 3]]));
        at += 4 + len;
    }
    types.sort_unstable();
    types
}

#[tokio::test]
async fn credssp_outer_client_hello_extensions_unchanged() {
    // What `connect` built for every request before the contexts were cached.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let today = Arc::new(
        crate::tls::client_config_builder(&provider)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::NoVerifier::new(&provider)))
            .with_no_client_auth(),
    );
    let want = client_hello_extension_types(&captured_client_hello(today).await);
    let got =
        client_hello_extension_types(&captured_client_hello(Arc::clone(&no_verify().outer)).await);
    assert_eq!(got, want);
    assert!(
        got.contains(&35),
        "the empty SessionTicket extension is still sent"
    );
}

#[test]
fn inner_tls_sets_no_compression_and_no_renegotiation() {
    use openssl::ssl::SslOptions;
    let builder = inner_openssl_connector_builder().unwrap();
    let opts = builder.options();
    let no_compression = SslOptions::from_name("NO_COMPRESSION");
    let no_renegotiation = SslOptions::from_name("NO_RENEGOTIATION");
    assert!(
        no_compression.is_some() || no_renegotiation.is_some(),
        "expected at least one of NO_COMPRESSION / NO_RENEGOTIATION on this SSL backend"
    );
    if let Some(flag) = no_compression {
        assert!(opts.contains(flag), "NO_COMPRESSION missing: {opts:?}");
    }
    if let Some(flag) = no_renegotiation {
        assert!(opts.contains(flag), "NO_RENEGOTIATION missing: {opts:?}");
    }
}

fn handshaken_inner_pair() -> (OpenSslMemTls, OpenSslMemTls) {
    let tls = no_verify();
    let mut client = build_inner_openssl_tls(&tls.inner).unwrap();
    let mut server = crate::auth::credssp::test_server::inner_acceptor().unwrap();

    for _ in 0..10 {
        let c_done = client.handshake_step().unwrap();
        let to_s = client.drain_outgoing();
        if !to_s.is_empty() {
            server.feed_incoming(&to_s);
        }
        let s_done = server.handshake_step().unwrap();
        let to_c = server.drain_outgoing();
        if !to_c.is_empty() {
            client.feed_incoming(&to_c);
        }
        if c_done && s_done {
            break;
        }
    }
    (client, server)
}

#[test]
fn inner_tls_read_plaintext_enforces_cap() {
    // Exact boundary within one read chunk succeeds (`>` not `>=`).
    let (mut client, mut server) = handshaken_inner_pair();
    server.write_plaintext(&[b'A'; 32]).unwrap();
    client.feed_incoming(&server.drain_outgoing());
    assert_eq!(client.read_plaintext_capped(32).unwrap(), vec![b'A'; 32]);

    // Single-chunk overflow fails.
    server.write_plaintext(&[b'B'; 64]).unwrap();
    client.feed_incoming(&server.drain_outgoing());
    let err = client.read_plaintext_capped(32).unwrap_err();
    assert!(
        matches!(&err, WinrmError::Protocol(m) if m.contains("exceeds 32 bytes")),
        "expected Protocol cap error, got {err:?}"
    );
}

#[test]
fn inner_tls_read_plaintext_enforces_cumulative_cap_across_chunks() {
    // Exact boundary spanning more than one 4096-byte read chunk succeeds.
    let (mut client, mut server) = handshaken_inner_pair();
    server.write_plaintext(&[b'C'; 5000]).unwrap();
    client.feed_incoming(&server.drain_outgoing());
    assert_eq!(
        client.read_plaintext_capped(5000).unwrap(),
        vec![b'C'; 5000]
    );

    // Cumulative overflow: chunk 1 (4096 bytes) is under the 4500-byte cap,
    // chunk 2 (904 bytes) pushes the running total to 5000 > 4500.
    let (mut client, mut server) = handshaken_inner_pair();
    server.write_plaintext(&[b'D'; 5000]).unwrap();
    client.feed_incoming(&server.drain_outgoing());
    let err = client.read_plaintext_capped(4500).unwrap_err();
    assert!(
        matches!(&err, WinrmError::Protocol(m) if m.contains("exceeds 4500 bytes")),
        "expected cumulative Protocol cap error, got {err:?}"
    );
}
