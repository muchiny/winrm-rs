//! NTLMv2, sealing, channel-binding, and proxy live tests.

use crate::common::*;
use std::time::{Duration, Instant};

use winrm_rs::{
    AuthMethod, CancellationToken, EncryptionMode, SecretString, WinrmClient, WinrmConfig,
    WinrmCredentials, WinrmError,
};

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_run_command_whoami() {
    let (client, host) = test_client_ntlm().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("ntlm whoami");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.trim().is_empty(), "whoami should return a username");
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_run_powershell() {
    let (client, host) = test_client_ntlm().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_powershell(&host, "$PSVersionTable.PSVersion.ToString()")
        .await
        .expect("ntlm PSVersion");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains('.'), "expected version, got: {stdout}");
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_shell_reuse() {
    let (client, host) = test_client_ntlm().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("ntlm open shell");
    let out = shell
        .run_command("cmd.exe", &["/c", "echo", "ntlm-test"])
        .await
        .expect("ntlm command");
    assert_eq!(out.exit_code, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("ntlm-test"));
    shell.close().await.expect("close shell");
}

/// NTLM with `EncryptionMode::Auto` (sealed) through the forward proxy
/// `WINRM_TEST_PROXY` (for example a Squid 6 with its default configuration,
/// `http://squid:3128`), which must reach `WINRM_TEST_HOST`: `whoami` runs
/// with the default `ProxySessionAuth`, with `RequireWhenUnsealed` (which
/// would log a WARN for these sealed requests) and with `Require` (which
/// would refuse them), and the client never logs that the proxy did not
/// announce `Proxy-Support: Session-Based-Authentication`. Skipped without
/// `WINRM_TEST_PROXY`.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_through_a_forward_proxy() {
    use tracing_subscriber::util::SubscriberInitExt;
    use winrm_rs::ProxySessionAuth;

    let Ok(proxy) = std::env::var("WINRM_TEST_PROXY") else {
        eprintln!("SKIP ntlm_through_a_forward_proxy: set WINRM_TEST_PROXY");
        return;
    };
    let host = std::env::var("WINRM_TEST_HOST").expect("set WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("set WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    // A `#[tokio::test]` runs on one thread, so this default sees every log.
    let logs = LogLines::default();
    let _guard = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .with_ansi(false)
        .finish()
        .set_default();

    for policy in [
        ProxySessionAuth::default(),
        ProxySessionAuth::RequireWhenUnsealed,
        ProxySessionAuth::Require,
    ] {
        let config = WinrmConfig {
            auth_method: AuthMethod::Ntlm,
            encryption: EncryptionMode::Auto,
            port: Some(port),
            proxy: Some(SecretString::from(proxy.clone())),
            ..WinrmConfig::http()
        };
        let client = WinrmClient::builder(config)
            .credentials(WinrmCredentials::new(user.clone(), pass.clone(), ""))
            .proxy_session_auth(policy)
            .build()
            .expect("build the client");
        let output = client
            .run_command(&host, "whoami", &[])
            .await
            .unwrap_or_else(|e| panic!("whoami through {proxy} with {policy:?}: {e}"));
        assert_eq!(output.exit_code, 0, "{policy:?}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).trim().is_empty(),
            "{policy:?}: whoami should return a username"
        );
    }
    let text = logs.text();
    assert!(
        !text.contains("did not announce"),
        "the proxy did not announce session-based authentication:\n{text}"
    );
}

/// Same over NTLM on plain HTTP with the default `EncryptionMode::Auto`, so
/// every request after the first is NTLM-sealed and Windows seals the
/// `TimedOut` fault (HTTP 500) too. The transport must unseal it and keep the
/// session: it must not mistake it for an expired session, which would
/// re-authenticate and replay the Receive in plaintext.
///
/// The client goes through a recording forwarder: the HTTP status lines and
/// request headers stay readable around the sealed bodies, which shows the
/// fault happened (a `500` status line) and that the NTLM handshake ran once
/// (two `Authorization: Negotiate` requests, Type 1 and Type 3).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn silent_command_completes_over_ntlm_sealed_http() {
    let (client, forwarder) =
        sealed_ntlm_client(|c| c.operation_timeout_secs = SILENT_OP_SECS).await;

    assert_silent_command_completes(&client, SEALED_HOST).await;

    let faults = forwarder.count_to_client("HTTP/1.1 500");
    eprintln!("HTTP 500 answers: {faults}");
    let (sealed, negotiate) = sealed_traffic(&forwarder);
    assert!(
        faults >= 1,
        "the silent Receive should have hit at least one TimedOut fault (HTTP 500)"
    );
    assert_eq!(
        negotiate, 2,
        "one NTLM handshake (Type 1 + Type 3), no re-authentication"
    );
    assert!(
        sealed >= 3,
        "Execute, Receive and Delete should go out sealed"
    );
}

// === Sealed NTLM over HTTP: gates ===
//
// The same features as the Basic tests further up, over NTLM on plain HTTP
// with the default sealing, through a `RecordingForwarder` that confirms the
// traffic was sealed and that no re-authentication (a plaintext replay)
// happened.

/// A large upload and download round-trip over sealed NTLM: 200 KiB streamed
/// through a single remote PowerShell process in each direction (~4 sealed
/// `Send` requests on upload and a ~270 KB base64 stream on download).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_sealed_upload_and_download_large_file() {
    let (client, forwarder) = sealed_ntlm_client(|_| {}).await;

    // 200 001 bytes: 4 streaming upload chunks (3 x 64 KiB + tail); varied
    // bytes so a misplaced chunk cannot go unnoticed.
    let content: Vec<u8> = (0u32..200_001)
        .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 24) & 0xFF).unwrap_or(0))
        .collect();
    let local_upload = std::env::temp_dir().join("winrm_rs_sealed_upload.bin");
    std::fs::write(&local_upload, &content).expect("write local file");
    let remote_path = r"C:\Windows\Temp\winrm_rs_sealed_large_test.bin";

    let start = Instant::now();
    let bytes_up = client
        .upload_file(SEALED_HOST, &local_upload, remote_path)
        .await
        .expect("upload over sealed NTLM");
    let upload_elapsed = start.elapsed();
    assert_eq!(bytes_up, content.len() as u64);

    let local_download = std::env::temp_dir().join("winrm_rs_sealed_download.bin");
    let start = Instant::now();
    let bytes_down = client
        .download_file(SEALED_HOST, remote_path, &local_download)
        .await
        .expect("download over sealed NTLM");
    let download_elapsed = start.elapsed();
    assert_eq!(bytes_down, content.len() as u64);
    let downloaded = std::fs::read(&local_download).expect("read downloaded file");
    assert!(downloaded == content, "sealed round-trip mismatch");

    let largest_answer = forwarder.largest_answer_to_client();
    eprintln!(
        "200 KiB sealed round-trip: upload {upload_elapsed:?}, download {download_elapsed:?}, largest HTTP answer {largest_answer} bytes"
    );
    let _ = client
        .run_powershell(SEALED_HOST, &format!("Remove-Item '{remote_path}' -Force"))
        .await;
    let _ = std::fs::remove_file(&local_upload);
    let _ = std::fs::remove_file(&local_download);

    let (sealed, negotiate) = sealed_traffic(&forwarder);
    assert_eq!(negotiate, 2, "one NTLM handshake, no re-authentication");
    assert!(
        (10..=60).contains(&sealed),
        "expected streaming sealed request count (10..=60), got {sealed}"
    );
}

/// `run_command_with_cancel` over sealed NTLM: same outcome as
/// `cancel_long_running_command`. Cancelling drops a sealed exchange in
/// flight, so the same client must still work afterwards.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_sealed_cancel_long_running_command() {
    let (client, forwarder) = sealed_ntlm_client(|_| {}).await;
    let forwarder = std::sync::Arc::new(forwarder);
    let cancel = CancellationToken::new();
    let cancel2 = cancel.clone();
    // Cancel once Execute and a first Receive went out sealed, so the cancel
    // lands in a sealed exchange whatever the bench load (a fixed delay could
    // fire during the handshake).
    let watched = std::sync::Arc::clone(&forwarder);
    tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(60);
        while watched.count_to_server("Content-Type: multipart/encrypted") < 2
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        cancel2.cancel();
    });

    let start = Instant::now();
    let result = client
        .run_command_with_cancel(SEALED_HOST, "ping", &["-n", "30", "127.0.0.1"], cancel)
        .await;
    eprintln!("cancelled after {:?}: {result:?}", start.elapsed());
    assert!(
        matches!(result, Err(WinrmError::Cancelled)),
        "expected Cancelled, got: {result:?}"
    );
    // The cancel dropped a sealed exchange in flight, so its connection was
    // discarded; the terminate + Delete the cancel then sends open a new one
    // (one more handshake, empty Type 3) and go out sealed.
    let (sealed_before, negotiate_before) = sealed_traffic(&forwarder);
    assert_eq!(
        negotiate_before, 4,
        "one new connection for the clean-up after the dropped exchange"
    );
    assert!(
        sealed_before >= 4,
        "Execute, Receive, terminate and Delete should go out sealed"
    );

    let out = client
        .run_command(SEALED_HOST, "cmd.exe", &["/c", "echo", "after-cancel"])
        .await
        .expect("the client must still work after a cancelled sealed exchange");
    assert!(String::from_utf8_lossy(&out.stdout).contains("after-cancel"));
    // The clean-up's connection is reused: no further handshake.
    let (sealed_after, negotiate_after) = sealed_traffic(&forwarder);
    assert_eq!(negotiate_after, 4, "the clean-up connection is reused");
    assert!(
        sealed_after >= sealed_before + 4,
        "Create, Execute, Receive and Delete after the cancel should go out sealed"
    );
}

/// Ctrl+C over sealed NTLM: same outcome as `shell_signal_ctrl_c`.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_sealed_shell_signal_ctrl_c() {
    let (client, forwarder) = sealed_ntlm_client(|_| {}).await;
    let shell = client.open_shell(SEALED_HOST).await.expect("open shell");
    let cmd_id = shell
        .start_command("ping", &["-n", "60", "127.0.0.1"])
        .await
        .expect("start long ping");
    let first = shell.receive_next(&cmd_id).await.expect("first receive");
    assert!(!first.done, "command should not be done yet");

    shell.signal_ctrl_c(&cmd_id).await.expect("signal ctrl+c");
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let chunk = shell
                .receive_next(&cmd_id)
                .await
                .expect("receive after ctrl+c");
            if chunk.done {
                break;
            }
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "command should finish within 15s after Ctrl+C"
    );
    shell.close().await.expect("close shell");

    let (sealed, negotiate) = sealed_traffic(&forwarder);
    assert_eq!(negotiate, 2, "one NTLM handshake, no re-authentication");
    assert!(
        sealed >= 4,
        "Execute, Receive, Signal and Delete should go out sealed"
    );
}

/// Concurrent shells on one client over sealed NTLM: all complete, and a
/// quick request does not wait for another shell's long Receive. Each
/// concurrent request uses its own authenticated connection (one handshake
/// per connection); compare the timings with
/// `concurrent_shells_timings_basic`.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_sealed_concurrent_shells() {
    // Default operation timeout, as in `concurrent_shells_timings_basic`.
    let (client, forwarder) = sealed_ntlm_client(|_| {}).await;
    let (_, quick) = concurrent_shells_timings(&client, SEALED_HOST).await;
    let (sealed, _) = sealed_traffic(&forwarder);
    assert!(
        quick < Duration::from_secs(3),
        "the quick echo waited {quick:?} for the other shell's Receive"
    );
    assert!(
        forwarder.connections() >= 2,
        "concurrent requests need their own connections"
    );
    assert!(
        sealed >= 10,
        "expected the shell traffic sealed, got {sealed}"
    );
}

/// Run a script printing 1.5 MB of output over sealed NTLM with the given
/// `MaxEnvelopeSize` and check it all arrives; returns the largest single
/// HTTP answer seen.
async fn sealed_large_output(max_envelope_size: u32) -> usize {
    const LEN: usize = 1_500_000;
    let (client, forwarder) = sealed_ntlm_client(|c| c.max_envelope_size = max_envelope_size).await;
    let out = client
        .run_powershell(SEALED_HOST, &format!("[Console]::Out.Write('x' * {LEN})"))
        .await
        .expect("large output over sealed NTLM");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), LEN, "stdout length");
    assert!(out.stdout.iter().all(|b| *b == b'x'));
    let largest = forwarder.largest_answer_to_client();
    eprintln!("MaxEnvelopeSize {max_envelope_size}: largest HTTP answer {largest} bytes");
    sealed_traffic(&forwarder);
    largest
}

/// More than 1 MiB of output over sealed NTLM with the default
/// `MaxEnvelopeSize`: it arrives over several sealed Receive answers, each
/// under the response cap (`4 * max(MaxEnvelopeSize, 512 KiB)`).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_sealed_large_output_default_envelope() {
    let largest = sealed_large_output(153_600).await;
    assert!(
        largest > 100_000,
        "expected full-size answers, largest {largest}"
    );
}

/// Same with a 500 KB `MaxEnvelopeSize` (the Windows default limit). Server
/// 2025 still answers a Receive with about 150 KB at most (measured 155 KB),
/// well under the cap.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_sealed_large_output_500k_envelope() {
    let largest = sealed_large_output(512_000).await;
    assert!(
        largest > 100_000,
        "expected full-size answers, largest {largest}"
    );
}

/// `EncryptionMode::Always` seals over HTTPS too (inside TLS, so the wire
/// cannot be checked here; the server accepting the sealed requests is the
/// evidence).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_encryption_always_over_https() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP ntlm_encryption_always_over_https: no TLS cipher suite shared with \
             Server 2012 R2 (see ntlm_over_https_with_cbt)"
        );
        return;
    }
    let (client, host) = test_client_with(|c| {
        c.auth_method = AuthMethod::Ntlm;
        c.use_tls = true;
        c.accept_invalid_certs = true; // self-signed listener certificate
        c.port = Some(https_test_port());
        c.encryption = EncryptionMode::Always;
    })
    .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let out = client
        .run_command(&host, "cmd.exe", &["/c", "echo", "sealed-in-tls"])
        .await
        .expect("NTLM sealed over HTTPS");
    assert!(String::from_utf8_lossy(&out.stdout).contains("sealed-in-tls"));
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn http_proxy_carries_ntlm_over_http() {
    let proxy = TestProxy::http().await;
    let proxy_url = format!("http://{}", proxy.addr);
    let (client, host) = test_client_with(|c| {
        c.auth_method = AuthMethod::Ntlm;
        c.encryption = EncryptionMode::Auto; // the base config is Basic (Never)
        c.proxy = Some(SecretString::from(proxy_url));
    })
    .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let out = client
        .run_command(&host, "cmd.exe", &["/c", "echo via-proxy"])
        .await
        .expect("via proxy");

    assert!(String::from_utf8_lossy(&out.stdout).contains("via-proxy"));
    assert!(proxy.connections() > 0, "request bypassed the proxy");
    assert_eq!(
        proxy.connect_requests(),
        0,
        "plain HTTP must use absolute-form requests, not CONNECT"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn http_proxy_connect_carries_https() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP http_proxy_connect_carries_https: no TLS cipher suite shared with Server 2012 R2 (see basic_over_https_works)"
        );
        return;
    }
    let proxy = TestProxy::http().await;
    let proxy_url = format!("http://{}", proxy.addr);
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    // Basic sends the password: the self-signed listener certificate is
    // pinned, since `accept_invalid_certs = true` is refused for it.
    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(https_test_port()),
        proxy: Some(SecretString::from(proxy_url)),
        ..Default::default()
    };
    let client = WinrmClient::builder(config)
        .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
        .unwrap();

    let out = client
        .run_command(&host, "cmd.exe", &["/c", "echo via-proxy"])
        .await
        .expect("via proxy");

    assert!(String::from_utf8_lossy(&out.stdout).contains("via-proxy"));
    assert!(proxy.connections() > 0, "request bypassed the proxy");
    assert!(
        proxy.connect_requests() > 0,
        "HTTPS through an HTTP proxy must tunnel with CONNECT"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn socks5_proxy_carries_ntlm() {
    let proxy = TestProxy::socks5().await;
    let proxy_url = format!("socks5://{}", proxy.addr);
    let (client, host) = test_client_with(|c| {
        c.auth_method = AuthMethod::Ntlm;
        c.encryption = EncryptionMode::Auto; // the base config is Basic (Never)
        c.proxy = Some(SecretString::from(proxy_url));
    })
    .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let out = client
        .run_command(&host, "cmd.exe", &["/c", "echo via-proxy"])
        .await
        .expect("via proxy");

    assert!(String::from_utf8_lossy(&out.stdout).contains("via-proxy"));
    assert!(proxy.connections() > 0, "request bypassed the proxy");
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_over_https_with_cbt() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP ntlm_over_https_with_cbt: Server 2012 R2 SCHANNEL pairs GCM only with static-RSA \
             key exchange (TLS_RSA_WITH_AES_128_GCM_SHA256); with ECDHE it offers \
             CBC suites only, and an ECDHE+GCM suite needs an ECDSA certificate \
             that 2012 R2 cannot mint. rustls supports neither static RSA nor CBC, \
             so there is no shared cipher suite and the handshake ends in EOF. \
             HTTPS against a default 2012 R2 listener is out of reach for this \
             crate — HTTP with NTLM message encryption is the supported path."
        );
        return;
    }
    let (client, host) = test_client_https_ntlm()
        .expect("set WINRM_TEST_HOST, WINRM_TEST_PASS, WINRM_TEST_HTTPS_PORT");
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("NTLM over HTTPS with CBT");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.trim().is_empty(), "whoami should return username");
}

// === NTLM encryption modes ===

// EncryptionMode::Always forces NTLM message sealing (multipart/encrypted).
// The first request authenticates with plaintext, subsequent requests are sealed.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_encryption_always() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        port: Some(port),
        encryption: EncryptionMode::Always,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("ntlm encryption always");
    assert_eq!(output.exit_code, 0);
    assert!(!String::from_utf8_lossy(&output.stdout).trim().is_empty());
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_encryption_never() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        port: Some(port),
        encryption: EncryptionMode::Never,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("ntlm encryption never");
    assert_eq!(output.exit_code, 0);
    assert!(!String::from_utf8_lossy(&output.stdout).trim().is_empty());
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn ntlm_encryption_auto_over_http() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        port: Some(port),
        encryption: EncryptionMode::Auto,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("ntlm encryption auto over http");
    assert_eq!(output.exit_code, 0);
    assert!(!String::from_utf8_lossy(&output.stdout).trim().is_empty());
}

/// Sealed NTLM over HTTP, through the recording forwarder: the refused
/// requests never reach the wire, and the whole run costs one handshake. A
/// refusal after the sealing would show as a sequence-number gap that the
/// server rejects.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn before_send_refusal_leaves_a_sealed_ntlm_session_usable() {
    let gate = Gate::open();
    let (_, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);
    let forwarder = RecordingForwarder::start(format!("{host}:{port}")).await;
    let (client, _) = gated_client(&gate, |c| {
        c.auth_method = AuthMethod::Ntlm;
        c.encryption = EncryptionMode::Auto; // the base config is Basic (Never)
        c.port = Some(forwarder.addr.port());
    });

    assert_refusal_leaves_session_usable(&client, SEALED_HOST, &gate).await;

    let (sealed, negotiate) = sealed_traffic(&forwarder);
    eprintln!(
        "hook calls: {}, allowed: {}, sealed on the wire: {sealed}",
        gate.calls(),
        gate.allowed()
    );
    assert!(gate.calls() > gate.allowed(), "a request was refused");
    assert_eq!(negotiate, 2, "one handshake: the refusal cost none");
    assert_eq!(
        sealed,
        gate.allowed(),
        "every allowed request, and only those, went out sealed"
    );
}

/// NTLM over HTTPS under a hook refusal, with `encryption` set to `mode`.
/// The certificate is not verified, so `Auto` seals inside TLS and `Never`
/// does not.
async fn assert_ntlm_https_refusal_leaves_session_usable(test: &str, mode: EncryptionMode) {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP {test}: HTTPS against a default Server 2012 R2 listener has no shared cipher suite with rustls"
        );
        return;
    }
    let gate = Gate::open();
    let (client, host) = gated_client(&gate, |c| {
        c.auth_method = AuthMethod::Ntlm;
        c.encryption = mode; // the base config is Basic (Never)
        c.use_tls = true;
        c.accept_invalid_certs = true;
        c.port = Some(https_test_port());
    });
    assert_refusal_leaves_session_usable(&client, &host, &gate).await;
}

/// Sealed NTLM over HTTPS (`Auto` without certificate verification).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn before_send_refusal_leaves_an_ntlm_https_session_usable() {
    assert_ntlm_https_refusal_leaves_session_usable(
        "before_send_refusal_leaves_an_ntlm_https_session_usable",
        EncryptionMode::Auto,
    )
    .await;
}

/// Unsealed NTLM over HTTPS (`Never`): TLS alone, each message carried by
/// its own Negotiate and Authenticate.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn before_send_refusal_leaves_an_unsealed_ntlm_https_session_usable() {
    assert_ntlm_https_refusal_leaves_session_usable(
        "before_send_refusal_leaves_an_unsealed_ntlm_https_session_usable",
        EncryptionMode::Never,
    )
    .await;
}
