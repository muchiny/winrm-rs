//! Kerberos, sealing, CBT, TLS relay, and `AuthMethod::Negotiate` live tests.

use crate::common::*;

use winrm_rs::{
    AuthMethod, EncryptionMode, WinrmClient, WinrmConfig, WinrmCredentials, WinrmError,
};

// === Kerberos (domain controller bench) ===
//
// These run against the separate `winrm.test` domain controller bench
// (tests/vagrant/dc/README.md), not the 2025 workgroup bench:
//
//   eval "$(tests/scripts/vm-connect-dc.sh)"
//   kinit vagrant@WINRM.TEST     # TGT in the private KRB5CCNAME
//   cargo test --features kerberos --test integration_real kerberos -- --ignored
//
// The host must be `dc.winrm.test`, not an address: the client derives the
// service principal `HTTP/<host>` from it.

/// Kerberos client for the DC bench, from the variables `vm-connect-dc.sh`
/// exports. Credentials come from the ticket cache (`kinit`), not from the
/// user/password passed here.
/// `WINRM_TEST_KRB_PASS` is read because the `vm-connect-dc.sh` contract
/// exports it (it is the password to give `kinit`) and `WinrmCredentials`
/// needs one, but the Kerberos path never uses it.
#[cfg(feature = "kerberos")]
fn kerberos_client_from_env(tweak: impl FnOnce(&mut WinrmConfig)) -> (WinrmClient, String) {
    const HINT: &str = "eval \"$(tests/scripts/vm-connect-dc.sh)\" and kinit vagrant@WINRM.TEST";
    let host = std::env::var("WINRM_TEST_KRB_HOST").expect(HINT);
    let port: u16 = std::env::var("WINRM_TEST_KRB_PORT")
        .expect(HINT)
        .parse()
        .expect("WINRM_TEST_KRB_PORT must be a port number");
    let user = std::env::var("WINRM_TEST_KRB_USER").expect(HINT);
    let pass = std::env::var("WINRM_TEST_KRB_PASS").expect(HINT);
    let mut config = WinrmConfig {
        auth_method: AuthMethod::Kerberos,
        port: Some(port),
        ..WinrmConfig::http()
    };
    tweak(&mut config);
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, ""))
        .expect("build Kerberos client");
    (client, host)
}

/// NTLM credentials for the DC bench, from the variables `vm-connect-dc.sh`
/// exports: `WINRM_TEST_KRB_USER` is the Kerberos principal
/// (`vagrant@WINRM.TEST`), so the account is the part before `@` and the
/// domain is the first label of the realm (`WINRM`). A missing variable
/// panics, like the Kerberos tests; no password is ever defaulted.
#[cfg(feature = "kerberos")]
fn krb_bench_ntlm_credentials() -> WinrmCredentials {
    const HINT: &str = "eval \"$(tests/scripts/vm-connect-dc.sh)\" and kinit vagrant@WINRM.TEST";
    let principal = std::env::var("WINRM_TEST_KRB_USER").expect(HINT);
    let pass = std::env::var("WINRM_TEST_KRB_PASS").expect(HINT);
    let (account, realm) = principal
        .split_once('@')
        .expect("WINRM_TEST_KRB_USER must be a principal such as vagrant@WINRM.TEST");
    let domain = realm.split('.').next().unwrap_or(realm);
    WinrmCredentials::new(account, pass, domain)
}

/// `AuthMethod::Kerberos` end to end against a domain controller: the
/// command runs as the domain user whose TGT is in the cache.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_run_command_whoami() {
    let (client, host) = kerberos_client_from_env(|_| {});
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("kerberos whoami");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
    assert!(
        stdout.contains("winrm\\vagrant"),
        "expected WINRM\\vagrant, got: {stdout:?}"
    );
}

/// The silent-command behaviour over Kerberos: the server's `TimedOut`
/// fault on a silent Receive is an empty poll, as over the other methods.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn silent_command_completes_over_kerberos() {
    let (client, host) = kerberos_client_from_env(|c| c.operation_timeout_secs = SILENT_OP_SECS);
    assert_silent_command_completes(&client, &host).await;
}

/// Two commands on the same client, over HTTP with the default
/// `EncryptionMode::Auto`: requests are sealed, with one Kerberos context per
/// sealed connection (built from the cached service ticket when the
/// connection is authenticated, then reused by the requests on it, or a new
/// connection and context when none is idle). The second command must not
/// fail.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_two_commands_on_one_client() {
    let (client, host) = kerberos_client_from_env(|_| {});
    for round in 1..=2 {
        let output = client
            .run_powershell(&host, &format!("'round-{round}'"))
            .await
            .unwrap_or_else(|e| panic!("kerberos round {round}: {e}"));
        assert_eq!(output.exit_code, 0);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("round-{round}")),
            "round {round}: got {stdout:?}"
        );
    }
}

/// Sealed answers of several sizes over Kerberos, to read the framing the
/// server really sends. The client ties each answer's security header length
/// to the token's rotation count (RRC) and requires a zero extra count (EC):
/// `header_len = 32 + RRC`, so a genuine answer shows `ec=0 rrc=28
/// header_len=60` whatever its size. Run it alone to read the trace events:
///
/// ```text
/// cargo test --test integration_real --features kerberos kerberos_sealed_answer_sizes \
///     -- --ignored --nocapture 2>&1 | grep 'sealed answer framing'
/// ```
///
/// If a genuine answer shows `rrc != header_len - 32`, the RRC check in
/// `check_acceptor_sealed` has to go (the EC check stays).
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_sealed_answer_sizes() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("winrm_rs::kerberos::sealed=trace")
        .with_test_writer()
        .try_init();
    let (client, host) = kerberos_client_from_env(|c| c.encryption = EncryptionMode::Auto);
    for n in [0usize, 1, 15, 16, 17, 4096, 204_800] {
        let output = client
            .run_powershell(&host, &format!("Write-Output ('x' * {n})"))
            .await
            .unwrap_or_else(|e| panic!("sealed answer of {n} characters: {e}"));
        assert_eq!(output.exit_code, 0, "n = {n}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout.trim(), "x".repeat(n), "n = {n}");
    }
}

// === Kerberos over HTTPS (DC bench) ===
//
// Needs the DC's HTTPS listener (`setup_dc_https_listener`, once) and the
// host port `WINRM_TEST_KRB_HTTPS_PORT` forwarded to the DC's 5986 (see
// tests/vagrant/dc/README.md).

/// BENCH ONLY. Create the DC's WinRM HTTPS listener (self-signed certificate
/// for `dc.winrm.test`) and open 5986 in its firewall. Idempotent: an
/// existing HTTPS listener is left as it is. Not undone.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "BENCH ONLY: changes the domain controller's configuration and does not undo it"]
async fn setup_dc_https_listener() {
    let (client, host) = kerberos_client_from_env(|_| {});
    let script = r#"
        $existing = Get-WSManInstance winrm/config/Listener -SelectorSet @{Address="*"; Transport="HTTPS"} -ErrorAction SilentlyContinue
        if ($existing) {
            Write-Output "HTTPS listener already exists"
        } else {
            $cert = New-SelfSignedCertificate -DnsName "dc.winrm.test","dc" -CertStoreLocation Cert:\LocalMachine\My
            New-WSManInstance winrm/config/Listener -SelectorSet @{Address="*"; Transport="HTTPS"} -ValueSet @{CertificateThumbprint=$cert.Thumbprint} | Out-Null
            Write-Output "HTTPS listener created: $($cert.Thumbprint)"
        }
        Remove-NetFirewallRule -DisplayName "WinRM DC HTTPS" -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName "WinRM DC HTTPS" -Direction Inbound -LocalPort 5986 -Protocol TCP -Action Allow -Profile Any | Out-Null
        Write-Output "firewall rule WinRM DC HTTPS: 5986/tcp allowed"
    "#;
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("set up the DC HTTPS listener");
    eprintln!("{}", String::from_utf8_lossy(&output.stdout).trim());
    assert_eq!(
        output.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Kerberos client for the DC's HTTPS listener (self-signed certificate, so
/// `accept_invalid_certs`), on the host port `WINRM_TEST_KRB_HTTPS_PORT`.
#[cfg(feature = "kerberos")]
fn kerberos_https_client_from_env(tweak: impl FnOnce(&mut WinrmConfig)) -> (WinrmClient, String) {
    let port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
        .expect(
            "export WINRM_TEST_KRB_HTTPS_PORT (vm-connect-dc.sh) and run setup_dc_https_listener",
        )
        .parse()
        .expect("WINRM_TEST_KRB_HTTPS_PORT must be a port number");
    kerberos_client_from_env(|c| {
        c.use_tls = true;
        c.accept_invalid_certs = true;
        c.port = Some(port);
        tweak(c);
    })
}

/// `AuthMethod::Kerberos` over HTTPS: the Kerberos token authenticates the
/// request (SPN `HTTP/dc.winrm.test`, the same as over HTTP). The listener
/// certificate is not verified here, so `EncryptionMode::Auto` also seals
/// the messages inside TLS.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_over_https_whoami() {
    let (client, host) = kerberos_https_client_from_env(|_| {});
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("kerberos whoami over https");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
    assert!(
        stdout.contains("winrm\\vagrant"),
        "expected WINRM\\vagrant, got: {stdout:?}"
    );
}

// === Kerberos with `AllowUnencrypted = false` on the DC ===
//
// The DC bench runs with `AllowUnencrypted = true`. These tests flip it to
// `false` for their own duration and restore it afterwards, even when they
// fail. They change server state that the other Kerberos tests see, so run
// them on their own:
//
//   cargo test --features kerberos --test integration_real allow_unencrypted_false -- --ignored --test-threads=1

/// Read or set the DC's `AllowUnencrypted` through `client`; returns the
/// value read after the optional change.
#[cfg(feature = "kerberos")]
async fn dc_allow_unencrypted(
    client: &WinrmClient,
    host: &str,
    set: Option<bool>,
) -> Result<bool, WinrmError> {
    let script = match set {
        Some(v) => format!(
            "Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted ${v}; \
             (Get-Item WSMan:\\localhost\\Service\\AllowUnencrypted).Value"
        ),
        None => "(Get-Item WSMan:\\localhost\\Service\\AllowUnencrypted).Value".to_string(),
    };
    let out = client.run_powershell(host, &script).await?;
    let text = String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase();
    match text.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(WinrmError::Protocol(format!(
            "unexpected AllowUnencrypted output {other:?}, stderr {:?}",
            String::from_utf8_lossy(&out.stderr)
        ))),
    }
}

/// NTLM-sealed client to the DC over HTTP: independent of the Kerberos code
/// under test, and it works whatever `AllowUnencrypted` says. Used to restore
/// the bench.
#[cfg(feature = "kerberos")]
fn dc_ntlm_sealed_client() -> (WinrmClient, String) {
    let (_, host) = kerberos_client_from_env(|_| {});
    let port: u16 = std::env::var("WINRM_TEST_KRB_PORT")
        .expect("WINRM_TEST_KRB_PORT")
        .parse()
        .expect("WINRM_TEST_KRB_PORT must be a port number");
    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        encryption: EncryptionMode::Always,
        port: Some(port),
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, krb_bench_ntlm_credentials()).expect("build NTLM client");
    (client, host)
}

/// Run `body` with `AllowUnencrypted = false` on the DC, then restore `true`
/// whatever happened (a panic in `body` included), and re-raise `body`'s
/// panic after the restore. The flip goes through an unencrypted Kerberos
/// request, accepted while the server still allows it; the restore through
/// an NTLM-sealed one, accepted either way.
#[cfg(feature = "kerberos")]
async fn with_dc_requiring_encryption<F, Fut>(body: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (plain, host) = kerberos_client_from_env(|c| c.encryption = EncryptionMode::Never);
    assert!(
        dc_allow_unencrypted(&plain, &host, None)
            .await
            .expect("read AllowUnencrypted over unencrypted Kerberos"),
        "the DC bench must start with AllowUnencrypted = true"
    );
    // The answer to the flip may already be refused: check through NTLM.
    let flipped = dc_allow_unencrypted(&plain, &host, Some(false)).await;
    eprintln!("flip to false over unencrypted Kerberos: {flipped:?}");
    let (ntlm, ntlm_host) = dc_ntlm_sealed_client();
    let now = dc_allow_unencrypted(&ntlm, &ntlm_host, None).await;
    let outcome = if matches!(now, Ok(false)) {
        tokio::spawn(body()).await
    } else {
        Ok(())
    };
    let restored = dc_allow_unencrypted(&ntlm, &ntlm_host, Some(true)).await;
    eprintln!("restore AllowUnencrypted = true over NTLM sealing: {restored:?}");
    assert!(
        matches!(restored, Ok(true)),
        "RESTORE FAILED: set AllowUnencrypted back to true by hand: {restored:?}"
    );
    assert!(
        matches!(now, Ok(false)),
        "AllowUnencrypted did not become false: {now:?}"
    );
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// Measured: with `AllowUnencrypted = false`, an unencrypted Kerberos
/// request over HTTP gets an HTTP 500 with an empty body. The client reports
/// it with a hint at the cause instead of an opaque `HTTP 500`.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_unsealed_with_allow_unencrypted_false_is_a_clear_error() {
    with_dc_requiring_encryption(|| async {
        let (client, host) = kerberos_client_from_env(|c| c.encryption = EncryptionMode::Never);
        let err = client
            .run_command(&host, "whoami", &[])
            .await
            .expect_err("an unencrypted Kerberos request must be refused");
        let text = err.to_string();
        eprintln!("unsealed Kerberos, AllowUnencrypted = false: {err:?}");
        assert!(
            text.contains("AllowUnencrypted"),
            "error should point at AllowUnencrypted: {text}"
        );
    })
    .await;
}

/// Kerberos client on plain HTTP with the default `EncryptionMode::Auto`
/// (sealed), connected to the DC through a `RecordingForwarder`. The host
/// string stays `dc.winrm.test` (it names the service principal); only the
/// port points at the forwarder, which relays to the DC bench port.
#[cfg(feature = "kerberos")]
async fn sealed_kerberos_client(
    tweak: impl FnOnce(&mut WinrmConfig),
) -> (WinrmClient, RecordingForwarder, String) {
    assert_eq!(WinrmConfig::default().encryption, EncryptionMode::Auto);
    let dc_port = std::env::var("WINRM_TEST_KRB_PORT").expect("WINRM_TEST_KRB_PORT");
    let forwarder = RecordingForwarder::start(format!("127.0.0.1:{dc_port}")).await;
    let port = forwarder.addr.port();
    let (client, host) = kerberos_client_from_env(|c| {
        c.port = Some(port);
        tweak(c);
    });
    (client, forwarder, host)
}

/// Requests that went out sealed, as seen by `forwarder`, after checking
/// what holds for a Kerberos-sealed client: no request body crossed
/// unsealed, the authentication request carried no body, and each
/// connection authenticated once (one `Negotiate` request per connection).
#[cfg(feature = "kerberos")]
fn kerberos_sealed_traffic(forwarder: &RecordingForwarder) -> usize {
    let requests = forwarder.requests();
    let sealed = requests.iter().filter(|r| r.sealed).count();
    let negotiate = forwarder.count_to_server("Authorization: Negotiate");
    let connections = forwarder.connections();
    let handshake_bodies: usize = requests
        .iter()
        .filter(|r| r.authorization)
        .map(|r| r.body_len)
        .sum();
    eprintln!(
        "connections: {connections}, requests: {}, sealed: {sealed}, Negotiate: {negotiate}, \
         plaintext bodies: {}",
        requests.len(),
        forwarder.plaintext_bodies()
    );
    assert_eq!(
        forwarder.plaintext_bodies(),
        0,
        "a request body crossed unsealed"
    );
    assert_eq!(
        handshake_bodies, 0,
        "the authentication request carried a body"
    );
    assert_eq!(negotiate, connections, "one authentication per connection");
    sealed
}

/// Kerberos message encryption against a server that requires it
/// (`AllowUnencrypted = false`): a command, a 200 KB upload and download
/// round trip, and a silent command whose `TimedOut` faults come back
/// sealed. Every SOAP body crosses sealed, each connection authenticates once.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_sealed_with_allow_unencrypted_false() {
    with_dc_requiring_encryption(|| async {
        let (client, forwarder, host) = sealed_kerberos_client(|_| {}).await;
        let output = client
            .run_command(&host, "whoami", &[])
            .await
            .expect("sealed kerberos whoami");
        assert_eq!(output.exit_code, 0);
        let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
        assert!(stdout.contains("winrm\\vagrant"), "got {stdout:?}");

        // 200 001 varied bytes: multiple streaming upload chunks and sealed
        // Receive answers for the download, all over one sealed connection.
        let content: Vec<u8> = (0u32..200_001)
            .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 24) & 0xFF).unwrap_or(0))
            .collect();
        let local_upload = std::env::temp_dir().join("winrm_rs_krb_sealed_upload.bin");
        let local_download = std::env::temp_dir().join("winrm_rs_krb_sealed_download.bin");
        std::fs::write(&local_upload, &content).expect("write local file");
        let remote_path = r"C:\Windows\Temp\winrm_rs_krb_sealed_large_test.bin";
        let up = client
            .upload_file(&host, &local_upload, remote_path)
            .await
            .expect("upload over sealed Kerberos");
        assert_eq!(up, content.len() as u64);
        let down = client
            .download_file(&host, remote_path, &local_download)
            .await
            .expect("download over sealed Kerberos");
        assert_eq!(down, content.len() as u64);
        let downloaded = std::fs::read(&local_download).expect("read downloaded file");
        assert!(downloaded == content, "sealed round-trip mismatch");
        let _ = client
            .run_powershell(&host, &format!("Remove-Item '{remote_path}' -Force"))
            .await;
        let _ = std::fs::remove_file(&local_upload);
        let _ = std::fs::remove_file(&local_download);
        let sealed = kerberos_sealed_traffic(&forwarder);
        assert!(
            sealed >= 15,
            "expected multi-round sealed traffic for whoami + 200 KiB upload/download, got {sealed}"
        );
        assert_eq!(
            forwarder.connections(),
            1,
            "the whole round trip should stay on one authenticated connection"
        );

        let (silent, silent_forwarder, host) =
            sealed_kerberos_client(|c| c.operation_timeout_secs = SILENT_OP_SECS).await;
        assert_silent_command_completes(&silent, &host).await;
        kerberos_sealed_traffic(&silent_forwarder);
        assert!(
            silent_forwarder.count_to_client("HTTP/1.1 500") >= 1,
            "expected sealed TimedOut faults (HTTP 500)"
        );
    })
    .await;
}

/// `EncryptionMode::Always` seals Kerberos over HTTPS too, inside TLS (the
/// server accepting the sealed requests is the evidence; the wire is TLS).
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn kerberos_encryption_always_over_https() {
    let (client, host) = kerberos_https_client_from_env(|c| c.encryption = EncryptionMode::Always);
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("kerberos whoami sealed inside https");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
    assert!(stdout.contains("winrm\\vagrant"), "got {stdout:?}");
}

// === Channel binding and sealing inside TLS (DC bench, HTTPS) ===
//
// A TLS-terminating relay sits between the client and the DC's HTTPS
// listener: it presents its own throwaway certificate, so the client's
// channel binding names the relay's certificate, not the DC's, and it reads
// every request in clear. The tests that change `CbtHardeningLevel` restore
// `Relaxed` afterwards; run them on their own:
//
//   cargo test --features kerberos --test integration_real dc_cbt -- --ignored --test-threads=1

/// Certificate verifier of the relay's upstream leg: accepts the DC's
/// self-signed certificate (test only).
#[cfg(feature = "kerberos")]
#[derive(Debug)]
struct AcceptAnyServerCert(std::sync::Arc<rustls::crypto::CryptoProvider>);

#[cfg(feature = "kerberos")]
impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// One request as the relay saw it, decrypted.
#[cfg(feature = "kerberos")]
#[derive(Debug, Clone)]
struct RelayedRequest {
    authorization: bool,
    content_type: String,
    body_len: usize,
}

/// TLS-terminating recording relay to the DC's HTTPS port (test only).
#[cfg(feature = "kerberos")]
struct TlsRecordingRelay {
    port: u16,
    requests: std::sync::Arc<std::sync::Mutex<Vec<RelayedRequest>>>,
}

/// One HTTP/1.1 message (head, body by `Content-Length`) read from `stream`,
/// with `buf` holding what was read past the previous message.
#[cfg(feature = "kerberos")]
fn read_http_message(
    stream: &mut impl std::io::Read,
    buf: &mut Vec<u8>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut chunk = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head: Vec<u8> = buf.drain(..head_end).collect();
    let len = String::from_utf8_lossy(&head)
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    while buf.len() < len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body: Vec<u8> = buf.drain(..len).collect();
    Some((head, body))
}

#[cfg(feature = "kerberos")]
impl TlsRecordingRelay {
    /// Start a relay to `127.0.0.1:<upstream_port>` (TLS, SNI
    /// `dc.winrm.test`), presenting a certificate made for the run with the
    /// `openssl` command.
    fn start(upstream_port: u16) -> Self {
        Self::start_with(upstream_port, false)
    }

    /// Like [`Self::start`], but when `pass_first` the first connection is
    /// relayed as raw TCP, untouched (the client sees the DC's own
    /// certificate on it), and only the later ones are terminated with the
    /// relay's certificate: the split an attacker in the middle would use
    /// against a binding computed on one connection and used on another.
    fn start_with(upstream_port: u16, pass_first: bool) -> Self {
        use rustls::pki_types::pem::PemObject;
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "winrm_rs_tls_relay_{}_{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("relay temp dir");
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        #[expect(
            clippy::disallowed_methods,
            reason = "test-only certificate generation with openssl"
        )]
        let status = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            ])
            .args(["-subj", "/CN=winrm-rs-test-relay", "-keyout"])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run openssl to make the relay certificate");
        assert!(status.success(), "openssl req failed");
        let cert = rustls::pki_types::CertificateDer::from_pem_file(&cert_path).expect("cert");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&key_path).expect("key");
        let _ = std::fs::remove_dir_all(&dir);

        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .expect("relay server protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("relay server config"),
        );
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .expect("relay client protocol versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(Arc::clone(
                    &provider,
                ))))
                .with_no_client_auth(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind relay");
        let port = listener.local_addr().expect("relay addr").port();
        let requests: Arc<Mutex<Vec<RelayedRequest>>> = Arc::default();
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            let mut passed = !pass_first;
            for client in listener.incoming().flatten() {
                if !passed {
                    passed = true;
                    let Ok(upstream) = std::net::TcpStream::connect(("127.0.0.1", upstream_port))
                    else {
                        continue;
                    };
                    let (Ok(mut c_read), Ok(mut u_read)) =
                        (client.try_clone(), upstream.try_clone())
                    else {
                        continue;
                    };
                    let (mut c_write, mut u_write) = (client, upstream);
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut c_read, &mut u_write);
                        let _ = u_write.shutdown(std::net::Shutdown::Write);
                    });
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut u_read, &mut c_write);
                        let _ = c_write.shutdown(std::net::Shutdown::Write);
                    });
                    continue;
                }
                let (server_config, client_config, recorded) = (
                    Arc::clone(&server_config),
                    Arc::clone(&client_config),
                    Arc::clone(&recorded),
                );
                std::thread::spawn(move || {
                    let Ok(conn) = rustls::ServerConnection::new(server_config) else {
                        return;
                    };
                    let mut down = rustls::StreamOwned::new(conn, client);
                    let Ok(upstream) = std::net::TcpStream::connect(("127.0.0.1", upstream_port))
                    else {
                        return;
                    };
                    let name = rustls::pki_types::ServerName::try_from("dc.winrm.test")
                        .expect("server name");
                    let Ok(conn) = rustls::ClientConnection::new(client_config, name) else {
                        return;
                    };
                    let mut up = rustls::StreamOwned::new(conn, upstream);
                    let (mut down_buf, mut up_buf) = (Vec::new(), Vec::new());
                    while let Some((head, body)) = read_http_message(&mut down, &mut down_buf) {
                        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                        let header = |name: &str| {
                            text.lines()
                                .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
                        };
                        if let Ok(mut r) = recorded.lock() {
                            r.push(RelayedRequest {
                                authorization: header("authorization:").is_some(),
                                content_type: header("content-type:").unwrap_or_default(),
                                body_len: body.len(),
                            });
                        }
                        if up
                            .write_all(&head)
                            .and_then(|()| up.write_all(&body))
                            .is_err()
                            || up.flush().is_err()
                        {
                            return;
                        }
                        let Some((rhead, rbody)) = read_http_message(&mut up, &mut up_buf) else {
                            return;
                        };
                        if down
                            .write_all(&rhead)
                            .and_then(|()| down.write_all(&rbody))
                            .and_then(|()| down.flush())
                            .is_err()
                        {
                            return;
                        }
                        if String::from_utf8_lossy(&rhead)
                            .to_ascii_lowercase()
                            .contains("connection: close")
                        {
                            down.conn.send_close_notify();
                            let _ = down.flush();
                            return;
                        }
                    }
                });
            }
        });
        Self { port, requests }
    }

    fn requests(&self) -> Vec<RelayedRequest> {
        self.requests.lock().map_or_default(|r| r.clone())
    }

    /// (requests with a body, of which sealed `multipart/encrypted`).
    fn bodies(&self) -> (usize, usize) {
        let with_body: Vec<RelayedRequest> = self
            .requests()
            .into_iter()
            .filter(|r| r.body_len > 0)
            .collect();
        let sealed = with_body
            .iter()
            .filter(|r| r.content_type.starts_with("multipart/encrypted"))
            .count();
        eprintln!(
            "relay: {} requests, {} with a body, {sealed} sealed, {} with Authorization",
            self.requests().len(),
            with_body.len(),
            self.requests().iter().filter(|r| r.authorization).count()
        );
        (with_body.len(), sealed)
    }
}

/// Read or set the DC's `CbtHardeningLevel` through `client` (NTLM-sealed
/// over HTTP, which channel binding does not concern).
#[cfg(feature = "kerberos")]
async fn dc_cbt_hardening(
    client: &WinrmClient,
    host: &str,
    set: Option<&str>,
) -> Result<String, WinrmError> {
    const ITEM: &str = r"WSMan:\localhost\Service\Auth\CbtHardeningLevel";
    let script = match set {
        Some(v) => format!("Set-Item {ITEM} {v}; (Get-Item {ITEM}).Value"),
        None => format!("(Get-Item {ITEM}).Value"),
    };
    let out = client.run_powershell(host, &script).await?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Run `body` with `CbtHardeningLevel = level` on the DC, then restore
/// `Relaxed` whatever happened, and re-raise `body`'s panic after the
/// restore. Both go through NTLM sealing over HTTP.
#[cfg(feature = "kerberos")]
async fn with_dc_cbt_hardening<F, Fut>(level: &str, body: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (ntlm, host) = dc_ntlm_sealed_client();
    let before = dc_cbt_hardening(&ntlm, &host, None).await;
    assert_eq!(
        before.as_deref().ok(),
        Some("Relaxed"),
        "the DC bench must start with CbtHardeningLevel = Relaxed"
    );
    let now = dc_cbt_hardening(&ntlm, &host, Some(level)).await;
    eprintln!("CbtHardeningLevel set to {level}: {now:?}");
    let outcome = if now.as_deref().ok() == Some(level) {
        tokio::spawn(body()).await
    } else {
        Ok(())
    };
    let restored = dc_cbt_hardening(&ntlm, &host, Some("Relaxed")).await;
    eprintln!("restore CbtHardeningLevel = Relaxed: {restored:?}");
    assert_eq!(
        restored.as_deref().ok(),
        Some("Relaxed"),
        "RESTORE FAILED: set CbtHardeningLevel back to Relaxed by hand: {restored:?}"
    );
    assert_eq!(
        now.as_deref().ok(),
        Some(level),
        "CbtHardeningLevel not set"
    );
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// Kerberos client to the DC through a TLS-terminating relay.
#[cfg(feature = "kerberos")]
fn kerberos_client_through_relay(
    relay: &TlsRecordingRelay,
    encryption: EncryptionMode,
) -> (WinrmClient, String) {
    kerberos_https_client_from_env(|c| {
        c.port = Some(relay.port);
        c.encryption = encryption;
    })
}

/// The AP-REQ carries channel bindings for the certificate of the
/// connection: through a TLS-terminating relay they name the relay's
/// certificate, and the DC (`CbtHardeningLevel = Relaxed`, which checks
/// bindings that are present) refuses the authentication. No SOAP body
/// reaches the relay: the AP-REQ request has none. `Never` covers the
/// unsealed route, `Auto` (the certificate is not verified) and `Always`
/// the sealed one.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench and the `openssl` command: see the Kerberos section"]
async fn kerberos_channel_binding_through_a_tls_relay_is_refused() {
    let https_port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
        .expect("WINRM_TEST_KRB_HTTPS_PORT")
        .parse()
        .expect("port");
    let relay = TlsRecordingRelay::start(https_port);
    for mode in [
        EncryptionMode::Never,
        EncryptionMode::Auto,
        EncryptionMode::Always,
    ] {
        let (client, host) = kerberos_client_through_relay(&relay, mode.clone());
        let err = client
            .run_command(&host, "whoami", &[])
            .await
            .expect_err("a binding to the relay's certificate must be refused");
        eprintln!("{mode:?} through the relay: {err}");
        assert!(
            matches!(&err, WinrmError::AuthRejected(m) if m.contains("Kerberos authentication rejected")),
            "{mode:?}: {err:?}"
        );
    }
    let (with_body, _) = relay.bodies();
    assert_eq!(with_body, 0, "a SOAP body reached the relay");
    assert!(
        relay.requests().iter().any(|r| r.authorization),
        "no AP-REQ went through the relay"
    );
}

/// The split case: the unauthenticated probe goes through untouched (the
/// client learns the DC's real certificate and binds to it), but the next
/// connection, which would carry the AP-REQ, is terminated by the relay with
/// its own certificate. The dedicated client's verifier is pinned to the
/// probe's certificate, so that handshake fails and nothing is sent on it:
/// the relay records no request at all. Checked unsealed (`Never`) and
/// sealed (`Auto` without certificate verification, `Always`).
#[cfg(feature = "kerberos")]
async fn assert_split_relay_fails_at_the_handshake() {
    let https_port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
        .expect("WINRM_TEST_KRB_HTTPS_PORT")
        .parse()
        .expect("port");
    for mode in [
        EncryptionMode::Never,
        EncryptionMode::Auto,
        EncryptionMode::Always,
    ] {
        let relay = TlsRecordingRelay::start_with(https_port, true);
        let (client, host) = kerberos_client_through_relay(&relay, mode.clone());
        let err = client
            .run_command(&host, "whoami", &[])
            .await
            .expect_err("the AP-REQ connection presents another certificate");
        eprintln!("{mode:?} split relay: {err}");
        assert!(
            relay.requests().is_empty(),
            "{mode:?}: the terminated connection carried requests: {:?}",
            relay.requests()
        );
        assert!(
            matches!(&err, WinrmError::Authentication(m) if m.contains("TLS handshake refused") && m.contains("pinned")),
            "{mode:?}: expected the pinned verifier's refusal, got {err:?}"
        );
    }
}

/// The split case under the DC's default `CbtHardeningLevel = Relaxed`.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench and the `openssl` command: see the Kerberos section"]
async fn kerberos_channel_binding_split_relay_fails_at_the_handshake() {
    assert_split_relay_fails_at_the_handshake().await;
}

/// With `CbtHardeningLevel = None` the DC ignores channel bindings, so the
/// relay can watch the traffic inside TLS: `EncryptionMode::Always` sends
/// every SOAP body sealed (Kerberos and NTLM), and so does `Auto` here, since
/// the certificate is not verified (`accept_invalid_certs`); `Never` sends
/// them as is (TLS only), which shows the relay would see plaintext.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench and the `openssl` command: see the Kerberos section"]
async fn always_seals_inside_tls_seen_by_a_relay_with_dc_cbt_none() {
    with_dc_cbt_hardening("None", || async {
        let https_port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
            .expect("WINRM_TEST_KRB_HTTPS_PORT")
            .parse()
            .expect("port");

        let relay = TlsRecordingRelay::start(https_port);
        let (client, host) = kerberos_client_through_relay(&relay, EncryptionMode::Always);
        let out = client
            .run_command(&host, "whoami", &[])
            .await
            .expect("Kerberos Always through the relay");
        assert!(String::from_utf8_lossy(&out.stdout).contains("vagrant"));
        let (with_body, sealed) = relay.bodies();
        assert!(with_body >= 4, "expected the command's requests");
        assert_eq!(sealed, with_body, "Kerberos Always: a body went unsealed");

        let relay = TlsRecordingRelay::start(https_port);
        let (client, host) = kerberos_client_through_relay(&relay, EncryptionMode::Auto);
        client
            .run_command(&host, "whoami", &[])
            .await
            .expect("Kerberos Auto through the relay");
        let (with_body, sealed) = relay.bodies();
        assert!(with_body >= 4, "expected the command's requests");
        assert_eq!(
            sealed, with_body,
            "Kerberos Auto without certificate verification: a body went unsealed"
        );

        let relay = TlsRecordingRelay::start(https_port);
        let (client, host) = kerberos_client_through_relay(&relay, EncryptionMode::Never);
        client
            .run_command(&host, "whoami", &[])
            .await
            .expect("Kerberos Never through the relay");
        let (with_body, sealed) = relay.bodies();
        assert!(with_body >= 4, "expected the command's requests");
        assert_eq!(sealed, 0, "Kerberos Never over HTTPS does not seal");

        let host = std::env::var("WINRM_TEST_KRB_HOST").expect("WINRM_TEST_KRB_HOST");
        for mode in [EncryptionMode::Always, EncryptionMode::Auto] {
            let relay = TlsRecordingRelay::start(https_port);
            let config = WinrmConfig {
                auth_method: AuthMethod::Ntlm,
                encryption: mode.clone(),
                use_tls: true,
                accept_invalid_certs: true,
                port: Some(relay.port),
                ..Default::default()
            };
            let ntlm = WinrmClient::new(config, krb_bench_ntlm_credentials()).expect("NTLM client");
            ntlm.run_command(&host, "whoami", &[])
                .await
                .unwrap_or_else(|e| panic!("NTLM {mode:?} through the relay: {e}"));
            let (with_body, sealed) = relay.bodies();
            assert!(with_body >= 4, "expected the command's requests");
            assert_eq!(sealed, with_body, "NTLM {mode:?}: a body went unsealed");
        }
    })
    .await;
}

/// `CbtHardeningLevel = Strict` requires channel bindings: Kerberos over
/// HTTPS still works, unsealed (`Never`) and sealed (`Auto` without
/// certificate verification, `Always`), since the AP-REQ carries them;
/// through the relay it is refused, and the split relay fails at the
/// handshake as under `Relaxed`.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench and the `openssl` command: see the Kerberos section"]
async fn kerberos_over_https_with_dc_cbt_strict() {
    with_dc_cbt_hardening("Strict", || async {
        for mode in [
            EncryptionMode::Never,
            EncryptionMode::Auto,
            EncryptionMode::Always,
        ] {
            let (client, host) = kerberos_https_client_from_env(|c| c.encryption = mode.clone());
            let out = client
                .run_command(&host, "whoami", &[])
                .await
                .unwrap_or_else(|e| panic!("{mode:?} under Strict: {e}"));
            assert!(String::from_utf8_lossy(&out.stdout).contains("vagrant"));
        }
        let https_port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
            .expect("WINRM_TEST_KRB_HTTPS_PORT")
            .parse()
            .expect("port");
        let relay = TlsRecordingRelay::start(https_port);
        let (client, host) = kerberos_client_through_relay(&relay, EncryptionMode::Auto);
        let err = client
            .run_command(&host, "whoami", &[])
            .await
            .expect_err("relay binding refused under Strict");
        eprintln!("through the relay under Strict: {err}");
        assert!(
            matches!(&err, WinrmError::AuthRejected(m) if m.contains("Kerberos authentication rejected")),
            "{err:?}"
        );
        assert_split_relay_fails_at_the_handshake().await;
    })
    .await;
}

/// The pool race of dedicated connections, as measured: with
/// `AllowUnencrypted = false` on the DC and a current-thread runtime (this
/// test's), a 200 KB download right after a small upload sent a sealed
/// request on a fresh, unauthenticated connection (HTTP 401) in 10 runs out
/// of 10, for Kerberos and NTLM alike, when the dedicated exchange did not
/// yield to the runtime first. The connection gate now prevents it: once the
/// handshake has completed, the dedicated client opens no new connection,
/// so the request waits for the authenticated one. Three rounds per method
/// must now pass on one connection each.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn sealed_download_after_upload_stays_on_its_connection_allow_unencrypted_false() {
    with_dc_requiring_encryption(|| async {
        let dc_port = std::env::var("WINRM_TEST_KRB_PORT").expect("WINRM_TEST_KRB_PORT");
        for method in ["kerberos", "ntlm"] {
            for round in 1..=3 {
                let (client, forwarder, host) = if method == "kerberos" {
                    sealed_kerberos_client(|_| {}).await
                } else {
                    let forwarder = RecordingForwarder::start(format!("127.0.0.1:{dc_port}")).await;
                    let config = WinrmConfig {
                        auth_method: AuthMethod::Ntlm,
                        port: Some(forwarder.addr.port()),
                        ..WinrmConfig::http()
                    };
                    let client =
                        WinrmClient::new(config, krb_bench_ntlm_credentials())
                            .expect("NTLM client");
                    (client, forwarder, "dc.winrm.test".to_string())
                };
                let tag = format!("{method}_{round}_{}", std::process::id());
                let local_up = std::env::temp_dir().join(format!("winrm_rs_race_up_{tag}"));
                let local_down = std::env::temp_dir().join(format!("winrm_rs_race_down_{tag}"));
                std::fs::write(&local_up, vec![b'u'; 20_000]).expect("write local file");
                let remote_up = format!(r"C:\Windows\Temp\winrm_rs_race_up_{tag}.bin");
                let remote_big = format!(r"C:\Windows\Temp\winrm_rs_race_big_{tag}.bin");
                client
                    .upload_file(&host, &local_up, &remote_up)
                    .await
                    .unwrap_or_else(|e| panic!("{method} round {round}: upload: {e}"));
                client
                    .run_powershell(
                        &host,
                        &format!("[IO.File]::WriteAllBytes('{remote_big}', [byte[]](1..200001 | % {{ $_ % 251 }}))"),
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{method} round {round}: make file: {e}"));
                let got = client
                    .download_file(&host, &remote_big, &local_down)
                    .await
                    .unwrap_or_else(|e| panic!("{method} round {round}: download: {e}"));
                assert_eq!(got, 200_001, "{method} round {round}");
                let _ = client
                    .run_powershell(
                        &host,
                        &format!("Remove-Item '{remote_up}','{remote_big}' -Force -ErrorAction SilentlyContinue"),
                    )
                    .await;
                let _ = std::fs::remove_file(&local_up);
                let _ = std::fs::remove_file(&local_down);
                assert_eq!(
                    forwarder.connections(),
                    1,
                    "{method} round {round}: a request left the authenticated connection"
                );
            }
        }
    })
    .await;
}

/// Kerberos on the DC bench over plain HTTP, sealed by default: a refusal
/// happens before the Kerberos context wraps anything, so the sealed session
/// goes on afterwards. Needs `vm-connect-dc.sh` and `kinit`, like the other
/// Kerberos tests.
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see the Kerberos section of this file"]
async fn before_send_refusal_leaves_a_kerberos_session_usable() {
    const HINT: &str = "eval \"$(tests/scripts/vm-connect-dc.sh)\" and kinit vagrant@WINRM.TEST";
    let host = std::env::var("WINRM_TEST_KRB_HOST").expect(HINT);
    let port: u16 = std::env::var("WINRM_TEST_KRB_PORT")
        .expect(HINT)
        .parse()
        .expect("WINRM_TEST_KRB_PORT must be a port number");
    let user = std::env::var("WINRM_TEST_KRB_USER").expect(HINT);
    let pass = std::env::var("WINRM_TEST_KRB_PASS").expect(HINT);
    let gate = Gate::open();
    let hook = std::sync::Arc::clone(&gate);
    let client = WinrmClient::builder(WinrmConfig {
        auth_method: AuthMethod::Kerberos,
        port: Some(port),
        ..WinrmConfig::http()
    })
    .credentials(WinrmCredentials::new(user, pass, ""))
    .before_send(move || hook.check())
    .build()
    .expect("build Kerberos client");
    assert_refusal_leaves_session_usable(&client, &host, &gate).await;
}

/// Live `AuthMethod::Negotiate` against the AD DC:
/// 1. Against `dc.winrm.test` with empty NTLM credentials: selects Kerberos
///    (HTTP sealed and HTTPS pinned).
/// 2. Against `127.0.0.1` (no KDC principal) with `WINRM\vagrant`: falls back
///    to NTLMv2 (HTTP sealed and HTTPS pinned).
#[cfg(feature = "kerberos")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see tests/vagrant/dc/README.md"]
async fn dc_negotiate_kerberos_and_ntlm_fallback() {
    const HINT: &str =
        "eval \"$(tests/scripts/vm-connect-dc.sh)\" and export WINRM_TEST_KRB_HTTPS_CERT_SHA256";
    let host = std::env::var("WINRM_TEST_KRB_HOST").expect(HINT);
    let http_port: u16 = std::env::var("WINRM_TEST_KRB_PORT")
        .expect(HINT)
        .parse()
        .expect("WINRM_TEST_KRB_PORT");
    let https_port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
        .expect(HINT)
        .parse()
        .expect("WINRM_TEST_KRB_HTTPS_PORT");
    let pin = std::env::var("WINRM_TEST_KRB_HTTPS_CERT_SHA256").expect(HINT);
    let ntlm_creds = krb_bench_ntlm_credentials();

    // 1a. Kerberos over HTTP sealed (empty NTLM creds prove Kerberos ran).
    let krb_http = WinrmClient::new(
        WinrmConfig {
            auth_method: AuthMethod::Negotiate,
            port: Some(http_port),
            ..WinrmConfig::http()
        },
        WinrmCredentials::new("", "", ""),
    )
    .expect("build Negotiate HTTP client");
    let out = krb_http
        .run_command(&host, "whoami", &[])
        .await
        .expect("Negotiate Kerberos HTTP sealed");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .to_lowercase()
            .contains("winrm\\vagrant")
    );

    // 1b. Kerberos over HTTPS pinned (empty NTLM creds prove Kerberos ran).
    let krb_https = WinrmClient::builder(WinrmConfig {
        auth_method: AuthMethod::Negotiate,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(https_port),
        ..Default::default()
    })
    .pin_server_certificate_sha256(&pin)
    .credentials(WinrmCredentials::new("", "", ""))
    .build()
    .expect("build Negotiate HTTPS client");
    let out = krb_https
        .run_command(&host, "whoami", &[])
        .await
        .expect("Negotiate Kerberos HTTPS pinned");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .to_lowercase()
            .contains("winrm\\vagrant")
    );

    // 2a. NTLMv2 fallback over HTTP sealed (`127.0.0.1` has no KDC SPN).
    let ntlm_http = WinrmClient::new(
        WinrmConfig {
            auth_method: AuthMethod::Negotiate,
            port: Some(http_port),
            ..WinrmConfig::http()
        },
        ntlm_creds.clone(),
    )
    .expect("build Negotiate NTLM HTTP client");
    let out = ntlm_http
        .run_command("127.0.0.1", "whoami", &[])
        .await
        .expect("Negotiate NTLM fallback HTTP sealed");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .to_lowercase()
            .contains("winrm\\vagrant")
    );

    // 2b. NTLMv2 fallback over HTTPS pinned (`127.0.0.1` has no KDC SPN).
    let ntlm_https = WinrmClient::builder(WinrmConfig {
        auth_method: AuthMethod::Negotiate,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(https_port),
        ..Default::default()
    })
    .pin_server_certificate_sha256(&pin)
    .credentials(ntlm_creds)
    .build()
    .expect("build Negotiate NTLM HTTPS client");
    let out = ntlm_https
        .run_command("127.0.0.1", "whoami", &[])
        .await
        .expect("Negotiate NTLM fallback HTTPS pinned");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .to_lowercase()
            .contains("winrm\\vagrant")
    );
}
