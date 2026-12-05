//! CredSSP (workgroup, AD DC, NTLMv2, and Kerberos-in-CredSSP) live tests.

use crate::common::*;

use winrm_rs::{
    AuthMethod, EncryptionMode, SecretString, WinrmClient, WinrmConfig, WinrmCredentials,
    WinrmError,
};

/// Same over CredSSP (HTTPS).
#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn silent_command_completes_over_credssp() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP silent_command_completes_over_credssp: no TLS cipher suite shared \
             with Server 2012 R2 (see credssp_run_command_whoami)"
        );
        return;
    }
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let config = WinrmConfig {
        auth_method: AuthMethod::CredSsp,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(https_test_port()),
        operation_timeout_secs: SILENT_OP_SECS,
        ..Default::default()
    };
    let client = WinrmClient::builder(config)
        .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
        .unwrap();
    assert_silent_command_completes(&client, &host).await;
}

#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn credssp_run_command_whoami() {
    // Full MS-CSSP handshake against a live host. 2012 R2 is skipped below:
    // it has no cipher suite rustls will take, so the HTTPS leg never gets
    // this far. Passes against Server 2025 since the SPNEGO mechListMIC RC4
    // reset fix; before it the server answered the pubKeyAuth TSRequest with
    // a bare 401. `CREDSSP_DUMP=1` dumps every intermediate value if it
    // regresses; it needs a debug build with `--features credssp` and `RUSTFLAGS="--cfg winrm_internal_debug"`.
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP credssp_run_command_whoami: Server 2012 R2 SCHANNEL pairs GCM only with static-RSA \
             key exchange (TLS_RSA_WITH_AES_128_GCM_SHA256); with ECDHE it offers \
             CBC suites only, and an ECDHE+GCM suite needs an ECDSA certificate \
             that 2012 R2 cannot mint. rustls supports neither static RSA nor CBC, \
             so there is no shared cipher suite and the handshake ends in EOF. \
             HTTPS against a default 2012 R2 listener is out of reach for this \
             crate — HTTP with NTLM message encryption is the supported path."
        );
        return;
    }
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = https_test_port();

    let config = WinrmConfig {
        auth_method: AuthMethod::CredSsp,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(port),
        ..Default::default()
    };
    let client = WinrmClient::builder(config)
        .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
        .unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("credssp whoami");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.trim().is_empty());
}

/// `whoami` over CredSSP with `proxy_url` as `WinrmConfig::proxy`, on the
/// bench HTTPS listener with its certificate pinned. `None` when the host is
/// Server 2012 R2 (see `credssp_run_command_whoami`).
#[cfg(feature = "credssp")]
async fn credssp_whoami_through(test: &str, proxy_url: String) -> Option<()> {
    if is_server_2012_r2().await {
        eprintln!("SKIP {test}: no TLS cipher suite shared with Server 2012 R2");
        return None;
    }
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let config = WinrmConfig {
        auth_method: AuthMethod::CredSsp,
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
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("credssp whoami through the proxy");
    assert_eq!(output.exit_code, 0);
    assert!(!String::from_utf8_lossy(&output.stdout).trim().is_empty());
    Some(())
}

/// CredSSP through an HTTP `CONNECT` proxy: each CredSSP connection is one
/// tunnel.
#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn credssp_through_http_proxy() {
    let proxy = TestProxy::http().await;
    let url = format!("http://{}", proxy.addr);
    if credssp_whoami_through("credssp_through_http_proxy", url)
        .await
        .is_none()
    {
        return;
    }
    assert!(
        proxy.connections() > 0,
        "the request did not go through the proxy"
    );
    assert_eq!(
        proxy.connect_requests(),
        proxy.connections(),
        "every CredSSP connection is one CONNECT tunnel"
    );
}

/// CredSSP through a SOCKS5 proxy.
#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn credssp_through_socks5_proxy() {
    let proxy = TestProxy::socks5().await;
    let url = format!("socks5://{}", proxy.addr);
    if credssp_whoami_through("credssp_through_socks5_proxy", url)
        .await
        .is_none()
    {
        return;
    }
    assert!(
        proxy.connections() > 0,
        "the request did not go through the proxy"
    );
}

/// A response body of several hundred kilobytes, read over CredSSP strictly
/// by its `Content-Length` (identity coding, no chunked framing).
#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn credssp_reads_a_large_framed_response() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP credssp_reads_a_large_framed_response: no TLS cipher suite shared \
             with Server 2012 R2 (see credssp_run_command_whoami)"
        );
        return;
    }
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let config = WinrmConfig {
        auth_method: AuthMethod::CredSsp,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(https_test_port()),
        ..Default::default()
    };
    let client = WinrmClient::builder(config)
        .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
        .unwrap();
    let output = client
        .run_powershell(&host, "'x' * 300000")
        .await
        .expect("credssp large output");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stdout = stdout.trim();
    assert_eq!(stdout.len(), 300_000);
    assert!(stdout.bytes().all(|b| b == b'x'));
}

#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn before_send_refusal_leaves_a_credssp_session_usable() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP before_send_refusal_leaves_a_credssp_session_usable: HTTPS against a default Server 2012 R2 listener has no shared cipher suite with rustls"
        );
        return;
    }
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let gate = Gate::open();
    let hook = std::sync::Arc::clone(&gate);
    let client = WinrmClient::builder(WinrmConfig {
        auth_method: AuthMethod::CredSsp,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(https_test_port()),
        ..Default::default()
    })
    .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
    .credentials(WinrmCredentials::new(user, pass, ""))
    .before_send(move || hook.check())
    .build()
    .expect("build the gated CredSSP client");
    assert_refusal_leaves_session_usable(&client, &host, &gate).await;
}

// === Lot 4: AD CredSSP (NTLM & Kerberos-in-CredSSP), Negotiate, WQL multi-page, transfer timeout/cancel ===

/// Read DC NTLM credentials from `vm-connect-dc.sh` env vars without requiring
/// the `kerberos` feature.
#[cfg(feature = "credssp")]
fn dc_ad_credentials() -> (String, u16, u16, WinrmCredentials, String) {
    const HINT: &str =
        "eval \"$(tests/scripts/vm-connect-dc.sh)\" and export WINRM_TEST_KRB_HTTPS_CERT_SHA256";
    let host = std::env::var("WINRM_TEST_KRB_HOST").expect(HINT);
    let http_port: u16 = std::env::var("WINRM_TEST_KRB_PORT")
        .expect(HINT)
        .parse()
        .expect("WINRM_TEST_KRB_PORT must be a port number");
    let https_port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
        .expect(HINT)
        .parse()
        .expect("WINRM_TEST_KRB_HTTPS_PORT must be a port number");
    let principal = std::env::var("WINRM_TEST_KRB_USER").expect(HINT);
    let pass = std::env::var("WINRM_TEST_KRB_PASS").expect(HINT);
    let pin = std::env::var("WINRM_TEST_KRB_HTTPS_CERT_SHA256").expect(HINT);
    let (account, realm) = principal
        .split_once('@')
        .expect("WINRM_TEST_KRB_USER must be a principal such as vagrant@WINRM.TEST");
    let domain = realm.split('.').next().unwrap_or(realm);
    (
        host,
        http_port,
        https_port,
        WinrmCredentials::new(account, pass, domain),
        pin,
    )
}

#[cfg(feature = "credssp")]
async fn dc_credssp_setting(
    client: &WinrmClient,
    host: &str,
    set: Option<bool>,
) -> Result<bool, WinrmError> {
    let script = match set {
        Some(v) => format!(
            "Set-Item WSMan:\\localhost\\Service\\Auth\\CredSSP ${v}; \
             (Get-Item WSMan:\\localhost\\Service\\Auth\\CredSSP).Value"
        ),
        None => "(Get-Item WSMan:\\localhost\\Service\\Auth\\CredSSP).Value".to_string(),
    };
    let out = client.run_powershell(host, &script).await?;
    let text = String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase();
    match text.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(WinrmError::Protocol(format!(
            "unexpected CredSSP setting {other:?}, stderr {:?}",
            String::from_utf8_lossy(&out.stderr)
        ))),
    }
}

/// Enable `WSMan:\localhost\Service\Auth\CredSSP` on the DC for `body`, then
/// restore its previous value even if `body` panics.
#[cfg(feature = "credssp")]
async fn with_dc_credssp_enabled<F, Fut>(body: F)
where
    F: FnOnce(String, u16, WinrmCredentials, String) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (host, http_port, https_port, creds, pin) = dc_ad_credentials();
    let admin = WinrmClient::new(
        WinrmConfig {
            auth_method: AuthMethod::Ntlm,
            encryption: EncryptionMode::Always,
            port: Some(http_port),
            ..WinrmConfig::http()
        },
        creds.clone(),
    )
    .expect("build DC NTLM admin client");

    let initial = dc_credssp_setting(&admin, &host, None)
        .await
        .expect("read DC CredSSP state");
    if !initial {
        assert!(
            dc_credssp_setting(&admin, &host, Some(true))
                .await
                .expect("enable DC CredSSP"),
            "DC CredSSP failed to enable"
        );
    }

    let outcome = tokio::spawn(body(host.clone(), https_port, creds, pin)).await;

    if !initial {
        let restored = dc_credssp_setting(&admin, &host, Some(false)).await;
        assert!(
            matches!(restored, Ok(false)),
            "RESTORE FAILED: restore WSMan:\\localhost\\Service\\Auth\\CredSSP to false by hand: {restored:?}"
        );
    }

    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// Live CredSSP against the Active Directory DC account (`WINRM\vagrant`).
///
/// With `--features credssp` alone this validates NTLMv2 inside CredSSP for an
/// AD domain account; with `--features credssp,kerberos` and a `kinit` TGT it
/// negotiates Kerberos inside CredSSP (SPNEGO) and delegates `WINRM\vagrant`.
#[cfg(feature = "credssp")]
#[tokio::test]
#[ignore = "needs the domain controller bench: see tests/vagrant/dc/README.md"]
async fn dc_credssp_ad_whoami() {
    #[cfg(feature = "kerberos")]
    let (captured, sub) = {
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        let buf = Buf::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        (buf.0, sub)
    };

    with_dc_credssp_enabled(move |host, https_port, creds, pin| {
        let fut = async move {
            let config = WinrmConfig {
                auth_method: AuthMethod::CredSsp,
                use_tls: true,
                accept_invalid_certs: false,
                port: Some(https_port),
                ..Default::default()
            };
            let client = WinrmClient::builder(config)
                .pin_server_certificate_sha256(&pin)
                .credentials(creds)
                .build()
                .expect("build DC CredSSP client");
            let output = client
                .run_command(&host, "whoami", &[])
                .await
                .expect("DC CredSSP whoami");
            assert_eq!(output.exit_code, 0);
            let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
            assert!(
                stdout.contains("winrm\\vagrant"),
                "expected winrm\\vagrant, got: {stdout:?}"
            );
        };
        #[cfg(feature = "kerberos")]
        {
            tracing::instrument::WithSubscriber::with_subscriber(fut, sub)
        }
        #[cfg(not(feature = "kerberos"))]
        fut
    })
    .await;

    #[cfg(feature = "kerberos")]
    {
        let logs = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
        assert!(
            logs.contains("CredSSP: using Kerberos inside SPNEGO"),
            "expected Kerberos-inside-CredSSP to negotiate Kerberos, logs:\n{logs}"
        );
        assert!(
            !logs.contains("CredSSP: Kerberos ticket unavailable"),
            "unexpected NTLM fallback in Kerberos-inside-CredSSP test, logs:\n{logs}"
        );
    }
}

/// With both `credssp` and `kerberos` enabled and a TGT for `WINRM.TEST`,
/// targeting `127.0.0.1` (no `HTTP/127.0.0.1` SPN in the KDC) cleanly falls
/// back to NTLMv2 inside CredSSP against the AD account `WINRM\vagrant`.
#[cfg(all(feature = "credssp", feature = "kerberos"))]
#[tokio::test]
#[ignore = "needs the domain controller bench: see tests/vagrant/dc/README.md"]
async fn dc_credssp_ntlm_fallback_ad_whoami() {
    with_dc_credssp_enabled(|_host, https_port, creds, pin| async move {
        let config = WinrmConfig {
            auth_method: AuthMethod::CredSsp,
            use_tls: true,
            accept_invalid_certs: false,
            port: Some(https_port),
            ..Default::default()
        };
        let client = WinrmClient::builder(config)
            .pin_server_certificate_sha256(&pin)
            .credentials(creds)
            .build()
            .expect("build DC CredSSP fallback client");
        let output = client
            .run_command("127.0.0.1", "whoami", &[])
            .await
            .expect("DC CredSSP NTLM fallback whoami");
        assert_eq!(output.exit_code, 0);
        let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
        assert!(
            stdout.contains("winrm\\vagrant"),
            "expected winrm\\vagrant, got: {stdout:?}"
        );
    })
    .await;
}
