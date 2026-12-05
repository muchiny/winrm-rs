//! WQL / WMI enumeration and custom-namespace pagination live tests.

use crate::common::*;

use winrm_rs::{AuthMethod, WinrmClient, WinrmConfig, WinrmCredentials};

// === WQL/WMI queries ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn wql_query_win32_operatingsystem() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let result = client
        .run_wql(
            &host,
            "SELECT Caption,Version FROM Win32_OperatingSystem",
            None,
        )
        .await
        .expect("WQL query");
    assert!(
        result.contains("Caption") || result.contains("Windows"),
        "expected OS info in WQL result, got: {result}"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn wql_query_win32_service() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let result = client
        .run_wql(
            &host,
            "SELECT Name,State FROM Win32_Service WHERE Name='WinRM'",
            None,
        )
        .await
        .expect("WQL service query");
    assert!(
        result.contains("WinRM") || result.contains("winrm"),
        "expected WinRM service in result, got: {result}"
    );
}

/// Many small pages: the enumeration is followed to its end.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_wql_pages_to_the_end_with_a_small_envelope() {
    let (client, host) = test_client_with(|c| c.max_envelope_size = 8192)
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let xml = client
        .run_wql(&host, "SELECT * FROM Win32_Service", None)
        .await
        .unwrap();
    let count = client
        .run_powershell(
            &host,
            "(Get-CimInstance Win32_Service | Measure-Object).Count",
        )
        .await
        .unwrap();
    let expected: usize = String::from_utf8_lossy(&count.stdout)
        .trim()
        .parse()
        .unwrap();
    // One `Name` key per instance. Counting `<p:Win32_Service ...>` start
    // tags missed subclass instances: `SELECT * FROM Win32_Service` also
    // returns TermService as a `<p:Win32_TerminalService ...>`.
    assert_eq!(xml.matches("<p:Name>").count(), expected);
}

// === WQL with custom namespace ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn wql_query_custom_namespace() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let result = client
        .run_wql(
            &host,
            "SELECT Name FROM MSFT_NetAdapter",
            Some("root/StandardCimv2"),
        )
        .await
        .expect("WQL custom namespace query");
    assert!(
        !result.is_empty(),
        "expected non-empty result from MSFT_NetAdapter"
    );
}

// === WQL with invalid namespace ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn wql_query_invalid_namespace() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let result = client
        .run_wql(
            &host,
            "SELECT * FROM Win32_OperatingSystem",
            Some("root/nonexistent"),
        )
        .await;
    assert!(
        result.is_err(),
        "query against invalid namespace should fail"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn poll_pacing_bench_wql_pages() {
    init_debug_log();
    let Some((client, host)) = test_client_with(|c| {
        c.operation_timeout_secs = 60;
        c.max_envelope_size = 8192;
    }) else {
        eprintln!("SKIP poll_pacing_bench_wql_pages: set WINRM_TEST_HOST and WINRM_TEST_PASS");
        return;
    };
    let items = client
        .run_wql(&host, "SELECT * FROM Win32_Process", None)
        .await
        .expect("run wql");
    // Each item ends with a closing `...:Win32_Process>` tag.
    assert!(
        items.matches(":Win32_Process>").count() > 1,
        "expected more than one item"
    );
}

/// Live multi-page WQL enumeration on a custom CIM namespace
/// (`root/StandardCimv2`) with a small `max_envelope_size` (8192) to force
/// multiple `wsen:Pull` round-trips against `MSFT_NetRoute`.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn wql_multipage_custom_namespace() {
    let host = std::env::var("WINRM_TEST_HOST")
        .or_else(|_| std::env::var("WINRM_TEST_KRB_HOST"))
        .expect("set WINRM_TEST_HOST or WINRM_TEST_KRB_HOST");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .or_else(|_| std::env::var("WINRM_TEST_KRB_PORT"))
        .expect("set WINRM_TEST_PORT or WINRM_TEST_KRB_PORT")
        .parse()
        .expect("port number");
    let (user, pass, domain) = if let Ok(pass) = std::env::var("WINRM_TEST_PASS") {
        (
            std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into()),
            pass,
            String::new(),
        )
    } else {
        let principal = std::env::var("WINRM_TEST_KRB_USER").expect("WINRM_TEST_KRB_USER");
        let pass = std::env::var("WINRM_TEST_KRB_PASS").expect("WINRM_TEST_KRB_PASS");
        let (acc, realm) = principal.split_once('@').expect("principal");
        (
            acc.to_string(),
            pass,
            realm.split('.').next().unwrap_or(realm).to_string(),
        )
    };

    let enumerates = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let e_cnt = std::sync::Arc::clone(&enumerates);
    let p_cnt = std::sync::Arc::clone(&pulls);

    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        port: Some(port),
        max_envelope_size: 8192,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::builder(config)
        .credentials(WinrmCredentials::new(user, pass, domain))
        .before_send_with(move |req| {
            match req.kind() {
                winrm_rs::RequestKind::Enumerate => {
                    e_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                winrm_rs::RequestKind::Pull => {
                    p_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                _ => {}
            }
            true
        })
        .build()
        .expect("build WQL client");

    let routes = client
        .run_wql(
            &host,
            "SELECT * FROM MSFT_NetRoute",
            Some("root/StandardCimv2"),
        )
        .await
        .expect("multi-page WQL on root/StandardCimv2");
    let e = enumerates.load(std::sync::atomic::Ordering::SeqCst);
    let p = pulls.load(std::sync::atomic::Ordering::SeqCst);
    eprintln!(
        "MSFT_NetRoute (root/StandardCimv2): {} bytes, {e} Enumerate, {p} Pull",
        routes.len()
    );
    assert!(!routes.is_empty(), "expected routes from MSFT_NetRoute");
    assert_eq!(e, 1, "expected 1 Enumerate");
    assert!(
        p >= 2,
        "expected >= 2 Pull round-trips with 8192-byte envelope, got {p}"
    );
    let count = client
        .run_powershell(
            &host,
            "(Get-CimInstance -Namespace root/StandardCimv2 MSFT_NetRoute | Measure-Object).Count",
        )
        .await
        .expect("count MSFT_NetRoute instances");
    let expected: usize = String::from_utf8_lossy(&count.stdout)
        .trim()
        .parse()
        .expect("route count");
    assert_eq!(routes.matches("<p:DestinationPrefix>").count(), expected);
}
