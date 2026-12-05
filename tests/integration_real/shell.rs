//! Persistent shell lifecycle, reuse, streaming, PSRP, and concurrency live tests.

use crate::common::*;
use std::time::{Duration, Instant};

use winrm_rs::{
    AuthMethod, CancellationToken, EncryptionMode, StreamEvent, WinrmClient, WinrmConfig,
    WinrmCredentials, WinrmError,
};

// --- Shell lifecycle ---

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn create_and_delete_shell() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell_id = client.create_shell(&host).await.expect("create shell");
    assert!(!shell_id.is_empty(), "shell_id must not be empty");
    client
        .delete_shell(&host, &shell_id)
        .await
        .expect("delete shell");
}

// --- Shell reuse ---

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_reuse_multiple_commands() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    let out1 = shell
        .run_command("cmd.exe", &["/c", "echo", "first"])
        .await
        .expect("first command");
    assert_eq!(out1.exit_code, 0);
    assert!(String::from_utf8_lossy(&out1.stdout).contains("first"));

    let out2 = shell
        .run_command("cmd.exe", &["/c", "echo", "second"])
        .await
        .expect("second command");
    assert_eq!(out2.exit_code, 0);
    assert!(String::from_utf8_lossy(&out2.stdout).contains("second"));

    let out3 = shell
        .run_powershell("1 + 1")
        .await
        .expect("powershell in shell");
    assert_eq!(out3.exit_code, 0);
    assert!(String::from_utf8_lossy(&out3.stdout).contains('2'));

    shell.close().await.expect("close shell");
}

// --- Streaming ---

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_start_command_and_receive() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    let cmd_id = shell
        .start_command("cmd.exe", &["/c", "echo", "streaming-test"])
        .await
        .expect("start command");
    assert!(!cmd_id.is_empty());

    let mut stdout = Vec::new();
    let mut done = false;
    for _ in 0..10 {
        let chunk = shell.receive_next(&cmd_id).await.expect("receive chunk");
        stdout.extend_from_slice(&chunk.stdout);
        if chunk.done {
            done = true;
            break;
        }
    }

    assert!(done, "command should complete within 10 polls");
    assert!(String::from_utf8_lossy(&stdout).contains("streaming-test"));

    shell.close().await.expect("close shell");
}

// --- Facts gathering (ferrum-style) ---

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn gather_host_facts_json() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r"
$facts = @{
    hostname    = $env:COMPUTERNAME
    ps_version  = $PSVersionTable.PSVersion.ToString()
    ps_edition  = $PSVersionTable.PSEdition
    os_language = (Get-Culture).LCID
    ui_culture  = (Get-UICulture).Name
    is_64bit    = [Environment]::Is64BitOperatingSystem
    os_version  = [Environment]::OSVersion.Version.ToString()
}
$facts | ConvertTo-Json -Compress
";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("gather facts");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid facts JSON");
    assert!(json["hostname"].is_string());
    assert!(json["ps_version"].is_string());
    assert!(json["os_language"].is_number());
}

/// `Shell::run_command` terminates the remote command when it gives up, on
/// its deadline (`2 * operation_timeout_secs`) and on `max_output_bytes`, and
/// the shell stays usable.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_run_command_terminates_on_cap_and_deadline() {
    let (observer, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // Deadline: operation_timeout_secs = 5 gives Timeout(10).
    let (client, _) = test_client_with(|c| c.operation_timeout_secs = 5)
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");
    let err = shell
        .run_command(
            "powershell.exe",
            &[
                "-NoProfile",
                "-Command",
                "Start-Sleep 60; Write-Output late",
            ],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Timeout(10)), "got {err:?}");
    let left = wait_until_no_process_matches(&observer, &host, "%Start-Sleep 60%").await;

    // Shell reuse after the terminate.
    let again = shell.run_command("cmd", &["/c", "echo again"]).await;
    shell.close().await.expect("close shell");
    assert_eq!(left, "0", "the timed-out command is still running");
    let again = again.expect("the shell must stay usable after a terminate");
    assert!(String::from_utf8_lossy(&again.stdout).contains("again"));

    // Cap: max_output_bytes = 1 MiB.
    let (capped, _) = test_client_with(|c| c.max_output_bytes = Some(1 << 20))
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = capped.open_shell(&host).await.expect("open shell");
    let err = shell
        .run_command(
            "powershell.exe",
            &[
                "-NoProfile",
                "-Command",
                "foreach ($i in 1..1000000) { 'x' * 100 }",
            ],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::OutputLimit { .. }), "got {err:?}");
    let left = wait_until_no_process_matches(&observer, &host, "%1..1000000%").await;
    shell.close().await.expect("close shell");
    assert_eq!(left, "0", "the capped command is still running");
}

// === Working directory ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_with_working_directory() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        working_directory: Some("C:\\Windows".into()),
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "cmd.exe", &["/c", "cd"])
        .await
        .expect("run cd");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().eq_ignore_ascii_case("C:\\Windows"),
        "expected C:\\Windows, got: {stdout}"
    );
}

// === Environment variables ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_with_env_vars() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        env_vars: vec![("WINRM_RS_TEST_VAR".into(), "hello_from_rust".into())],
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "cmd.exe", &["/c", "echo", "%WINRM_RS_TEST_VAR%"])
        .await
        .expect("run echo env var");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hello_from_rust"),
        "expected env var value, got: {stdout}"
    );
}

// === Stdin piping ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_send_input_stdin() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    // Start a command that reads stdin
    let cmd_id = shell
        .start_command("cmd.exe", &["/c", "findstr", "hello"])
        .await
        .expect("start findstr");

    // Send input with end-of-stream
    shell
        .send_input(&cmd_id, b"hello world\r\n", true)
        .await
        .expect("send input");

    // Collect output
    let mut stdout = Vec::new();
    for _ in 0..10 {
        let chunk = shell.receive_next(&cmd_id).await.expect("receive");
        stdout.extend_from_slice(&chunk.stdout);
        if chunk.done {
            break;
        }
    }

    let output = String::from_utf8_lossy(&stdout);
    assert!(
        output.contains("hello"),
        "expected stdin echo, got: {output}"
    );

    shell.close().await.expect("close");
}

/// `Shell::run_command` ends in `WinrmError::Timeout(2 * operation_timeout_secs)`
/// once its total deadline is reached, within three operation timeouts.
///
/// The command stays silent far beyond that deadline. The server answers each
/// silent Receive with a `TimedOut` fault after `OP` seconds; the shell treats
/// those as empty polls and keeps waiting, so it is the 2 x `OP` deadline that
/// ends the call. `OP` is 15 s so that a quiet bench creates the shell and
/// starts the command inside that window.
///
/// A `Shell` is bound to the client that opened it, so the
/// shell creation and the Execute request that starts the command run under
/// the same short window as the Receive loop. On a busy bench either can
/// exceed it and fail with a `TimedOut` fault (seen as `Err(Soap(TimedOut))`
/// from `open_shell` after about 15 s, with 20 concurrent CPU-bound sessions
/// on the host), which says nothing about the deadline under test. Each such
/// failure is therefore retried on a fresh shell (up to `SETUP_TRIES` shell
/// creations and `RUN_TRIES` started commands), and the test fails with every
/// failure's text if none reaches the deadline.
/// Any run that does reach a verdict is judged exactly: `Ok`, a `Timeout` of
/// another length or an overlong elapsed time fail at once, never retried. A
/// regression that surfaces the Receive `TimedOut` fault again fails every
/// attempt, so it still turns the test red.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_run_command_times_out() {
    const OP: u64 = 15;
    const SETUP_TRIES: usize = 6;
    const RUN_TRIES: usize = 3;
    let (client, host) = test_client_with(|c| c.operation_timeout_secs = OP)
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let mut failures = Vec::new();
    let (mut setups, mut runs) = (0, 0);
    while setups < SETUP_TRIES && runs < RUN_TRIES {
        let shell = match client.open_shell(&host).await {
            Ok(shell) => shell,
            Err(e) => {
                setups += 1;
                eprintln!("open_shell failed (setup {setups}/{SETUP_TRIES}): {e}");
                failures.push(format!("open_shell failed (setup {setups}): {e}"));
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        let start = Instant::now();
        let result = shell
            .run_command("powershell.exe", &["-Command", "Start-Sleep 600"])
            .await;
        let elapsed = start.elapsed();

        // Close regardless of the outcome, so a failing run leaves no shell behind.
        let _ = shell.close().await;

        match &result {
            Err(WinrmError::Timeout(secs)) if *secs == 2 * OP => {
                assert!(
                    elapsed < Duration::from_secs(3 * OP),
                    "timeout took {elapsed:?}"
                );
                return;
            }
            // Execute (or a Receive) failed on the wire: not a verdict on the
            // deadline, try again on a fresh shell.
            Err(e) if !matches!(e, WinrmError::Timeout(_)) => {
                runs += 1;
                eprintln!("run_command failed (run {runs}/{RUN_TRIES}): {e} after {elapsed:?}");
                failures.push(format!(
                    "run_command failed (run {runs}) after {elapsed:?}: {e:?}"
                ));
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            _ => panic!(
                "expected Err(Timeout({})), got {result:?} after {elapsed:?}",
                2 * OP
            ),
        }
    }
    panic!(
        "the 2 x {OP} s deadline was never reached:\n{}",
        failures.join("\n")
    );
}

/// Concurrent shells over Basic: the reference timings for
/// `ntlm_sealed_concurrent_shells`.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn concurrent_shells_timings_basic() {
    // Default operation timeout: the 10 s command ends its Receive anyway, and
    // shell creation must not race a short window on a busy bench.
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    concurrent_shells_timings(&client, &host).await;
}

// === Idle timeout ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_with_idle_timeout_works() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        idle_timeout_secs: Some(300),
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("run with idle timeout");
    assert_eq!(output.exit_code, 0);
}

// === Disconnect / Reconnect ===
// NOTE: The WinRS cmd shell plugin does NOT support disconnect/reconnect —
// only PSRP (PowerShell Remoting) shells do.  This test verifies the error
// is surfaced correctly when attempting disconnect on a cmd shell.

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_disconnect_returns_error_on_cmd_shell() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    let out = shell
        .run_command("cmd.exe", &["/c", "echo", "before-disconnect"])
        .await
        .expect("command before disconnect");
    assert_eq!(out.exit_code, 0);

    // CMD shells don't support disconnect — expect a SOAP fault
    let result = shell.disconnect().await;
    assert!(
        result.is_err(),
        "disconnect on CMD shell should return an error"
    );
}

/// The opening messages of a PowerShell remoting session, as the
/// `creationXml` of its shell: `SESSION_CAPABILITY` then `INIT_RUNSPACEPOOL`
/// (MS-PSRP 2.2.2.1 and 2.2.2.2), each in one fragment (2.2.4). The crate
/// does not speak that protocol: this is the least a server asks to open a
/// shell of the kind it lets disconnect.
fn psrp_creation_xml() -> String {
    use base64::Engine as _;

    const SESSION_CAPABILITY: &str = concat!(
        r#"<Obj RefId="0"><MS>"#,
        r#"<Version N="protocolversion">2.3</Version>"#,
        r#"<Version N="PSVersion">2.0</Version>"#,
        r#"<Version N="SerializationVersion">1.1.0.1</Version>"#,
        "</MS></Obj>",
    );
    const INIT_RUNSPACEPOOL: &str = concat!(
        r#"<Obj RefId="0"><MS>"#,
        r#"<I32 N="MinRunspaces">1</I32><I32 N="MaxRunspaces">1</I32>"#,
        r#"<Obj N="PSThreadOptions" RefId="1"><TN RefId="0">"#,
        "<T>System.Management.Automation.Runspaces.PSThreadOptions</T>",
        "<T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN>",
        "<ToString>Default</ToString><I32>0</I32></Obj>",
        r#"<Obj N="ApartmentState" RefId="2"><TN RefId="1">"#,
        "<T>System.Threading.ApartmentState</T>",
        "<T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN>",
        "<ToString>Unknown</ToString><I32>2</I32></Obj>",
        r#"<Obj N="ApplicationArguments" RefId="3"><TN RefId="2">"#,
        "<T>System.Management.Automation.PSPrimitiveDictionary</T>",
        "<T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT /></Obj>",
        r#"<Obj N="HostInfo" RefId="4"><MS>"#,
        r#"<B N="_isHostNull">true</B><B N="_isHostUINull">true</B>"#,
        r#"<B N="_isHostRawUINull">true</B><B N="_useRunspaceHost">true</B>"#,
        "</MS></Obj></MS></Obj>",
    );

    let runspace_pool = uuid::Uuid::new_v4();
    let mut fragments = Vec::new();
    for (object_id, message_type, data) in [
        (1_u64, 0x0001_0002_u32, SESSION_CAPABILITY),
        (2, 0x0001_0004, INIT_RUNSPACEPOOL),
    ] {
        let mut message = Vec::new();
        message.extend_from_slice(&2_u32.to_le_bytes()); // to the server
        message.extend_from_slice(&message_type.to_le_bytes());
        message.extend_from_slice(&runspace_pool.to_bytes_le());
        message.extend_from_slice(&[0; 16]); // of no pipeline
        message.extend_from_slice(data.as_bytes());

        fragments.extend_from_slice(&object_id.to_be_bytes());
        fragments.extend_from_slice(&0_u64.to_be_bytes()); // its first fragment
        fragments.push(0b11); // which is also its last
        fragments.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
        fragments.extend_from_slice(&message);
    }
    base64::engine::general_purpose::STANDARD.encode(fragments)
}

/// A PowerShell remoting shell is the kind Windows lets disconnect. The
/// answers of a Disconnect and of a Reconnect hold nothing the client reads:
/// a real server shows here that they are answers all the same, which no
/// other test of this suite does (a cmd shell refuses the Disconnect).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn psrp_shell_disconnects_and_reconnects() {
    use winrm_rs::RESOURCE_URI_PSRP;

    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client
        .open_psrp_shell(&host, &psrp_creation_xml(), RESOURCE_URI_PSRP)
        .await
        .expect("open a PowerShell remoting shell");

    // The server answers the opening messages on the shell itself.
    let shell_id = shell.shell_id().to_owned();
    let opening = shell
        .receive_next(&shell_id)
        .await
        .expect("receive the server's opening messages");
    assert!(
        !opening.stdout.is_empty(),
        "no opening message from the server"
    );

    let disconnected = shell.disconnect().await.expect("disconnect");
    assert_eq!(disconnected, shell_id);

    let shell = client
        .reconnect_shell(&host, &disconnected, RESOURCE_URI_PSRP)
        .await
        .expect("reconnect");
    // The shell is the one that was left: the server still knows it.
    shell.close().await.expect("close the reconnected shell");
}

// === Signal Ctrl+C ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_signal_ctrl_c() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    let cmd_id = shell
        .start_command("ping", &["-n", "60", "127.0.0.1"])
        .await
        .expect("start long ping");

    // Receive at least one chunk to confirm the command started
    let first = shell.receive_next(&cmd_id).await.expect("first receive");
    assert!(!first.done, "command should not be done yet");

    // Send Ctrl+C
    shell.signal_ctrl_c(&cmd_id).await.expect("signal ctrl+c");

    // Poll until done (with a timeout so we don't hang forever)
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
}

// === Concurrent shells ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn concurrent_shells() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let shell1 = client.open_shell(&host).await.expect("open shell 1");
    let shell2 = client.open_shell(&host).await.expect("open shell 2");

    assert_ne!(
        shell1.shell_id(),
        shell2.shell_id(),
        "concurrent shells must have different IDs"
    );

    let (out1, out2) = tokio::join!(
        shell1.run_command("cmd.exe", &["/c", "echo", "from-shell-1"]),
        shell2.run_command("cmd.exe", &["/c", "echo", "from-shell-2"]),
    );

    let out1 = out1.expect("shell1 command");
    let out2 = out2.expect("shell2 command");

    assert_eq!(out1.exit_code, 0);
    assert_eq!(out2.exit_code, 0);
    assert!(String::from_utf8_lossy(&out1.stdout).contains("from-shell-1"));
    assert!(String::from_utf8_lossy(&out2.stdout).contains("from-shell-2"));

    shell1.close().await.expect("close shell 1");
    shell2.close().await.expect("close shell 2");
}

// === PowerShell with cancellation (Shell-level) ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_run_powershell_with_cancel() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    let cancel = CancellationToken::new();
    let cancel2 = cancel.clone();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        cancel2.cancel();
    });

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        shell.run_powershell_with_cancel("Start-Sleep -Seconds 30", cancel),
    )
    .await;

    assert!(result.is_ok(), "should complete within 10s timeout");
    let inner = result.unwrap();
    assert!(inner.is_err(), "should have been cancelled");
    let err = format!("{}", inner.unwrap_err());
    assert!(
        err.contains("cancelled"),
        "expected Cancelled error, got: {err}"
    );

    shell.close().await.expect("close shell");
}

// === Small max envelope size ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn small_max_envelope_size() {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        max_envelope_size: 8192,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_powershell(&host, "Get-Process | Select-Object -First 5 | Format-Table")
        .await
        .expect("run with small envelope");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.trim().is_empty(), "expected process output");
}

// === Lot 2: CommandStream & Shell parity ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn shell_stream_and_parity_live() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");

    // 1. Stream incremental stdout from cmd.exe.
    let mut cmd_stream = shell
        .stream_command(
            "cmd",
            &[
                "/c",
                "echo first && ping -n 2 127.0.0.1 >nul && echo second",
            ],
        )
        .await
        .expect("stream_command");
    let mut cmd_out = String::new();
    let mut cmd_exit = None;
    while let Some(ev) = cmd_stream.next().await.expect("cmd stream next") {
        match ev {
            StreamEvent::Stdout(t) => cmd_out.push_str(&t),
            StreamEvent::Exited(code) => cmd_exit = code,
            _ => {}
        }
    }
    assert_eq!(cmd_stream.next().await.unwrap(), None);
    assert_eq!(cmd_exit, Some(0));
    assert!(
        cmd_out.contains("first") && cmd_out.contains("second"),
        "{cmd_out:?}"
    );

    // 2. Stream PowerShell (> 15 KiB Unicode + Write-Error CLIXML + non-zero exit).
    let padding = "# ".to_string() + &"s".repeat(16_000);
    let ps_script = format!(
        "{padding}\r\n\
         Write-Output 'STREAM:caf\u{00e9}-\u{20ac}-\u{65e5}\u{672c}\u{8a9e}'\r\n\
         Write-Error 'stream-clixml-err'\r\n\
         exit 9"
    );
    let mut ps_stream = shell
        .stream_powershell(&ps_script)
        .await
        .expect("stream_powershell");
    let mut ps_out = String::new();
    let mut ps_err = String::new();
    let mut ps_exit = None;
    while let Some(ev) = ps_stream.next().await.expect("ps stream next") {
        match ev {
            StreamEvent::Stdout(t) => ps_out.push_str(&t),
            StreamEvent::Stderr(t) => ps_err.push_str(&t),
            StreamEvent::Exited(code) => ps_exit = code,
            _ => {}
        }
    }
    assert_eq!(ps_exit, Some(9));
    assert!(
        ps_out.contains("STREAM:caf\u{00e9}-\u{20ac}-\u{65e5}\u{672c}\u{8a9e}"),
        "{ps_out:?}"
    );
    assert!(ps_err.contains("stream-clixml-err"), "{ps_err:?}");
    assert!(
        !ps_err.contains("#< CLIXML"),
        "raw CLIXML leaked: {ps_err:?}"
    );

    // 3. CommandStream::with_timeout terminates a sleeping command cleanly.
    let mut timed = shell
        .stream_powershell("Start-Sleep -Seconds 60")
        .await
        .expect("start sleep stream")
        .with_timeout(Duration::from_secs(2));
    let timeout_err = loop {
        match timed.next().await {
            Ok(Some(_)) => {}
            Ok(None) => panic!("expected Timeout(2), stream ended cleanly"),
            Err(err) => break err,
        }
    };
    assert!(
        matches!(timeout_err, WinrmError::Timeout(2)),
        "expected Timeout(2), got {timeout_err:?}"
    );

    // 4. Shell::run_command_with_timeout & Shell::run_powershell_with_timeout.
    let quick = shell
        .run_command_with_timeout("cmd", &["/c", "echo parity-ok"], Duration::from_secs(15))
        .await
        .expect("shell run_command_with_timeout");
    assert_eq!(quick.exit_code, 0);
    assert!(String::from_utf8_lossy(&quick.stdout).contains("parity-ok"));

    let ps_to = shell
        .run_powershell_with_timeout("Start-Sleep -Seconds 60", Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(ps_to, WinrmError::Timeout(2)), "got {ps_to:?}");

    // 5. Shell::run_command_with_cancel terminates and leaves the shell reusable.
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        trigger.cancel();
    });
    let cancelled = shell
        .run_command_with_cancel("ping", &["-n", "30", "127.0.0.1"], cancel)
        .await
        .unwrap_err();
    assert!(
        matches!(cancelled, WinrmError::Cancelled),
        "got {cancelled:?}"
    );

    // Verify shell is still completely healthy after timeout + cancel.
    let after = shell
        .run_powershell_with_timeout("Write-Output 'alive'", Duration::from_secs(15))
        .await
        .expect("shell still usable after timeout and cancel");
    assert_eq!(after.exit_code, 0);
    assert!(String::from_utf8_lossy(&after.stdout).contains("alive"));

    shell.close().await.expect("close shell");
}
