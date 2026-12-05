//! Core command, PowerShell, CLIXML, certificate, TLS, timeout, and probe live tests.

use crate::common::*;
use std::time::{Duration, Instant};

use winrm_rs::{
    AuthMethod, CancellationToken, EncryptionMode, SecretString, WinrmClient, WinrmConfig,
    WinrmCredentials, WinrmError,
};

// --- Command execution ---

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_command_whoami() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("run whoami");
    assert_eq!(output.exit_code, 0, "whoami should succeed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.trim().is_empty(), "whoami should return a username");
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_command_with_args() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_command(&host, "cmd.exe", &["/c", "echo", "hello-winrm-rs"])
        .await
        .expect("run echo");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hello-winrm-rs"),
        "expected 'hello-winrm-rs' in stdout, got: {stdout}"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_command_nonzero_exit() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_command(&host, "cmd.exe", &["/c", "exit", "42"])
        .await
        .expect("run exit 42");
    assert_eq!(output.exit_code, 42, "expected exit code 42");
}

/// Windows writes an exit code as an unsigned 32-bit number
/// (`<rsp:ExitCode>3221225477</rsp:ExitCode>`). One above `i32::MAX` is the
/// `i32` with the same bits, and not the `-1` of a command whose exit code
/// the server did not give.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_command_exit_code_above_i32_max() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    // 0xC0000005, the exit code of a process that ends on an access
    // violation, then one whose bits are not those of -1.
    for code in [-1_073_741_819_i32, -2] {
        let output = client
            .run_command(&host, "cmd.exe", &["/c", "exit", "/b", &code.to_string()])
            .await
            .expect("run exit");
        assert_eq!(output.exit_code, code);
        assert!(output.exit_code.cast_unsigned() > 0x7FFF_FFFF);
    }
}

/// The same through PowerShell, whose `exit` takes the signed number.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_exit_code_above_i32_max() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    for code in [-1_073_741_819_i32, -2] {
        let output = client
            .run_powershell(&host, &format!("exit {code}"))
            .await
            .expect("run exit");
        assert_eq!(output.exit_code, code);
    }
}

// --- PowerShell ---

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_version() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_powershell(&host, "$PSVersionTable.PSVersion.ToString()")
        .await
        .expect("run PSVersion");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains('.'),
        "expected version string, got: {stdout}"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_json_output() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_powershell(
            &host,
            "@{ hostname = $env:COMPUTERNAME; pid = $PID } | ConvertTo-Json -Compress",
        )
        .await
        .expect("run JSON");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON output");
    assert!(json["hostname"].is_string());
    assert!(json["pid"].is_number());
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_unicode() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP run_powershell_unicode: PowerShell 4.0 on Server 2012 R2 ignores \
             [Console]::OutputEncoding for an already-started -EncodedCommand \
             host, so non-ASCII comes back in the OEM code page. `chcp 65001` and \
             `$OutputEncoding` do not change it either. Move non-ASCII off a \
             2012 R2 host as base64 or via `Out-File -Encoding UTF8`."
        );
        return;
    }
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    // Force UTF-8 output encoding — default OEM codepage (437) mangles accented chars.
    // This is the recommended pattern for users who need Unicode output.
    let script =
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Write-Output 'héllo wörld café'";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("run unicode");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("héllo"),
        "expected unicode output, got: {stdout}"
    );
}

// === CLIXML stderr parsing ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn powershell_stderr_clixml_parsed() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_powershell(&host, "Write-Error 'test error message'")
        .await
        .expect("run Write-Error");
    // Write-Error produces exit code 0 but writes to stderr
    let stderr = String::from_utf8_lossy(&output.stderr);
    // CLIXML should be parsed into readable text
    assert!(
        stderr.contains("test error message"),
        "stderr should contain parsed error, got: {stderr}"
    );
    // Should NOT contain raw CLIXML tags
    assert!(
        !stderr.contains("#< CLIXML"),
        "stderr should not contain raw CLIXML header"
    );
}

/// `Write-Host` text reaches stdout. powershell.exe 5.0 and later also copy it
/// into the CLIXML stderr as an information record, which the decoder drops,
/// so the text must come out once, on stdout only. PowerShell 4.0 (Server
/// 2012 R2) has no information stream, so the raw-stderr half, which proves
/// the copy exists, only runs on newer hosts.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn write_host_reaches_stdout_once() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = "Write-Host 'host-marker'";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("run Write-Host");
    assert_eq!(output.exit_code, 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("host-marker"),
        "Write-Host text missing from stdout: {stdout:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("host-marker"),
        "Write-Host text duplicated into decoded stderr: {stderr:?}"
    );

    if is_server_2012_r2().await {
        eprintln!(
            "SKIP write_host_reaches_stdout_once (raw half): PowerShell 4.0 on \
             Server 2012 R2 has no information stream"
        );
        return;
    }
    let shell_id = client.create_shell(&host).await.expect("create shell");
    let encoded = winrm_rs::encode_powershell_command(script);
    let cmd_id = client
        .execute_command(
            &host,
            &shell_id,
            "powershell.exe",
            &["-EncodedCommand", &encoded],
        )
        .await
        .expect("execute Write-Host");
    let mut raw = Vec::new();
    loop {
        let poll = client
            .receive_output_raw(&host, &shell_id, &cmd_id)
            .await
            .expect("receive raw");
        raw.extend(poll.stderr);
        if poll.done {
            break;
        }
    }
    client.delete_shell(&host, &shell_id).await.ok();
    let raw = String::from_utf8_lossy(&raw);
    assert!(
        raw.contains("<Obj S=\"information\"") && raw.contains("host-marker"),
        "no information record carrying the Write-Host text in raw stderr, so \
         the decoded-stderr check above proves nothing: {raw:?}"
    );
}

/// Large stderr comes back as the `#< CLIXML` marker alone in one Receive
/// response, then the document cut mid-tag across the next ones (seen on
/// Server 2025 at ~300 KiB). Warnings and XML entities must survive too.
const LARGE_CLIXML_SCRIPT: &str = "Write-Warning 'careful now'; \
     1..400 | % { Write-Error ('bulk-' + ('x' * 200) + $_) }; \
     Write-Error 'tail 2>$null <done>'";

fn assert_large_clixml_decoded(stderr: &[u8]) {
    let stderr = String::from_utf8_lossy(stderr);
    assert!(
        stderr.starts_with("WARNING: careful now\r\n"),
        "warning record lost: {}",
        stderr.chars().take(200).collect::<String>()
    );
    // Each error also echoes the script line, which holds `'bulk-'` but
    // never `bulk-x`.
    assert_eq!(stderr.matches("bulk-x").count(), 400, "error records lost");
    // PowerShell wraps error text at the console width, so check the
    // entity-bearing pieces separately.
    assert!(
        stderr.contains("tail 2>$null") && stderr.contains("<done>"),
        "XML entities not decoded"
    );
    for raw in ["#< CLIXML", "<Objs", "<S S=", "_x000D_", "&gt;"] {
        assert!(!stderr.contains(raw), "raw CLIXML leaked: {raw}");
    }
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn powershell_large_clixml_stderr_reassembled() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let output = client
        .run_powershell(&host, LARGE_CLIXML_SCRIPT)
        .await
        .expect("run large stderr script");
    assert_large_clixml_decoded(&output.stderr);
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn streaming_large_clixml_stderr_reassembled() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");
    let encoded = winrm_rs::encode_powershell_command(LARGE_CLIXML_SCRIPT);
    let cmd_id = shell
        .start_command("powershell.exe", &["-EncodedCommand", &encoded])
        .await
        .expect("start command");
    let mut stderr = Vec::new();
    loop {
        let chunk = shell.receive_next(&cmd_id).await.expect("receive");
        stderr.extend(chunk.stderr);
        if chunk.done {
            break;
        }
    }
    shell.close().await.ok();
    assert_large_clixml_decoded(&stderr);
}

/// powershell.exe keeps one `<Objs>` document open until it exits, and
/// buffers its stderr: measured on Server 2025, a few errors stay in that
/// buffer until exit (only the `#< CLIXML` marker comes early), while a
/// burst past it (~6 KiB) is flushed at once. Records flushed early must
/// reach a `receive_next` caller right away, not when the document closes:
/// the burst is written ~10 s before the last error, so its first record must
/// arrive on a poll that is neither `done` nor already holding the last one.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn streaming_clixml_stderr_yields_records_before_exit() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell = client.open_shell(&host).await.expect("open shell");
    let encoded = winrm_rs::encode_powershell_command(
        "1..20 | % { Write-Error ('burst-' + ('x' * 100) + $_) }; \
         Start-Sleep -Seconds 10; Write-Error ('stream-' + 'last')",
    );
    let cmd_id = shell
        .start_command("powershell.exe", &["-EncodedCommand", &encoded])
        .await
        .expect("start command");
    let started = Instant::now();
    let mut stderr = Vec::new();
    let mut first_seen: Option<(Duration, bool, bool)> = None;
    loop {
        let chunk = shell.receive_next(&cmd_id).await.expect("receive");
        stderr.extend(chunk.stderr);
        let text = String::from_utf8_lossy(&stderr);
        // The error text echoes the script line, which holds `'burst-'` and
        // `'stream-'` but never `burst-x` or `stream-last`.
        if first_seen.is_none() && text.contains("burst-x") {
            first_seen = Some((started.elapsed(), chunk.done, text.contains("stream-last")));
        }
        if chunk.done {
            break;
        }
    }
    let total = started.elapsed();
    shell.close().await.ok();
    let text = String::from_utf8_lossy(&stderr);
    let (at, done, with_last) = first_seen.expect("burst never decoded");
    eprintln!("first record after {at:?}, command done after {total:?}");
    assert!(
        !done && !with_last,
        "first record only arrived with the command's end ({at:?} of {total:?})"
    );
    assert!(
        total.saturating_sub(at) >= Duration::from_secs(5),
        "first record arrived {at:?} into a {total:?} run: not ahead of the sleep"
    );
    assert_eq!(text.matches("burst-x").count(), 20, "records lost: {text}");
    assert!(text.contains("stream-last"), "last error lost: {text}");
    for raw in ["#< CLIXML", "<Objs", "<S S=", "_x000D_"] {
        assert!(!text.contains(raw), "raw CLIXML leaked: {raw}");
    }
}

// === Output cap ===

/// Hitting `max_output_bytes` aborts the call with `OutputLimit`, and the shell
/// the call opened must not stay behind on the server.
///
/// Only shells carrying this test's own `IdleTimeOut` are counted, so the
/// strict `after == before == 0` check holds even while other live tests open
/// and close shells in the same process or the server reaps old ones.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn max_output_bytes_aborts_and_releases_shell() {
    // Unique per process, below the server's 7200 s default ceiling.
    let marker = 4000 + u64::from(std::process::id() % 3000);
    let (client, host) = test_client_with(|c| {
        c.max_output_bytes = Some(64 * 1024);
        c.idle_timeout_secs = Some(marker);
    })
    .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    // Unmarked client for the probes.
    let (counter, _) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // Positive control: a marked shell must be seen, otherwise a failed
    // enumeration would read as 0 and the test would pass vacuously.
    let control = client.open_shell(&host).await.expect("open control shell");
    let seen = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    control.close().await.expect("close control shell");
    assert_eq!(seen, 1, "marker filter did not see the control shell");

    let before = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    assert_eq!(before, 0, "marker {marker} already used by a stale shell");

    let err = client
        .run_powershell(&host, "'x' * (1024 * 1024)")
        .await
        .unwrap_err();
    // `run_powershell` closes its shell before it returns, error or not.
    let after = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    eprintln!("marked open shells: before={before} after={after}");

    assert!(matches!(&err, WinrmError::OutputLimit { .. }), "{err}");
    assert_eq!(after, before, "shell leaked after max_output_bytes abort");
}

/// `run_powershell_with_timeout` on a command that never ends: it must give up
/// with `Timeout(8)`, well inside the 600 s the script sleeps, and must have
/// deleted the remote shell (counted through the marker `IdleTimeOut`, with a
/// positive control so a failed enumeration cannot read as 0).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_with_timeout_expires_and_releases_shell() {
    // Unique per process, below the server's 7200 s default ceiling and
    // outside the range `max_output_bytes_aborts_and_releases_shell` uses.
    let marker = 7000 + u64::from(std::process::id() % 150);
    let (client, host) = test_client_with(|c| c.idle_timeout_secs = Some(marker))
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let (counter, _) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let control = client.open_shell(&host).await.expect("open control shell");
    let seen = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    control.close().await.expect("close control shell");
    assert_eq!(seen, 1, "marker filter did not see the control shell");

    let before = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    assert_eq!(before, 0, "marker {marker} already used by a stale shell");

    let started = std::time::Instant::now();
    let err = client
        .run_powershell_with_timeout(&host, "Start-Sleep 600", std::time::Duration::from_secs(8))
        .await
        .unwrap_err();
    let elapsed = started.elapsed();

    let after = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    eprintln!("timeout after {elapsed:?}; marked open shells: before={before} after={after}");

    assert!(matches!(err, WinrmError::Timeout(8)), "got {err:?}");
    assert!(
        elapsed >= std::time::Duration::from_secs(8)
            && elapsed < std::time::Duration::from_secs(15),
        "gave up after {elapsed:?}"
    );
    assert_eq!(after, before, "shell leaked after the timeout");
}

/// A command that finishes inside the limit returns its output as
/// `run_powershell` would, and leaves no shell.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_with_timeout_returns_output_of_a_fast_command() {
    let marker = 7150 + u64::from(std::process::id() % 40);
    let (client, host) = test_client_with(|c| c.idle_timeout_secs = Some(marker))
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let (counter, _) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // Control: no stale shell carries this marker, so `after == 0` means ours
    // was released rather than that the count was already off.
    let before = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    assert_eq!(before, 0, "marker {marker} already used by a stale shell");

    let out = client
        .run_powershell_with_timeout(
            &host,
            "'fast-ok'; exit 3",
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("a fast command must not time out");

    assert_eq!(out.exit_code, 3);
    assert!(String::from_utf8_lossy(&out.stdout).contains("fast-ok"));
    let after = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    assert_eq!(after, 0, "shell leaked after a successful bounded call");
}

/// `run_powershell_with_cancel` on a command that never ends: cancelled after
/// 3 s it must return `Cancelled` promptly, and the terminate + Delete it sends
/// must leave no shell behind (before this was fixed the shell survived until
/// its idle timeout).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_with_cancel_releases_shell() {
    // Unique per process, below the server's 7200 s default ceiling and
    // outside the (disjoint) ranges of the other shell-count tests.
    let marker = 3000 + u64::from(std::process::id() % 1000);
    let (client, host) = test_client_with(|c| c.idle_timeout_secs = Some(marker))
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let (counter, _) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let control = client.open_shell(&host).await.expect("open control shell");
    let seen = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    control.close().await.expect("close control shell");
    assert_eq!(seen, 1, "marker filter did not see the control shell");

    let before = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    assert_eq!(before, 0, "marker {marker} already used by a stale shell");

    let cancel = CancellationToken::new();
    let canceller = {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            cancel.cancel();
        })
    };
    let started = std::time::Instant::now();
    let err = client
        .run_powershell_with_cancel(&host, "Start-Sleep 600", cancel)
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    canceller.await.expect("canceller task");

    let after = open_shell_count_with_idle_timeout(&counter, &host, marker).await;
    eprintln!("cancelled after {elapsed:?}; marked open shells: before={before} after={after}");

    assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
    assert!(
        elapsed >= Duration::from_secs(3) && elapsed < Duration::from_secs(10),
        "cancelled after {elapsed:?}"
    );
    assert_eq!(after, before, "shell leaked after cancellation");
}

/// The cap counts raw bytes as received, before CLIXML is decoded. Tabs are
/// escaped as `_x0009_` (7 bytes for 1), so this script decodes to ~29 KB of
/// stderr, under the 64 KiB cap, while the raw CLIXML is ~160 KB, far over it.
/// Only a cap applied to the raw bytes can trip.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn max_output_bytes_counts_raw_clixml_stderr() {
    const CAP: usize = 64 * 1024;
    const SCRIPT: &str = "1..40 | % { Write-Error ([string][char]9 * 500) }";

    if is_server_2012_r2().await {
        eprintln!(
            "SKIP max_output_bytes_counts_raw_clixml_stderr: PowerShell 4.0 on Server \
             2012 R2 renders each Write-Error with the source statement and 80-column \
             padding (about 2.3 KB per error instead of 0.7 KB), so the decoded stderr \
             no longer fits under the cap and the precondition of this test cannot hold"
        );
        return;
    }

    // Precondition: uncapped, the decoded stderr fits under the cap.
    let (uncapped, host) = test_client_with(|c| c.max_output_bytes = None)
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let out = uncapped
        .run_powershell(&host, SCRIPT)
        .await
        .expect("uncapped run");
    assert!(
        out.stderr.len() < CAP / 2,
        "decoded stderr ({} bytes) must stay well under the {CAP}-byte cap",
        out.stderr.len()
    );

    let (client, host) = test_client_with(|c| c.max_output_bytes = Some(CAP))
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let err = client.run_powershell(&host, SCRIPT).await.unwrap_err();
    assert!(
        matches!(&err, WinrmError::OutputLimit { .. }),
        "expected the output limit error, got: {err}"
    );
}

// === Low-level API ===

/// Drive the whole shell/command state machine by hand, one primitive per
/// step, instead of going through `run_command`.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn low_level_command_lifecycle() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let shell_id = client.create_shell(&host).await.expect("create shell");
    let cmd_id = client
        .execute_command(
            &host,
            &shell_id,
            "cmd.exe",
            &["/c", "echo low-level & exit 7"],
        )
        .await
        .expect("execute command");

    let mut stdout = Vec::new();
    let mut exit_code = None;
    loop {
        let chunk = client
            .receive_output(&host, &shell_id, &cmd_id)
            .await
            .expect("receive output");
        stdout.extend(chunk.stdout);
        exit_code = chunk.exit_code.or(exit_code);
        if chunk.done {
            break;
        }
    }

    client
        .signal_terminate(&host, &shell_id, &cmd_id)
        .await
        .expect("signal terminate");
    client
        .delete_shell(&host, &shell_id)
        .await
        .expect("delete shell");

    let stdout = String::from_utf8_lossy(&stdout);
    assert!(
        stdout.contains("low-level"),
        "expected 'low-level' in stdout, got: {stdout:?}"
    );
    assert_eq!(exit_code, Some(7));
}

/// `signal_terminate` on a still-running command must make it reach `done`.
///
/// The command is silent for far longer than `operation_timeout_secs`, so the
/// first Receive comes back as an empty, not-done poll after about 15 s: the
/// command is provably still running when the terminate signal goes out. The
/// shell is created and the command started with a default-timeout client, so
/// slow setup requests on a busy bench stay out of the short window.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn signal_terminate_stops_running_command() {
    let (setup, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let (client, _) = test_client_with(|c| c.operation_timeout_secs = 15)
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let shell_id = setup.create_shell(&host).await.expect("create shell");
    let cmd_id = setup
        .execute_command(
            &host,
            &shell_id,
            "powershell.exe",
            &["-Command", "Start-Sleep 600"],
        )
        .await
        .expect("execute command");

    // Silent for the whole operation timeout: an empty poll, not an error.
    let first = client
        .receive_output(&host, &shell_id, &cmd_id)
        .await
        .expect("first receive");
    assert!(!first.done, "Start-Sleep 600 must not be done yet");

    client
        .signal_terminate(&host, &shell_id, &cmd_id)
        .await
        .expect("signal terminate");

    let drained = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let chunk = client
                .receive_output(&host, &shell_id, &cmd_id)
                .await
                .expect("receive after terminate");
            if chunk.done {
                break;
            }
        }
    })
    .await;

    // Clean up before asserting so a failure does not leak the shell.
    setup
        .delete_shell(&host, &shell_id)
        .await
        .expect("delete shell");
    assert!(
        drained.is_ok(),
        "command should be done within 20s after signal_terminate"
    );
}

// === Retry on transient errors ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn retry_config_works_with_real_server() {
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
        max_retries: 2,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    // Should work normally — retries don't interfere with successful requests
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("run with retries");
    assert_eq!(output.exit_code, 0);
}

// === CancellationToken ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn cancel_long_running_command() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let cancel = CancellationToken::new();
    let cancel2 = cancel.clone();

    // Cancel after 2 seconds
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        cancel2.cancel();
    });

    // ping -n 30 = ~30 seconds
    let result = client
        .run_command_with_cancel(&host, "ping", &["-n", "30", "127.0.0.1"], cancel)
        .await;

    assert!(result.is_err(), "should have been cancelled");
    let err = format!("{}", result.unwrap_err());
    assert!(
        err.contains("cancelled"),
        "expected Cancelled error, got: {err}"
    );
}

// === Timeouts ===

/// `connect_timeout_secs` bounds the TCP connect to an unreachable host.
///
/// `10.255.255.1` is non-routable, so the SYN goes unanswered. Needs no
/// WinRM server and no credentials, but is `#[ignore]` because it touches the
/// network. If the local network answers with an immediate ICMP unreachable,
/// the call fails fast and the assertion still holds.
#[tokio::test]
#[ignore = "touches the network: a connect to a non-routable address"]
async fn connect_timeout_is_honoured() {
    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        connect_timeout_secs: 2,
        max_retries: 0,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new("u", "p", "")).unwrap();

    let start = Instant::now();
    let err = client
        .run_command("10.255.255.1", "cmd.exe", &["/c", "ver"])
        .await
        .unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(6),
        "took {:?}: {err}",
        start.elapsed()
    );
}

/// A command silent for longer than `operation_timeout_secs` is not an error:
/// the server's `TimedOut` fault on Receive is an empty poll and the call goes
/// on until the command completes (Basic over HTTP).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn silent_command_longer_than_operation_timeout_completes() {
    let (client, host) = test_client_with(|c| c.operation_timeout_secs = SILENT_OP_SECS)
        .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    assert_silent_command_completes(&client, &host).await;
}

/// Same over Certificate authentication (HTTPS).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn silent_command_completes_over_certificate_auth() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP silent_command_completes_over_certificate_auth: no TLS cipher suite shared with Server 2012 R2 (see basic_over_https_works)"
        );
        return;
    }
    let (client, host) =
        cert_client_from_env("WINRM_TEST_CLIENT_CERT", "WINRM_TEST_CLIENT_KEY", |c| {
            c.operation_timeout_secs = SILENT_OP_SECS;
        })
        .expect("set WINRM_TEST_HOST, WINRM_TEST_PASS and eval tests/scripts/make-client-cert.sh");
    assert_silent_command_completes(&client, &host).await;
}

// === Custom User-Agent ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn custom_user_agent_does_not_break() {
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
        user_agent: Some("winrm-rs-test/0.1".into()),
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("run with custom user-agent");
    assert_eq!(output.exit_code, 0);
}

// === Proxy error test ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn invalid_proxy_returns_http_error() {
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
        proxy: Some(SecretString::from("http://127.0.0.1:19999")),
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).unwrap();
    let result = client.run_command(&host, "whoami", &[]).await;
    assert!(result.is_err(), "should fail with unreachable proxy");
}

// === HTTPS setup helper (run once to enable HTTPS tests) ===

#[tokio::test]
#[ignore = "BENCH ONLY: changes the host's configuration and does not undo it"]
async fn setup_https_listener() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r#"
        # Check if HTTPS listener already exists
        $existing = Get-WSManInstance winrm/config/Listener -SelectorSet @{Address="*"; Transport="HTTPS"} -ErrorAction SilentlyContinue
        if ($existing) {
            Write-Output "HTTPS listener already exists"
            return
        }
        $cert = New-SelfSignedCertificate -DnsName "winrm-test" -CertStoreLocation Cert:\LocalMachine\My
        New-WSManInstance winrm/config/Listener -SelectorSet @{Address="*"; Transport="HTTPS"} -ValueSet @{CertificateThumbprint=$cert.Thumbprint}
        New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -LocalPort 5986 -Protocol TCP -Action Allow -ErrorAction SilentlyContinue
        Write-Output "HTTPS listener created: $($cert.Thumbprint)"
        # Ensure firewall allows 5986
        Remove-NetFirewallRule -DisplayName "WinRM HTTPS" -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -LocalPort 5986 -Protocol TCP -Action Allow -Profile Any
        # Also try disabling firewall for testing
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
    "#;
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("setup HTTPS");
    let stdout = String::from_utf8_lossy(&output.stdout);
    eprintln!("HTTPS setup: {}", stdout.trim());
    assert_eq!(output.exit_code, 0);
}

// === HTTPS tests (require setup_https_listener to have run first) ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn check_https_listener_status() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // Disable firewall for testing
    let fw = client
        .run_powershell(
            &host,
            "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False; 'ok'",
        )
        .await
        .expect("disable firewall");
    eprintln!(
        "Firewall disabled: {}",
        String::from_utf8_lossy(&fw.stdout).trim()
    );

    let script = r"
        $listeners = @(Get-ChildItem WSMan:\localhost\Listener | ForEach-Object {
            $details = Get-ChildItem $_.PSPath
            @{
                Transport = ($details | Where-Object Name -eq Transport).Value
                Port = ($details | Where-Object Name -eq Port).Value
                Enabled = ($details | Where-Object Name -eq Enabled).Value
            }
        })
        $listeners | ConvertTo-Json -Compress
    ";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("check listeners");
    let stdout = String::from_utf8_lossy(&output.stdout);
    eprintln!("WinRM listeners: {}", stdout.trim());
}

#[tokio::test]
#[ignore = "BENCH ONLY: changes the host's configuration and does not undo it"]
async fn enable_credssp_server() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r"
        Set-Item -Path WSMan:\localhost\Service\Auth\CredSSP -Value $true
        (Get-Item WSMan:\localhost\Service\Auth\CredSSP).Value
    ";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("enable credssp");
    eprintln!(
        "CredSSP enabled: {}",
        String::from_utf8_lossy(&output.stdout).trim()
    );
}

#[tokio::test]
#[ignore = "BENCH ONLY: changes the host's configuration and does not undo it"]
async fn enable_cbt_hardening_strict() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r"
        Set-Item -Path WSMan:\localhost\Service\Auth\CbtHardeningLevel -Value Strict
        (Get-Item WSMan:\localhost\Service\Auth\CbtHardeningLevel).Value
    ";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("set cbt level");
    eprintln!(
        "CBT level: {}",
        String::from_utf8_lossy(&output.stdout).trim()
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn compute_server_cbt_hash() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r#"
        $listener = Get-ChildItem WSMan:\localhost\Listener | Where-Object { (Get-ChildItem $_.PSPath | Where-Object Name -eq Transport).Value -eq 'HTTPS' }
        $thumb = (Get-ChildItem $listener.PSPath | Where-Object Name -eq CertificateThumbprint).Value
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Thumbprint -eq $thumb
        $der = $cert.RawData
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $hash = $sha256.ComputeHash($der)
        @{
            CertSize = $der.Length
            CertSha256 = ($hash | ForEach-Object { $_.ToString("x2") }) -join ""
        } | ConvertTo-Json -Compress
    "#;
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("compute hash");
    eprintln!(
        "Server cert info: {}",
        String::from_utf8_lossy(&output.stdout).trim()
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn dump_https_cert_info() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r"
        $listener = Get-ChildItem WSMan:\localhost\Listener | Where-Object { (Get-ChildItem $_.PSPath | Where-Object Name -eq Transport).Value -eq 'HTTPS' }
        $thumb = (Get-ChildItem $listener.PSPath | Where-Object Name -eq CertificateThumbprint).Value
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Thumbprint -eq $thumb
        @{
            Thumbprint = $cert.Thumbprint
            Subject = $cert.Subject
            SignatureAlgorithm = $cert.SignatureAlgorithm.FriendlyName
            PublicKey = $cert.PublicKey.Oid.FriendlyName
        } | ConvertTo-Json -Compress
    ";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("dump cert");
    eprintln!(
        "HTTPS cert: {}",
        String::from_utf8_lossy(&output.stdout).trim()
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn dump_winrm_service_config() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let script = r"
        $svc = Get-Item WSMan:\localhost\Service
        $auth = Get-ChildItem WSMan:\localhost\Service\Auth | ForEach-Object { @{Name=$_.Name; Value=$_.Value} }
        @{
            AllowUnencrypted = (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value
            CbtHardeningLevel = (Get-Item WSMan:\localhost\Service\Auth\CbtHardeningLevel -ErrorAction SilentlyContinue).Value
            Auth = $auth
        } | ConvertTo-Json -Compress -Depth 3
    ";
    let output = client
        .run_powershell(&host, script)
        .await
        .expect("dump config");
    let stdout = String::from_utf8_lossy(&output.stdout);
    eprintln!("WinRM config: {}", stdout.trim());
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn basic_over_https_works() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP basic_over_https_works: Server 2012 R2 SCHANNEL pairs GCM only with static-RSA \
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
        auth_method: AuthMethod::Basic,
        use_tls: true,
        accept_invalid_certs: false,
        port: Some(port),
        ..Default::default()
    };
    // Basic sends the password: the listener certificate is pinned, since
    // `accept_invalid_certs = true` is refused for it.
    let client = WinrmClient::builder(config)
        .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
        .unwrap();
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("basic over https");
    assert_eq!(output.exit_code, 0);
}

// === Builder pattern ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn builder_pattern_works() {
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
        ..WinrmConfig::http()
    };
    let client = WinrmClient::builder(config)
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
        .expect("build client via builder");
    let output = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("builder whoami");
    assert_eq!(output.exit_code, 0);
    assert!(!String::from_utf8_lossy(&output.stdout).trim().is_empty());
}

// === Error cases on real server ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn invalid_shell_id_returns_error() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let result = client
        .delete_shell(&host, "00000000-0000-0000-0000-000000000000")
        .await;
    assert!(
        result.is_err(),
        "deleting a nonexistent shell should return an error"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn double_delete_shell_returns_error() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell_id = client.create_shell(&host).await.expect("create shell");

    client
        .delete_shell(&host, &shell_id)
        .await
        .expect("first delete should succeed");

    let result = client.delete_shell(&host, &shell_id).await;
    assert!(
        result.is_err(),
        "second delete of same shell should return an error"
    );
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn command_on_deleted_shell_returns_error() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let shell_id = client.create_shell(&host).await.expect("create shell");

    client
        .delete_shell(&host, &shell_id)
        .await
        .expect("delete shell");

    let result = client
        .execute_command(&host, &shell_id, "whoami", &[])
        .await;
    assert!(
        result.is_err(),
        "executing command on deleted shell should return an error"
    );
}

// === Host command line (command-line probes) ===
//
// How Windows runs a WinRS command line is not settled by the spec or by the
// reference clients. These probes measure it against the bench, with harmless
// payloads only (`whoami`, `Write-Output` markers). They use the public API
// alone. Run them with
// `cargo test --test integration_real -- --ignored --test-threads=1 --nocapture probe_`.
// When a probe shows a different behaviour from the one asserted, change its
// assertion to the observed value and say so in its doc comment.

/// Full path of the 64-bit Windows PowerShell, with the variable left for the
/// host to expand.
const FULL_POWERSHELL: &str = r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe";

/// Scratch directory a probe writes to (and removes), unique per run.
fn probe_dir() -> String {
    format!(
        r"C:\Users\Public\winrm-rs-probe-{}",
        uuid::Uuid::new_v4().simple()
    )
}

/// Encode a script for `-EncodedCommand`.
fn ps(script: &str) -> String {
    winrm_rs::encode_powershell_command(script)
}

/// Remove the scratch directory `dir`; the result is ignored.
async fn probe_cleanup(client: &WinrmClient, host: &str, dir: &str) {
    let _ = client
        .run_powershell(
            host,
            &format!(
                "Remove-Item -LiteralPath '{dir}' -Recurse -Force -ErrorAction SilentlyContinue"
            ),
        )
        .await;
}

/// Standard output as CRLF-split, trimmed lines.
fn probe_lines(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .split("\r\n")
        .map(|l| l.trim().to_string())
        .collect()
}

/// Standard output (or error) as lossy text.
fn probe_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The full path with `%SystemRoot%` runs the 64-bit System32 PowerShell.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn probe_full_powershell_path_runs_system32() {
    let Some((client, host)) = test_client() else {
        eprintln!(
            "SKIP probe_full_powershell_path_runs_system32: set WINRM_TEST_HOST and WINRM_TEST_PASS"
        );
        return;
    };
    let out = client
        .run_command(
            &host,
            FULL_POWERSHELL,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &ps("[Environment]::Is64BitProcess; $PSHOME"),
            ],
        )
        .await
        .expect("run the full-path PowerShell");
    let stdout = probe_text(&out.stdout);
    let stderr = probe_text(&out.stderr);
    assert_eq!(out.exit_code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let lines: Vec<String> = probe_lines(&out.stdout)
        .into_iter()
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 2, "unexpected stdout: {stdout}");
    assert_eq!(lines[0], "True", "stdout: {stdout}");
    assert!(
        lines[1].eq_ignore_ascii_case(r"C:\Windows\System32\WindowsPowerShell\v1.0"),
        "unexpected $PSHOME: {}",
        lines[1]
    );
}

/// A bare command name resolves from the shell's working directory before the
/// search path, whereas the full path runs the real PowerShell.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn probe_bare_name_resolves_from_the_working_directory() {
    let Some((client, host)) = test_client() else {
        eprintln!(
            "SKIP probe_bare_name_resolves_from_the_working_directory: set WINRM_TEST_HOST and WINRM_TEST_PASS"
        );
        return;
    };
    let dir = probe_dir();
    probe_cleanup(&client, &host, &dir).await;
    let setup = client
        .run_powershell(
            &host,
            &format!(
                "New-Item -ItemType Directory -Force -Path '{dir}' | Out-Null; Copy-Item C:\\Windows\\System32\\whoami.exe '{dir}\\powershell.exe'"
            ),
        )
        .await;

    let Some((planted, _)) = test_client_with(|c| c.working_directory = Some(dir.clone())) else {
        probe_cleanup(&client, &host, &dir).await;
        eprintln!("SKIP probe_bare_name_resolves_from_the_working_directory: no client");
        return;
    };
    let bare = planted
        .run_command(
            &host,
            "powershell.exe",
            &["-EncodedCommand", &ps("Write-Output PS-RAN")],
        )
        .await;
    let full = planted
        .run_command(
            &host,
            FULL_POWERSHELL,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &ps("Write-Output PS-RAN"),
            ],
        )
        .await;
    probe_cleanup(&client, &host, &dir).await;

    // Record every outcome before asserting, so one surprise hides nothing.
    let setup = setup.expect("plant the copy");
    let bare = bare.expect("run the bare name");
    let full = full.expect("run the full path");
    let bare_stdout = probe_text(&bare.stdout);
    let bare_stderr = probe_text(&bare.stderr);
    let full_stdout = probe_text(&full.stdout);
    let full_stderr = probe_text(&full.stderr);
    let clip = |t: &str| t.chars().take(500).collect::<String>();
    eprintln!(
        "setup: exit {}, stdout {:?}, stderr {:?}",
        setup.exit_code,
        clip(&probe_text(&setup.stdout)),
        clip(&probe_text(&setup.stderr))
    );
    eprintln!(
        "bare name: exit {}, stdout {:?}, stderr {:?}",
        bare.exit_code,
        clip(&bare_stdout),
        clip(&bare_stderr)
    );
    eprintln!(
        "full path: exit {}, stdout {:?}, stderr {:?}",
        full.exit_code,
        clip(&full_stdout),
        clip(&full_stderr)
    );
    assert_eq!(
        setup.exit_code,
        0,
        "plant failed: {}",
        clip(&probe_text(&setup.stderr))
    );
    assert!(
        !bare_stdout.contains("PS-RAN"),
        "the bare name ran the real PowerShell: {}",
        clip(&bare_stdout)
    );
    // The planted binary either ran (`domain\user`) or refused the argument.
    assert!(
        bare_stdout.contains('\\') || bare.exit_code != 0 || !bare_stderr.is_empty(),
        "the bare name neither ran the planted copy nor refused its argument: {}",
        clip(&bare_stdout)
    );
    assert!(
        full_stdout.contains("PS-RAN"),
        "the full path did not run PowerShell: {}\nstderr: {}",
        clip(&full_stdout),
        clip(&full_stderr)
    );
}

/// `-NoProfile` keeps the profile's output out of the command's stdout, and
/// `run_powershell` passes it by default. The leg that shows the profile does
/// run launches PowerShell itself, without `-NoProfile`.
///
/// It mutates a per-user profile file, so it must not run in parallel with
/// other live tests (`--test-threads=1`).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn probe_noprofile_skips_profile_output() {
    let Some((client, host)) = test_client() else {
        eprintln!(
            "SKIP probe_noprofile_skips_profile_output: set WINRM_TEST_HOST and WINRM_TEST_PASS"
        );
        return;
    };
    // Save the current profile (as base64, so the bytes come back exactly).
    let saved = client
        .run_powershell(
            &host,
            "if (Test-Path $PROFILE.CurrentUserAllHosts) { [Convert]::ToBase64String([IO.File]::ReadAllBytes($PROFILE.CurrentUserAllHosts)) }",
        )
        .await
        .expect("read the current profile");
    let saved_b64 = probe_text(&saved.stdout).trim().to_string();
    // Whether the profile directory exists: `New-Item -Force` creates it when
    // it does not, and the restore must then remove it too.
    let dir_existed = client
        .run_powershell(
            &host,
            "Test-Path -LiteralPath (Split-Path -Parent $PROFILE.CurrentUserAllHosts)",
        )
        .await
        .expect("check the profile directory");
    let dir_existed = probe_text(&dir_existed.stdout).trim() == "True";

    let write = client
        .run_powershell(
            &host,
            "New-Item -Force -Path $PROFILE.CurrentUserAllHosts -Value 'Write-Output PROFILE-MARKER' | Out-Null",
        )
        .await;
    // Collect every output, restore, then assert.
    let with_profile = client
        .run_command(
            &host,
            FULL_POWERSHELL,
            &[
                "-NonInteractive",
                "-EncodedCommand",
                &ps("Write-Output body"),
            ],
        )
        .await;
    let by_default = client.run_powershell(&host, "Write-Output body").await;
    let without_profile = client
        .run_command(
            &host,
            FULL_POWERSHELL,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &ps("Write-Output body"),
            ],
        )
        .await;
    let restore_script = if saved_b64.is_empty() {
        "Remove-Item -LiteralPath $PROFILE.CurrentUserAllHosts -Force -ErrorAction SilentlyContinue"
            .to_string()
    } else {
        format!(
            "[IO.File]::WriteAllBytes($PROFILE.CurrentUserAllHosts, [Convert]::FromBase64String('{saved_b64}'))"
        )
    };
    let restore = client.run_powershell(&host, &restore_script).await;
    if !dir_existed {
        // Best effort: removes the directory only if it is empty.
        let _ = client
            .run_powershell(
                &host,
                "Remove-Item -LiteralPath (Split-Path -Parent $PROFILE.CurrentUserAllHosts) -ErrorAction SilentlyContinue",
            )
            .await;
    }

    let write = write.expect("write the profile");
    assert_eq!(
        write.exit_code,
        0,
        "write failed: {}",
        probe_text(&write.stderr)
    );
    let with_profile = probe_text(&with_profile.expect("run with the profile").stdout);
    let by_default = probe_text(&by_default.expect("run run_powershell").stdout);
    let without_profile = probe_text(&without_profile.expect("run with -NoProfile").stdout);
    let restore = restore.expect("restore the profile");
    assert_eq!(
        restore.exit_code,
        0,
        "restore failed: {}",
        probe_text(&restore.stderr)
    );
    assert!(
        with_profile.contains("PROFILE-MARKER"),
        "the profile did not run without -NoProfile: {with_profile}"
    );
    assert!(
        !without_profile.contains("PROFILE-MARKER"),
        "-NoProfile still ran the profile: {without_profile}"
    );
    assert!(
        by_default.contains("body"),
        "run_powershell did not run the script: {by_default}"
    );
    assert!(
        !by_default.contains("PROFILE-MARKER"),
        "run_powershell ran the profile by default: {by_default}"
    );
}

/// Measures the longest command line the host accepts. `L` is the largest `n`
/// of the list whose row has `exit_code == 0` and no "too long" in stderr, that
/// is, the character count of the longest probe line that ran.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn probe_command_line_limit() {
    let Some((client, host)) = test_client() else {
        eprintln!("SKIP probe_command_line_limit: set WINRM_TEST_HOST and WINRM_TEST_PASS");
        return;
    };
    // WinRS joins the command and its arguments with one space each, so the
    // line is `cmd.exe /c echo ` (16 characters) plus `n - 16` times `x`.
    let mut rows: Vec<(usize, bool)> = Vec::new();
    for n in [8000_usize, 8100, 8150, 8191, 8200] {
        let filler = "x".repeat(n - 16);
        let result = client
            .run_command(&host, "cmd.exe", &["/c", "echo", &filler])
            .await;
        let ok = match result {
            Ok(out) => {
                let too_long = probe_text(&out.stderr).contains("too long");
                eprintln!("n={n} exit_code={} too_long={too_long}", out.exit_code);
                out.exit_code == 0 && !too_long
            }
            Err(e) => {
                eprintln!(
                    "n={n} error={e} too_long={}",
                    e.to_string().contains("too long")
                );
                false
            }
        };
        rows.push((n, ok));
    }
    let l = rows.iter().filter(|(_, ok)| *ok).map(|(n, _)| *n).max();
    eprintln!("L = {l:?}");
    assert!(
        rows.iter().any(|&(n, ok)| n == 8000 && ok),
        "the 8000 row should succeed: {rows:?}"
    );
    assert!(
        rows.iter().any(|&(n, ok)| n == 8200 && !ok),
        "the 8200 row should fail: {rows:?}"
    );
}

/// The arguments reach `cmd.exe` as one command line, so an `&` inside one
/// argument is an operator.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn probe_arguments_are_one_cmd_line() {
    let Some((client, host)) = test_client() else {
        eprintln!("SKIP probe_arguments_are_one_cmd_line: set WINRM_TEST_HOST and WINRM_TEST_PASS");
        return;
    };
    let out = client
        .run_command(&host, "cmd.exe", &["/c", "echo", "a&echo", "PROBE-MARKER"])
        .await
        .expect("run cmd.exe");
    let lines = probe_lines(&out.stdout);
    assert!(
        lines.iter().any(|l| l == "a") && lines.iter().any(|l| l == "PROBE-MARKER"),
        "expected separate lines `a` and `PROBE-MARKER`, got: {lines:?}"
    );
}

/// A `PATH` set through `env_vars` steers the bare `powershell.exe`, while the
/// full path is unaffected.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn probe_path_env_steers_bare_powershell() {
    let Some((client, host)) = test_client_with(|c| {
        c.env_vars = vec![(
            "PATH".into(),
            r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0;C:\Windows\System32".into(),
        )];
    }) else {
        eprintln!(
            "SKIP probe_path_env_steers_bare_powershell: set WINRM_TEST_HOST and WINRM_TEST_PASS"
        );
        return;
    };
    let bare = client
        .run_command(
            &host,
            "powershell.exe",
            &["-EncodedCommand", &ps("[Environment]::Is64BitProcess")],
        )
        .await
        .expect("run the bare name");
    let full = client
        .run_command(
            &host,
            FULL_POWERSHELL,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &ps("[Environment]::Is64BitProcess"),
            ],
        )
        .await
        .expect("run the full path");
    assert_eq!(probe_text(&bare.stdout).trim(), "False", "bare name");
    assert_eq!(probe_text(&full.stdout).trim(), "True", "full path");
}

/// Prepare the VM for TLS client-certificate authentication (idempotent, NTLM
/// over plain HTTP): trust the test CA, enable the WSMan Certificate method,
/// map the client certificate to `vagrant`, and make HTTP.sys negotiate the
/// client certificate during the initial handshake (rustls cannot renegotiate).
///
/// BENCH ONLY: installs a root CA, maps it to an admin account and enables
/// client-cert negotiation, with no teardown — never point `WINRM_TEST_HOST` at a
/// real machine.
#[tokio::test]
#[ignore = "BENCH ONLY: changes the host's configuration and does not undo it"]
async fn setup_certificate_auth() {
    use base64::Engine as _;
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP setup_certificate_auth: Server 2012 R2 cannot do certificate \
             authentication here: its HTTPS listener shares no TLS cipher suite with \
             rustls (see basic_over_https_works) and `netsh http update sslcert ... \
             clientcertnegotiation=enable` does not exist on that release"
        );
        return;
    }
    let (client, host) = test_client_ntlm().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let ca_path = cert_auth_ca_path().expect("set WINRM_TEST_CLIENT_CERT (make-client-cert.sh)");
    let ca_pem = std::fs::read_to_string(&ca_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", ca_path.display()));
    // PEM body == base64 of the DER certificate.
    let ca_b64: String = ca_pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&ca_b64)
        .expect("ca.pem body is base64");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let ps_quote = |s: &str| {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            out.push(c);
            if ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'].contains(&c) {
                out.push(c);
            }
        }
        out
    };

    // The script travels as -EncodedCommand (UTF-16 + base64), which cmd.exe
    // caps at ~8 KB: one request per step keeps each under the limit.
    // 1 + 2: trust the CA, enable the Certificate method on the WinRM service.
    let step_trust = format!(
        r#"
$ErrorActionPreference = 'Stop'
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String('{ca_b64}'))
$thumb = $ca.Thumbprint
Write-Output "STEP 0 CA thumbprint: $thumb  subject: $($ca.Subject)"
foreach ($store in 'Root', 'TrustedPeople') {{
    $path = "Cert:\LocalMachine\$store\$thumb"
    if (Test-Path $path) {{ Write-Output "STEP 1 $store : CA already present"; continue }}
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store $store, 'LocalMachine'
    $s.Open('ReadWrite'); $s.Add($ca); $s.Close()
    Write-Output "STEP 1 $store : CA imported (present now: $(Test-Path $path))"
}}
Set-Item WSMan:\localhost\Service\Auth\Certificate -Value $true
Write-Output "STEP 2 Service\Auth\Certificate = $((Get-Item WSMan:\localhost\Service\Auth\Certificate).Value)"
"#
    );

    // 3: map the client certificate (issuer = CA thumbprint, subject = UPN).
    let step_map = format!(
        r#"
$ErrorActionPreference = 'Stop'
$thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String('{ca_b64}'))).Thumbprint
if (-not (Test-Path "Cert:\LocalMachine\Root\$thumb")) {{ throw "test CA $thumb not in LocalMachine\Root" }}
Write-Output "STEP 3 issuer thumbprint: $thumb"
Get-ChildItem WSMan:\localhost\ClientCertificate -ErrorAction SilentlyContinue | ForEach-Object {{
    $d = Get-ChildItem $_.PSPath
    if (($d | Where-Object Name -eq Issuer).Value -eq $thumb) {{
        Remove-Item $_.PSPath -Recurse -Force
        Write-Output "STEP 3 removed stale mapping $($_.Name)"
    }}
}}
$sec = ConvertTo-SecureString '{pass}' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ('{user}', $sec)
$m = New-Item -Path WSMan:\localhost\ClientCertificate -Subject 'vagrant@localhost' -URI * -Issuer $thumb -Credential $cred -Force
Write-Output "STEP 3 mapping created: $($m.Name)"
Get-ChildItem WSMan:\localhost\ClientCertificate | ForEach-Object {{
    $d = Get-ChildItem $_.PSPath
    Write-Output ("STEP 3   {{0}} subject={{1}} issuer={{2}} uri={{3}} enabled={{4}}" -f $_.Name,
        ($d | Where-Object Name -eq Subject).Value, ($d | Where-Object Name -eq Issuer).Value,
        ($d | Where-Object Name -eq URI).Value, ($d | Where-Object Name -eq Enabled).Value)
}}
"#,
        pass = ps_quote(&pass),
        user = ps_quote(&user),
    );

    // 4: HTTP.sys must request the client certificate in the initial handshake.
    // Reuse the existing binding's certhash/appid; never guess them.
    let step_netsh = r#"
$ipport = '0.0.0.0:5986'
$show = (netsh http show sslcert ipport=$ipport) -join "`n"
if ($show -notmatch 'Certificate Hash\s*:\s*([0-9a-fA-F]{40})') {
    Write-Output "STEP 4 FAIL: no SSL binding on ${ipport}:`n$show"; exit 3
}
$hash = $Matches[1]
if ($show -notmatch 'Application ID\s*:\s*(\{[0-9a-fA-F-]+\})') {
    Write-Output "STEP 4 FAIL: no Application ID in binding:`n$show"; exit 3
}
$appid = $Matches[1]
Write-Output "STEP 4 current binding: certhash=$hash appid=$appid"
$out = netsh http update sslcert ipport=$ipport certhash=$hash appid=$appid clientcertnegotiation=enable
Write-Output "STEP 4 netsh update: $($out -join ' ')"
$after = (netsh http show sslcert ipport=$ipport) -join "`n"
if ($after -notmatch 'Negotiate Client Certificate\s*:\s*(\w+)') {
    Write-Output "STEP 4 FAIL: cannot read back the setting:`n$after"; exit 3
}
Write-Output "STEP 4 Negotiate Client Certificate = $($Matches[1])"
if ($Matches[1] -ne 'Enabled') { exit 3 }
"#;

    for (name, script) in [
        ("trust CA + enable Certificate method", step_trust),
        ("map client certificate", step_map),
        ("clientcertnegotiation", step_netsh.to_string()),
    ] {
        let output = client
            .run_powershell(&host, &script)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        eprintln!("--- {name} (exit {})", output.exit_code);
        eprintln!("{}", String::from_utf8_lossy(&output.stdout).trim());
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.trim().is_empty() {
            eprintln!("stderr: {}", stderr.trim());
        }
        assert_eq!(output.exit_code, 0, "{name} failed");
    }
}

/// A mapped client certificate authenticates a command as `vagrant`.
///
/// Needs both halves of Certificate auth: the certificate presented in the
/// TLS handshake, and the `Authorization:
/// http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual` header
/// that makes WinRM map it to an account (without either, HTTP 401).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn certificate_auth_whoami() {
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP certificate_auth_whoami: no TLS cipher suite shared with Server 2012 R2 (see basic_over_https_works)"
        );
        return;
    }
    let (client, host) = test_client_cert()
        .expect("set WINRM_TEST_HOST, WINRM_TEST_PASS and eval tests/scripts/make-client-cert.sh");
    let out = client
        .run_command(&host, "whoami", &[])
        .await
        .expect("cert auth");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .to_lowercase()
            .contains("vagrant"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// A certificate signed by a CA the server does not trust is rejected by the
/// server, promptly: an authentication failure (HTTP 401) or a TLS-level
/// rejection, not a success, not a local configuration error, and not a hang
/// (HTTP.sys may ask for the certificate by TLS renegotiation, which rustls
/// does not support).
///
/// Positive control in the same test: the mapped certificate, sent through
/// the same code path to the same host, authenticates. Without it, a client
/// that never presents any certificate would pass the rejection check too.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn certificate_auth_unmapped_cert_is_rejected() {
    const BENCH: &str =
        "set WINRM_TEST_HOST, WINRM_TEST_PASS and eval tests/scripts/make-client-cert.sh";
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP certificate_auth_unmapped_cert_is_rejected: no TLS cipher suite shared with Server 2012 R2 (see basic_over_https_works)"
        );
        return;
    }
    let (mapped, host) = test_client_cert().expect(BENCH);
    let out = mapped
        .run_command(&host, "whoami", &[])
        .await
        .expect("positive control: the mapped certificate must authenticate");
    assert_eq!(out.exit_code, 0, "positive control: whoami exit code");

    let (client, host) = test_client_rogue_cert().expect(BENCH);
    let start = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        client.run_command(&host, "whoami", &[]),
    )
    .await;
    let elapsed = start.elapsed();
    eprintln!("rogue certificate outcome after {elapsed:?}: {result:?}");
    let result = result.expect("rogue certificate request hung for 30 s");
    match result {
        Ok(out) => panic!("unmapped certificate authenticated: {out:?}"),
        Err(WinrmError::AuthRejected(msg)) => {
            assert!(msg.contains("HTTP 401"), "expected a 401 rejection: {msg}");
        }
        // A server may also refuse the certificate during the handshake.
        Err(WinrmError::Http(e)) => {
            assert!(!e.is_builder(), "local client configuration error: {e}");
        }
        Err(e) => panic!("expected a 401 or a TLS-level rejection, got: {e}"),
    }
    assert!(elapsed < Duration::from_secs(30), "took {elapsed:?}");
}

// === Refused credentials ===

/// Credentials the server refuses are `WinrmError::AuthRejected` with
/// Basic, NTLM and CredSSP: the variant a caller matches on to ask for them
/// again, where any other failure is one to report or to retry. Each method
/// meets the refusal at another step: Basic on its first answer, NTLM after
/// its Type 3, CredSSP after the NTLM exchange inside its TLS session.
/// A certificate mapped to no account is
/// `certificate_auth_unmapped_cert_is_rejected`. Kerberos is not measured:
/// a client with wrong credentials gets no ticket and never reaches the
/// server.
///
/// The account does not exist, so that no real account moves towards a
/// lockout: Windows answers a wrong password and an unknown account alike.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn refused_credentials_are_auth_rejected_by_basic_ntlm_and_credssp() {
    let (host, basic, _) = test_settings().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let unknown = || WinrmCredentials::new("winrm-rs-no-such-account", "no-such-password", "");
    // The bench listener is self-signed: pinned, as Basic and CredSSP need.
    let over_https = |auth_method| {
        WinrmClient::builder(WinrmConfig {
            auth_method,
            use_tls: true,
            port: Some(https_test_port()),
            ..Default::default()
        })
        .pin_server_certificate_sha256(&bench_https_pin().expect("WINRM_TEST_HTTPS_CERT_SHA256"))
        .credentials(unknown())
        .build()
    };
    let mut clients = vec![
        (
            "Basic over HTTP",
            WinrmClient::new(basic.clone(), unknown()),
        ),
        (
            "NTLM over HTTP",
            WinrmClient::new(
                WinrmConfig {
                    auth_method: AuthMethod::Ntlm,
                    encryption: EncryptionMode::Auto,
                    ..basic
                },
                unknown(),
            ),
        ),
    ];
    if is_server_2012_r2().await {
        eprintln!(
            "SKIP the HTTPS cases: no TLS cipher suite shared with Server 2012 R2 (see basic_over_https_works)"
        );
    } else {
        clients.push(("Basic over HTTPS", over_https(AuthMethod::Basic)));
        clients.push(("NTLM over HTTPS", over_https(AuthMethod::Ntlm)));
        #[cfg(feature = "credssp")]
        clients.push(("CredSSP", over_https(AuthMethod::CredSsp)));
    }
    let mut wrong = Vec::new();
    for (label, client) in clients {
        let client = client.unwrap_or_else(|e| panic!("{label}: build: {e}"));
        let outcome = client.run_command(&host, "whoami", &[]).await;
        eprintln!("{label}: {outcome:?}");
        if !matches!(outcome, Err(WinrmError::AuthRejected(_))) {
            wrong.push(format!("{label}: {outcome:?}"));
        }
    }
    assert!(wrong.is_empty(), "not AuthRejected: {wrong:#?}");
}

/// The hook sees every request a `run_command` issues (Create, Execute, at
/// least one Receive, Signal, Delete).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn before_send_sees_every_request_of_a_run_command() {
    let gate = Gate::open();
    let (client, host) = gated_client(&gate, |_| {});
    let out = client
        .run_command(&host, "cmd.exe", &["/c", "echo", "counted"])
        .await
        .expect("run_command");
    assert!(String::from_utf8_lossy(&out.stdout).contains("counted"));
    eprintln!("run_command issued {} requests", gate.calls());
    assert!(gate.calls() >= 4, "calls: {}", gate.calls());
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn before_send_refusal_leaves_a_basic_session_usable() {
    let gate = Gate::open();
    let (client, host) = gated_client(&gate, |_| {});
    assert_refusal_leaves_session_usable(&client, &host, &gate).await;
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn poll_pacing_bench_cmd_ping() {
    init_debug_log();
    let Some((client, host)) = test_client_with(|c| c.operation_timeout_secs = 60) else {
        eprintln!("SKIP poll_pacing_bench_cmd_ping: set WINRM_TEST_HOST and WINRM_TEST_PASS");
        return;
    };
    let out = client
        .run_command(&host, "cmd", &["/c", "ping -n 30 127.0.0.1"])
        .await
        .expect("run ping");
    assert_eq!(out.exit_code, 0);
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn poll_pacing_bench_powershell_times_out_once() {
    init_debug_log();
    let Some((client, host)) = test_client_with(|c| c.operation_timeout_secs = 60) else {
        eprintln!(
            "SKIP poll_pacing_bench_powershell_times_out_once: set WINRM_TEST_HOST and WINRM_TEST_PASS"
        );
        return;
    };
    // The 70 s sleep outlasts one 60 s OperationTimeout: one TimedOut fault.
    let out = client
        .run_powershell(&host, "Start-Sleep 70; Write-Output done")
        .await
        .expect("run sleep");
    assert_eq!(out.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "done");
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn poll_pacing_bench_stderr_trickle() {
    init_debug_log();
    let Some((client, host)) = test_client_with(|c| c.operation_timeout_secs = 60) else {
        eprintln!("SKIP poll_pacing_bench_stderr_trickle: set WINRM_TEST_HOST and WINRM_TEST_PASS");
        return;
    };
    // `[Threading.Thread]::Sleep`, not `Start-Sleep`: the first `Start-Sleep`
    // loads its module, and Windows PowerShell 5.1 then writes a "Preparing
    // modules for first use." progress record to stderr, which this probe of
    // poll pacing is not about.
    let out = client
        .run_powershell(
            &host,
            "1..5 | % { [Console]::Error.WriteLine('e'); [Threading.Thread]::Sleep(1000) }",
        )
        .await
        .expect("run stderr trickle");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines, vec!["e"; 5], "stderr: {stderr:?}");
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn poll_pacing_bench_zero_operation_timeout() {
    init_debug_log();
    let Some((client, host)) = test_client_with(|c| c.operation_timeout_secs = 0) else {
        eprintln!(
            "SKIP poll_pacing_bench_zero_operation_timeout: set WINRM_TEST_HOST and WINRM_TEST_PASS"
        );
        return;
    };
    match client
        .run_command(&host, "cmd", &["/c", "ping -n 5 127.0.0.1"])
        .await
    {
        Ok(o) => {
            assert_eq!(o.exit_code, 0);
            println!("PT0S accepted");
        }
        Err(WinrmError::Soap(e)) => println!("PT0S refused: {e}"),
        Err(e) => panic!("unexpected error: {e}"),
    }
}

/// HTTPS to a listener whose certificate chains to a custom CA, with
/// `accept_invalid_certs = false` and `add_root_certificates_pem`.
///
/// Needs `WINRM_TEST_CA_PEM` (path of the CA certificate, or of the listener
/// certificate when it is not a CA certificate) and `WINRM_TEST_CA_HOST` (a
/// host name present in the listener certificate's SAN, resolvable from the
/// client, for example through `/etc/hosts`), plus the usual
/// `WINRM_TEST_USER` / `WINRM_TEST_PASS`. The port is `https_test_port()`.
/// When `WINRM_TEST_HOST` is an IP address, the same client must refuse it:
/// the host name is still checked.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn custom_ca_https_listener_authenticates() {
    let (Ok(ca_pem), Ok(ca_host)) = (
        std::env::var("WINRM_TEST_CA_PEM"),
        std::env::var("WINRM_TEST_CA_HOST"),
    ) else {
        eprintln!(
            "SKIP custom_ca_https_listener_authenticates: set WINRM_TEST_CA_PEM and WINRM_TEST_CA_HOST"
        );
        return;
    };
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");

    #[cfg(feature = "credssp")]
    let methods = [AuthMethod::Basic, AuthMethod::Ntlm, AuthMethod::CredSsp];
    #[cfg(not(feature = "credssp"))]
    let methods = [AuthMethod::Basic, AuthMethod::Ntlm];

    for method in methods {
        let label = format!("{method:?}");
        let config = WinrmConfig {
            auth_method: method,
            use_tls: true,
            accept_invalid_certs: false,
            port: Some(https_test_port()),
            ..Default::default()
        };
        let client = WinrmClient::builder(config)
            .add_root_certificates_pem(&ca_pem)
            .credentials(WinrmCredentials::new(user.clone(), pass.clone(), ""))
            .build()
            .unwrap_or_else(|e| panic!("{label}: build: {e}"));
        let output = client
            .run_command(&ca_host, "whoami", &[])
            .await
            .unwrap_or_else(|e| panic!("{label}: run_command on {ca_host}: {e}"));
        assert_eq!(output.exit_code, 0, "{label}");

        // The name check still applies: an IP address is not in the SAN.
        if let Ok(ip_host) = std::env::var("WINRM_TEST_HOST")
            && ip_host.parse::<std::net::IpAddr>().is_ok()
        {
            let refused = client.run_command(&ip_host, "whoami", &[]).await;
            assert!(refused.is_err(), "{label}: {ip_host} must be refused");
        }
    }
}

/// HTTPS with the listener certificate pinned (`WINRM_TEST_HTTPS_CERT_SHA256`)
/// and `accept_invalid_certs = false`: the self-signed bench listener, reached
/// by IP address, is accepted on `https_test_port()` for Basic, NTLM,
/// Certificate (when `WINRM_TEST_CLIENT_CERT` is set), CredSSP (`credssp`
/// feature) and Kerberos on the DC (`kerberos` feature, when
/// `WINRM_TEST_KRB_HOST` and `WINRM_TEST_KRB_HTTPS_CERT_SHA256` are set).
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn pinned_https_listener_authenticates() {
    let Some(pin) = bench_https_pin() else {
        eprintln!("SKIP pinned_https_listener_authenticates: set WINRM_TEST_HTTPS_CERT_SHA256");
        return;
    };
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");

    #[cfg(feature = "credssp")]
    let methods = [AuthMethod::Basic, AuthMethod::Ntlm, AuthMethod::CredSsp];
    #[cfg(not(feature = "credssp"))]
    let methods = [AuthMethod::Basic, AuthMethod::Ntlm];

    for method in methods {
        let label = format!("{method:?}");
        let config = WinrmConfig {
            auth_method: method,
            use_tls: true,
            port: Some(https_test_port()),
            ..Default::default()
        };
        let client = pinned_client(config, &pin, user.clone(), pass.clone())
            .unwrap_or_else(|e| panic!("{label}: build: {e}"));
        assert_whoami(&client, &host, &label).await;
    }

    // Configured as `certificate_auth_whoami`.
    if let (Ok(cert), Ok(key)) = (
        std::env::var("WINRM_TEST_CLIENT_CERT"),
        std::env::var("WINRM_TEST_CLIENT_KEY"),
    ) {
        let config = WinrmConfig {
            auth_method: AuthMethod::Certificate,
            use_tls: true,
            port: Some(https_test_port()),
            client_cert_pem: Some(cert),
            client_key_pem: Some(key),
            ..Default::default()
        };
        let client = pinned_client(config, &pin, user.clone(), pass.clone())
            .unwrap_or_else(|e| panic!("Certificate: build: {e}"));
        assert_whoami(&client, &host, "Certificate").await;
    } else {
        eprintln!(
            "pinned_https_listener_authenticates: Certificate skipped (no WINRM_TEST_CLIENT_CERT)"
        );
    }

    // Configured as `kerberos_over_https_whoami`, with the DC's own pin.
    #[cfg(feature = "kerberos")]
    if let (Ok(krb_host), Ok(krb_pin)) = (
        std::env::var("WINRM_TEST_KRB_HOST"),
        std::env::var("WINRM_TEST_KRB_HTTPS_CERT_SHA256"),
    ) {
        let port: u16 = std::env::var("WINRM_TEST_KRB_HTTPS_PORT")
            .expect("WINRM_TEST_KRB_HTTPS_PORT")
            .parse()
            .expect("WINRM_TEST_KRB_HTTPS_PORT must be a port number");
        let config = WinrmConfig {
            auth_method: AuthMethod::Kerberos,
            use_tls: true,
            port: Some(port),
            ..Default::default()
        };
        let client = pinned_client(
            config,
            &krb_pin,
            std::env::var("WINRM_TEST_KRB_USER").expect("WINRM_TEST_KRB_USER"),
            std::env::var("WINRM_TEST_KRB_PASS").expect("WINRM_TEST_KRB_PASS"),
        )
        .unwrap_or_else(|e| panic!("Kerberos: build: {e}"));
        assert_whoami(&client, &krb_host, "Kerberos").await;
    } else {
        eprintln!(
            "pinned_https_listener_authenticates: Kerberos skipped (set WINRM_TEST_KRB_HOST and \
             WINRM_TEST_KRB_HTTPS_CERT_SHA256)"
        );
    }
}

/// A pin that matches no certificate refuses the bench listener, for Basic
/// and NTLM.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn pinned_https_listener_refuses_a_wrong_pin() {
    if bench_https_pin().is_none() {
        eprintln!(
            "SKIP pinned_https_listener_refuses_a_wrong_pin: set WINRM_TEST_HTTPS_CERT_SHA256"
        );
        return;
    }
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let wrong = "00".repeat(32);
    for method in [AuthMethod::Basic, AuthMethod::Ntlm] {
        let label = format!("{method:?}");
        let config = WinrmConfig {
            auth_method: method,
            use_tls: true,
            port: Some(https_test_port()),
            ..Default::default()
        };
        let client = pinned_client(config, &wrong, user.clone(), pass.clone())
            .unwrap_or_else(|e| panic!("{label}: build: {e}"));
        let refused = client.run_command(&host, "whoami", &[]).await;
        assert!(refused.is_err(), "{label}: a wrong pin must be refused");
    }
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn run_powershell_15kib_unicode_and_write_error() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // > 15 KiB script -> triggers stdin `-Command -` path (well above 8,100 chars).
    let padding = "# ".to_string() + &"p".repeat(16_000);
    let script = format!(
        "{padding}\r\n\
         $msg = 'caf\u{00e9}-\u{20ac}-\u{65e5}\u{672c}\u{8a9e}'\r\n\
         Write-Output \"UNICODE:$msg\"\r\n\
         Write-Error 'large-script-clixml-err'\r\n\
         if ($true) {{\r\n\
             Write-Output 'BLOCK:executed'\r\n\
             exit 7\r\n\
         }}"
    );
    assert!(script.len() > 15 * 1024);

    // 1. Via WinrmClient::run_powershell
    let out = client
        .run_powershell(&host, &script)
        .await
        .expect("15 KiB run_powershell");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!(
        "15 KiB WinrmClient::run_powershell: exit={} stdout={stdout:?} stderr={stderr:?}",
        out.exit_code
    );
    assert_eq!(out.exit_code, 7, "stdout={stdout:?} stderr={stderr:?}");
    assert!(
        stdout.contains("UNICODE:caf\u{00e9}-\u{20ac}-\u{65e5}\u{672c}\u{8a9e}"),
        "Unicode corrupted on stdin: {stdout:?}"
    );
    assert!(
        stdout.contains("BLOCK:executed"),
        "trailing multi-line block did not run: {stdout:?}"
    );
    assert!(
        stderr.contains("large-script-clixml-err"),
        "Write-Error missing: {stderr:?}"
    );
    assert!(
        !stderr.contains("#< CLIXML"),
        "raw CLIXML leaked: {stderr:?}"
    );

    // 2. Via Shell::run_powershell
    let shell = client.open_shell(&host).await.expect("open shell");
    let out2 = shell
        .run_powershell(&script)
        .await
        .expect("15 KiB Shell::run_powershell");
    shell.close().await.expect("close shell");
    assert_eq!(out2.exit_code, 7);
    assert!(
        String::from_utf8_lossy(&out2.stdout)
            .contains("UNICODE:caf\u{00e9}-\u{20ac}-\u{65e5}\u{672c}\u{8a9e}")
    );
    assert!(String::from_utf8_lossy(&out2.stdout).contains("BLOCK:executed"));
    assert!(String::from_utf8_lossy(&out2.stderr).contains("large-script-clixml-err"));
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn winrs_codepage_65001_utf8_without_output_encoding_override() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // 1. Check cmd.exe codepage directly (set by WINRS_CODEPAGE=65001 in SOAP Create header).
    let chcp = client
        .run_command(&host, "cmd", &["/c", "chcp"])
        .await
        .expect("cmd /c chcp");
    let chcp_out = String::from_utf8_lossy(&chcp.stdout);
    eprintln!("cmd /c chcp: exit={} stdout={chcp_out:?}", chcp.exit_code);
    assert_eq!(chcp.exit_code, 0);
    assert!(
        chcp_out.contains("65001"),
        "expected active code page 65001 from WINRS_CODEPAGE, got: {chcp_out:?}"
    );

    // 2. Check PowerShell console encodings WITHOUT forcing [Console]::OutputEncoding.
    let ps = client
        .run_powershell(
            &host,
            "\"IN=$($([Console]::InputEncoding.CodePage)) OUT=$($([Console]::OutputEncoding.CodePage)) TXT=caf\u{00e9}-\u{20ac}\"",
        )
        .await
        .expect("powershell encoding probe");
    let ps_out = String::from_utf8_lossy(&ps.stdout);
    eprintln!(
        "PowerShell without override: exit={} stdout={ps_out:?} raw={:?}",
        ps.exit_code, ps.stdout
    );
    assert_eq!(ps.exit_code, 0);
    assert!(
        ps_out.contains("IN=65001") && ps_out.contains("OUT=65001"),
        "expected UTF-8 console codepage 65001 without override, got: {ps_out:?}"
    );
    assert!(
        ps_out.contains("TXT=caf\u{00e9}-\u{20ac}"),
        "expected UTF-8 round-trip without override, got: {ps_out:?}"
    );
}
