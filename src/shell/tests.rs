use crate::client::WinrmClient;
use crate::config::{AuthMethod, EncryptionMode, WinrmConfig, WinrmCredentials};
use crate::error::WinrmError;
use crate::shell::{ShellKind, StreamEvent};
use wiremock::matchers::{body_string_contains, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_creds() -> WinrmCredentials {
    WinrmCredentials::new("admin", "pass", "")
}

fn basic_config(port: u16) -> WinrmConfig {
    WinrmConfig {
        port: Some(port),
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        connect_timeout_secs: 5,
        operation_timeout_secs: 10,
        ..WinrmConfig::http()
    }
}

#[tokio::test]
async fn run_command_polls_until_done() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-RUN</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Execute command
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>SH-CMD</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Receive: not done
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stdout" CommandId="SH-CMD">YWJD</rsp:Stream>
                    <rsp:CommandState CommandId="SH-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Receive: done with exit code
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stdout" CommandId="SH-CMD">REVG</rsp:Stream>
                    <rsp:CommandState CommandId="SH-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>7</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let output = shell.run_command("cmd", &["/c", "dir"]).await.unwrap();
    assert_eq!(output.exit_code, 7);
    assert_eq!(output.stdout, b"abCDEF");
}

#[tokio::test]
async fn send_input_exercises_shell_method() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-INP</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Send input response
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    shell.send_input("CMD-X", b"data", false).await.unwrap();
    shell.send_input("CMD-X", b"", true).await.unwrap();
}

#[tokio::test]
async fn disconnect_returns_shell_id_and_suppresses_drop_warning() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-DISC</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Disconnect response
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let id = shell.disconnect().await.unwrap();
    assert_eq!(id, "SH-DISC");
}

#[tokio::test]
async fn reconnect_shell_returns_handle_with_existing_id() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Reconnect response
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client
        .reconnect_shell(
            "127.0.0.1",
            "SH-EXISTING",
            crate::soap::namespaces::RESOURCE_URI_CMD,
        )
        .await
        .unwrap();
    assert_eq!(shell.shell_id(), "SH-EXISTING");
    // Close cleanly so the drop warning doesn't fire.
    shell.close().await.unwrap();
}

/// A PSRP shell's stop signal is addressed to the PowerShell
/// `ResourceURI` with the PSRP code (it used to carry the `cmd` ones, which
/// the server answers with "shell not found"); a `cmd` shell keeps its own.
#[tokio::test]
async fn signal_ctrl_c_on_a_psrp_shell_uses_the_psrp_uri_and_code() {
    use wiremock::matchers::body_string_contains;

    let server = MockServer::start().await;
    let port = server.address().port();
    Mock::given(method("POST"))
        .and(body_string_contains("<rsp:Signal"))
        .and(body_string_contains(
            "<rsp:Code>http://schemas.microsoft.com/powershell/signal/crtl_c</rsp:Code>",
        ))
        .and(body_string_contains(
            crate::soap::namespaces::RESOURCE_URI_PSRP,
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .expect(1)
        .mount(&server)
        .await;
    // Anything else (the reconnect) is accepted.
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client
        .reconnect_shell(
            "127.0.0.1",
            "PSRP-SHELL",
            crate::soap::namespaces::RESOURCE_URI_PSRP,
        )
        .await
        .unwrap();
    shell.signal_ctrl_c("CMD-Z").await.unwrap();
}

/// A kill switch that lets Signal and Delete through still stops the running
/// command and deletes its shell; the Receive after the switch is refused.
#[tokio::test]
async fn a_kind_aware_hook_lets_the_stop_and_delete_through() {
    use crate::RequestKind;
    use crate::soap::envelope::request_action;
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_SIGNAL, SIGNAL_CTRL_C,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;
    let stopped = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stopped);
    let client = WinrmClient::builder(basic_config(server.address().port()))
        .credentials(test_creds())
        .before_send_with(move |req| {
            !s.load(Ordering::SeqCst)
                || matches!(req.kind(), RequestKind::Signal | RequestKind::Delete)
        })
        .build()
        .unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let command_id = shell
        .start_command("ping", &["-t", "localhost"])
        .await
        .unwrap();
    stopped.store(true, Ordering::SeqCst);

    assert!(matches!(
        shell.receive_next(&command_id).await,
        Err(WinrmError::Cancelled)
    ));
    shell.signal_ctrl_c(&command_id).await.unwrap();
    shell.close().await.unwrap();

    let bodies: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|r| String::from_utf8(r.body).unwrap())
        .collect();
    let actions: Vec<Option<&str>> = bodies.iter().map(|b| request_action(b)).collect();
    assert_eq!(
        actions,
        [
            Some(ACTION_CREATE),
            Some(ACTION_COMMAND),
            Some(ACTION_SIGNAL),
            Some(ACTION_DELETE)
        ]
    );
    assert!(bodies[2].contains(&format!("<rsp:Code>{SIGNAL_CTRL_C}</rsp:Code>")));
}

/// The same hook lets the PSRP stop through (PowerShell `ResourceURI`, PSRP code).
#[tokio::test]
async fn a_kind_aware_hook_lets_the_psrp_stop_through() {
    use crate::RequestKind;
    use crate::soap::envelope::request_action;
    use crate::soap::namespaces::{
        ACTION_DELETE, ACTION_RECONNECT, ACTION_SIGNAL, RESOURCE_URI_PSRP, SIGNAL_PSRP_CTRL_C,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = MockServer::start().await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;
    let stopped = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stopped);
    let client = WinrmClient::builder(basic_config(server.address().port()))
        .credentials(test_creds())
        .before_send_with(move |req| {
            !s.load(Ordering::SeqCst)
                || matches!(req.kind(), RequestKind::Signal | RequestKind::Delete)
        })
        .build()
        .unwrap();
    let shell = client
        .reconnect_shell("127.0.0.1", "PSRP-SHELL", RESOURCE_URI_PSRP)
        .await
        .unwrap();
    stopped.store(true, Ordering::SeqCst);
    shell.signal_ctrl_c("CMD-Z").await.unwrap();
    shell.close().await.unwrap();

    let bodies: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|r| String::from_utf8(r.body).unwrap())
        .collect();
    let actions: Vec<Option<&str>> = bodies.iter().map(|b| request_action(b)).collect();
    assert_eq!(
        actions,
        [
            Some(ACTION_RECONNECT),
            Some(ACTION_SIGNAL),
            Some(ACTION_DELETE)
        ]
    );
    assert!(bodies[1].contains(&format!("<rsp:Code>{SIGNAL_PSRP_CTRL_C}</rsp:Code>")));
    assert!(bodies[1].contains(RESOURCE_URI_PSRP));
}

#[test]
fn shell_kind_reads_the_powershell_path_segment() {
    use ShellKind::{Cmd, Psrp};
    for (uri, kind) in [
        (
            "http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
            Psrp,
        ),
        (
            "http://schemas.microsoft.com/PowerShell/Microsoft.PowerShell",
            Psrp,
        ),
        ("http://schemas.microsoft.com/powershell/JEA.Endpoint", Psrp),
        ("http://schemas.microsoft.com/powershell", Psrp),
        ("http://schemas.microsoft.com/powershell/", Psrp),
        (
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
            Cmd,
        ),
        ("http://example.com/powershellish/x", Cmd),
    ] {
        assert_eq!(ShellKind::from_resource_uri(uri), kind, "{uri}");
    }
}

#[tokio::test]
async fn signal_ctrl_c_exercises_shell_method() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-SIG</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Signal response
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    shell.signal_ctrl_c("CMD-Y").await.unwrap();
}

#[tokio::test]
async fn start_command_returns_id() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-START</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Execute command
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>SH-START-CMD</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let cmd_id = shell.start_command("ping", &["localhost"]).await.unwrap();
    assert_eq!(cmd_id, "SH-START-CMD");
}

// --- Mutant-killing tests ---

// Kills shell.rs:88 — unwrap_or(-1) with "delete -" making it unwrap_or(1).
// Goes through Shell::run_command (not client::run_command which has its own copy).
#[tokio::test]
async fn shell_run_command_missing_exit_code_returns_minus_one() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-NEG1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Execute command
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>SH-NEG1-CMD</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Receive: done but NO ExitCode element
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:CommandState CommandId="SH-NEG1-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"/>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup (signal + delete)
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let output = shell.run_command("test", &[]).await.unwrap();
    // Must be -1 (not 1). Kills the "delete -" mutant on unwrap_or(-1).
    assert_eq!(output.exit_code, -1);
}

// Kills shell.rs:55 — timeout Duration * 2 replaced with + 2.
// With operation_timeout_secs=3: * 2 = 6s, + 2 = 5s.
// Mock delays 5.5s. With * 2 (6s): 5.5 < 6 → command completes (success).
// With + 2 (5s): 5.5 > 5 → timeout. We assert success to kill the + mutant.
#[tokio::test]
async fn shell_timeout_duration_kills_plus_mutant() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>TO2-SHELL</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Command execute
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>TO2-CMD</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Receive: delayed 5500ms, returns Done (completes within 6s but not 5s)
    Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(
                        r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                            <rsp:CommandState CommandId="TO2-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                                <rsp:ExitCode>0</rsp:ExitCode>
                            </rsp:CommandState>
                        </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
                    )
                    .set_delay(std::time::Duration::from_millis(5500)),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup (signal + delete)
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let config = WinrmConfig {
        port: Some(port),
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        connect_timeout_secs: 30,
        operation_timeout_secs: 3, // * 2 = 6s timeout, + 2 = 5s
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let result = shell.run_command("slow", &[]).await;

    // With * 2 = 6s: 5.5s < 6s → success (correct)
    // With + 2 = 5s: 5.5s > 5s → timeout (mutant killed by this assertion)
    assert!(
        result.is_ok(),
        "should complete within 6s timeout (* 2), got: {:?}",
        result.err()
    );
    assert_eq!(result.unwrap().exit_code, 0);
}

// Kills shell.rs:55 — timeout Duration * 2 replaced with / 2.
// With operation_timeout_secs=4: * 2 = 8s, / 2 = 2s.
// Mock returns instantly. With * 2 (8s): completes fine. With / 2 (2s): should still
// complete since response is instant. BUT with operation_timeout_secs=1: / 2 = 0s.
// A 0-second tokio timeout fires immediately before any I/O completes.
// So use operation_timeout_secs=1 and instant response: * 2 = 2s → success,
// / 2 = 0s → immediate timeout.
#[tokio::test]
async fn shell_timeout_duration_kills_div_mutant() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>TO3-SHELL</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Command execute
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>TO3-CMD</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Receive: immediate response with Done + exit code
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:CommandState CommandId="TO3-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>0</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let config = WinrmConfig {
        port: Some(port),
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        connect_timeout_secs: 30,
        operation_timeout_secs: 1, // * 2 = 2s (ample), / 2 = 0s (instant timeout)
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let result = shell.run_command("fast", &[]).await;

    // With * 2 = 2s: instant response → success (correct)
    // With / 2 = 0s: 0-second timeout fires before I/O → Timeout (mutant killed)
    assert!(
        result.is_ok(),
        "instant response should succeed with 2s timeout, got: {:?}",
        result.err()
    );
}

// Kills shell.rs:208 — Drop body → () and delete ! in condition.
// Uses tracing-test to capture log output and verify the warning is emitted
// when a shell is dropped without close.
#[tracing_test::traced_test]
#[tokio::test]
async fn shell_drop_without_close_emits_warning() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>DROP-WARN</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup (for any requests)
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();

    {
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        assert_eq!(shell.shell_id(), "DROP-WARN");
        // Drop shell without calling close()
    }

    // Kills "replace drop body with ()" — the warning would not be emitted.
    // Kills "delete !" — the condition becomes `if self.closed` which is false,
    // so the warning would NOT be emitted for unclosed shells (and WOULD for closed ones).
    assert!(logs_contain("shell dropped without close"));
}

// Verify that a properly closed shell does NOT emit the drop warning.
// This kills the "delete !" mutant: with `if self.closed` (instead of `if !self.closed`),
// a closed shell would emit the warning (wrong), and an unclosed one would not.
#[tracing_test::traced_test]
#[tokio::test]
async fn shell_close_does_not_emit_drop_warning() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>DROP-OK</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Delete shell
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    shell.close().await.unwrap();

    // After close, the drop should NOT warn.
    // Kills "delete !" mutant: `if self.closed` would warn for closed shell.
    assert!(!logs_contain("shell dropped without close"));
}

// Kills shell.rs:62 — resource_uri() returning "" or "xyzzy"
#[tokio::test]
async fn resource_uri_matches_default_cmd() {
    let server = MockServer::start().await;
    let port = server.address().port();

    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-URI</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    assert!(
        shell.resource_uri().contains("cmd"),
        "resource_uri should contain 'cmd', got: {}",
        shell.resource_uri()
    );
}

// Kills shell.rs:255 — start_command_with_id returning Ok("") or Ok("xyzzy")
#[tokio::test]
async fn start_command_with_id_returns_server_command_id() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-WCID</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Execute command (returns a specific command ID)
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>MY-CMD-ID</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let cmd_id = shell
        .start_command_with_id("test", &[], "MY-CMD-ID")
        .await
        .unwrap();
    assert_eq!(cmd_id, "MY-CMD-ID");
}

/// Input for the shell itself (an empty command id, or the shell's own id)
/// goes out in the PSRP form, with no `CommandId` on the stream; input for a
/// command names it.
#[tokio::test]
async fn send_input_psrp_path_when_command_id_is_shell_id() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Reconnect a PSRP shell (uses powershell resource URI)
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client
        .reconnect_shell(
            "127.0.0.1",
            "PSRP-SHELL",
            crate::soap::namespaces::RESOURCE_URI_PSRP,
        )
        .await
        .unwrap();
    // Send input with command_id == shell_id → takes PSRP path
    shell
        .send_input("PSRP-SHELL", b"data", false)
        .await
        .unwrap();
    // Send input with empty command_id → also takes PSRP path
    shell.send_input("", b"data", false).await.unwrap();
    // A real command id is named on the stream.
    shell.send_input("CMD-1", b"data", false).await.unwrap();

    let sends: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| String::from_utf8_lossy(&request.body).into_owned())
        .filter(|body| body.contains("/shell/Send"))
        .collect();
    assert_eq!(sends.len(), 3);
    assert!(!sends[0].contains("CommandId="), "{}", sends[0]);
    assert!(!sends[1].contains("CommandId="), "{}", sends[1]);
    assert!(sends[2].contains("CommandId=\"CMD-1\""), "{}", sends[2]);
}

// Kills shell.rs:302 — receive_next conditional (|| → && and == → !=)
#[tokio::test]
async fn receive_next_with_real_command_id() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Shell create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-RECV</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Receive output
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stdout" CommandId="RECV-CMD">YWJD</rsp:Stream>
                    <rsp:CommandState CommandId="RECV-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>0</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Cleanup
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let output = shell.receive_next("RECV-CMD").await.unwrap();
    assert!(output.done);
    assert!(!output.stdout.is_empty());
}

#[tokio::test]
async fn shell_send_input_posts_to_endpoint() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Send
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    shell.send_input("CMD-1", b"hello", true).await.unwrap();
}

#[tokio::test]
async fn shell_signal_ctrl_c_posts_to_endpoint() {
    let server = MockServer::start().await;
    let port = server.address().port();

    // Create
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

    // Signal
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    shell.signal_ctrl_c("CMD-1").await.unwrap();
}

#[tokio::test]
async fn shell_run_command_with_cancel_returns_cancelled_when_pre_cancelled() {
    let server = MockServer::start().await;
    let port = server.address().port();
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let token = tokio_util::sync::CancellationToken::new();
    token.cancel();
    let err = shell
        .run_command_with_cancel("ipconfig", &[], token)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "got: {err}");
}

#[tokio::test]
async fn shell_run_powershell_with_cancel_returns_cancelled_when_pre_cancelled() {
    let server = MockServer::start().await;
    let port = server.address().port();
    Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;

    let client = WinrmClient::new(basic_config(port), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let token = tokio_util::sync::CancellationToken::new();
    token.cancel();
    let err = shell
        .run_powershell_with_cancel("Get-Date", token)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "got: {err}");
}

// --- TimedOut fault on Receive is an empty poll ---

const TIMED_OUT_FAULT: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault>
        <s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>
        <s:Reason><s:Text xml:lang="en-US">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason>
    </s:Fault></s:Body></s:Envelope>"#;

const DONE_OK: &str = r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
        <rsp:Stream Name="stdout" CommandId="TC">b2s=</rsp:Stream>
        <rsp:CommandState CommandId="TC" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
            <rsp:ExitCode>3</rsp:ExitCode>
        </rsp:CommandState>
    </rsp:ReceiveResponse></s:Body></s:Envelope>"#;

async fn mount_ok(server: &MockServer, body: &'static str, n: u64) {
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .up_to_n_times(n)
        .mount(server)
        .await;
}

async fn mount_open_shell_and_command(server: &MockServer) {
    mount_ok(
            server,
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>TS</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            1,
        )
        .await;
    mount_ok(
            server,
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>TC</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            1,
        )
        .await;
}

#[test]
fn run_command_deadline_secs_saturates() {
    assert_eq!(super::run_command_deadline_secs(60), 120);
    assert_eq!(super::run_command_deadline_secs(0), 0);
    assert_eq!(super::run_command_deadline_secs(u64::MAX / 2 + 1), u64::MAX);
}

#[tokio::test]
async fn shell_run_command_deadline_saturates_for_huge_operation_timeout() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_ok(&server, DONE_OK, 1).await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;
    let config = WinrmConfig {
        operation_timeout_secs: u64::MAX / 2 + 1,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    assert_eq!(shell.run_command("x", &[]).await.unwrap().exit_code, 3);
}

#[tokio::test]
async fn shell_run_command_keeps_polling_through_timed_out_faults() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    mount_ok(&server, DONE_OK, 1).await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let out = shell.run_command("slow", &[]).await.unwrap();
    assert_eq!(out.stdout, b"ok");
    assert_eq!(out.exit_code, 3);
}

#[tokio::test]
async fn shell_run_command_paces_a_server_answering_receive_instantly() {
    use std::time::{Duration, Instant};
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT))
        .up_to_n_times(6)
        .mount(&server)
        .await;
    mount_ok(&server, DONE_OK, 1).await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let started = Instant::now();
    let out = shell.run_command("x", &[]).await.unwrap();
    let took = started.elapsed();
    assert_eq!(out.exit_code, 3);
    // 50 + 100 + 200 + 400 ms after the 3rd to 6th quick empty polls.
    assert!(
        took >= Duration::from_millis(700) && took < Duration::from_secs(5),
        "{took:?}"
    );
}

/// Output on either stream is progress: a command that answers at once with
/// output, poll after poll, is not paced.
#[tokio::test]
async fn shell_run_command_does_not_pace_polls_that_bring_output() {
    use std::time::{Duration, Instant};
    const STDOUT_ONLY: &str = r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
        <rsp:Stream Name="stdout" CommandId="TC">YQ==</rsp:Stream>
        </rsp:ReceiveResponse></s:Body></s:Envelope>"#;
    const STDERR_ONLY: &str = r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
        <rsp:Stream Name="stderr" CommandId="TC">YQ==</rsp:Stream>
        </rsp:ReceiveResponse></s:Body></s:Envelope>"#;
    for (stream, poll) in [("stdout", STDOUT_ONLY), ("stderr", STDERR_ONLY)] {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_ok(&server, poll, 9).await;
        mount_ok(&server, DONE_OK, 1).await;
        mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let started = Instant::now();
        let out = shell.run_command("x", &[]).await.unwrap();
        let took = started.elapsed();
        assert_eq!(out.exit_code, 3, "{stream}");
        // Paced as if empty, the nine polls would add 3.55 s.
        assert!(took < Duration::from_secs(3), "{stream}: {took:?}");
    }
}

/// Output of exactly `max_output_bytes` is within the limit.
#[tokio::test]
async fn shell_run_command_accepts_output_of_exactly_max_output_bytes() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_ok(&server, DONE_OK, 1).await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;
    let config = WinrmConfig {
        max_output_bytes: Some(2),
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let out = shell.run_command("x", &[]).await.unwrap();
    assert_eq!(out.stdout, b"ok");
}

#[tokio::test]
async fn shell_run_command_paces_an_exit_code_without_done() {
    use std::time::{Duration, Instant};
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    // Answered at once, with an exit code but no Done state.
    mount_ok(
        &server,
        "<s:Envelope><s:Body><rsp:ReceiveResponse>\
             <rsp:ExitCode>5</rsp:ExitCode></rsp:ReceiveResponse></s:Body></s:Envelope>",
        6,
    )
    .await;
    mount_ok(&server, DONE_OK, 1).await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let started = Instant::now();
    let out = shell.run_command("x", &[]).await.unwrap();
    let took = started.elapsed();
    assert_eq!(out.exit_code, 3);
    // 50 + 100 + 200 + 400 ms after the 3rd to 6th quick polls.
    assert!(
        took >= Duration::from_millis(700) && took < Duration::from_secs(5),
        "{took:?}"
    );
}

#[tokio::test]
async fn shell_run_command_silent_forever_ends_in_the_outer_timeout() {
    // Each Receive is answered with TimedOut after a short wait, as a real
    // host does after OperationTimeout; the 2 x operation_timeout deadline
    // is what ends the call.
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_string(TIMED_OUT_FAULT)
                .set_delay(std::time::Duration::from_millis(250)),
        )
        .mount(&server)
        .await;

    let config = WinrmConfig {
        operation_timeout_secs: 1,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let err = shell.run_command("slow", &[]).await.unwrap_err();
    assert!(matches!(err, WinrmError::Timeout(2)), "got {err:?}");
}

/// Number of terminate signals the server has received.
async fn terminate_count(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| String::from_utf8_lossy(&r.body).contains("signal/terminate"))
        .count()
}

/// Route Receive to `receive` and Signal to an empty answer, after the
/// shell and command have been mounted.
async fn mount_receive_and_signal(server: &MockServer, receive: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(body_string_contains("windows/shell/Receive"))
        .respond_with(receive)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("signal/terminate"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn shell_run_command_terminates_the_command_past_max_output_bytes() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    // 5 bytes of stdout, still running.
    mount_receive_and_signal(
        &server,
        ResponseTemplate::new(200).set_body_string(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="TC">aGVsbG8=</rsp:Stream>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
        ),
    )
    .await;
    let config = WinrmConfig {
        max_output_bytes: Some(4),
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let err = shell.run_command("x", &[]).await.unwrap_err();

    match err {
        WinrmError::OutputLimit { kind, limit } => {
            assert_eq!((kind, limit), (crate::OutputKind::CommandOutput, 4));
            assert_eq!(kind.to_string(), "command output");
        }
        other => panic!("got {other:?}"),
    }
    assert_eq!(terminate_count(&server).await, 1);
}

#[tokio::test]
async fn shell_run_command_terminates_the_command_on_its_deadline() {
    use std::time::{Duration, Instant};
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_receive_and_signal(
        &server,
        ResponseTemplate::new(200)
            .set_body_string(DONE_OK)
            .set_delay(Duration::from_secs(3)),
    )
    .await;
    let config = WinrmConfig {
        operation_timeout_secs: 1,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let started = Instant::now();
    let err = shell.run_command("x", &[]).await.unwrap_err();

    assert!(matches!(err, WinrmError::Timeout(2)), "got {err:?}");
    assert_eq!(terminate_count(&server).await, 1);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn shell_run_command_deadline_returns_when_the_terminate_hangs() {
    use std::time::{Duration, Instant};
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    // Receive and Signal both outlast the deadline and the clean-up
    // budget: the original error comes back after about 3 s.
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(DONE_OK)
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&server)
        .await;
    let config = WinrmConfig {
        operation_timeout_secs: 1,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let started = Instant::now();
    let err = shell.run_command("x", &[]).await.unwrap_err();

    assert!(matches!(err, WinrmError::Timeout(2)), "got {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn shell_run_command_keeps_its_error_when_a_hook_refuses_the_terminate() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_receive_and_signal(
        &server,
        ResponseTemplate::new(200).set_body_string(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="TC">aGVsbG8=</rsp:Stream>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
        ),
    )
    .await;
    let config = WinrmConfig {
        max_output_bytes: Some(4),
        ..basic_config(server.address().port())
    };
    let refused = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&refused);
    let client = WinrmClient::builder(config)
        .credentials(test_creds())
        .before_send_with(move |req| {
            let signal = req.kind() == crate::RequestKind::Signal;
            if signal {
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            !signal
        })
        .build()
        .unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let err = shell.run_command("x", &[]).await.unwrap_err();

    assert!(
        matches!(&err, WinrmError::OutputLimit { limit: 4, .. }),
        "got {err:?}"
    );
    assert_eq!(terminate_count(&server).await, 0);
    // One attempt: no retry and no second terminate.
    assert_eq!(refused.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn shell_run_command_sends_no_terminate_when_polling_fails() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_receive_and_signal(
        &server,
        ResponseTemplate::new(500).set_body_string(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault>
                <s:Code><s:Value>s:Receiver</s:Value></s:Code>
                <s:Reason><s:Text xml:lang="en-US">receive failed</s:Text></s:Reason>
                </s:Fault></s:Body></s:Envelope>"#,
        ),
    )
    .await;
    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let err = shell.run_command("x", &[]).await.unwrap_err();

    assert!(matches!(err, WinrmError::Soap(_)), "got {err:?}");
    assert_eq!(terminate_count(&server).await, 0);
}

#[tokio::test]
async fn shell_run_command_sends_one_terminate_after_done() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_receive_and_signal(&server, ResponseTemplate::new(200).set_body_string(DONE_OK)).await;
    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let out = shell.run_command("x", &[]).await.unwrap();

    assert_eq!(out.exit_code, 3);
    assert_eq!(terminate_count(&server).await, 1);
}

#[tokio::test]
async fn shell_run_command_with_cancel_terminates_the_command() {
    use std::time::Duration;
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_receive_and_signal(
        &server,
        ResponseTemplate::new(200)
            .set_body_string(DONE_OK)
            .set_delay(Duration::from_secs(2)),
    )
    .await;
    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let token = tokio_util::sync::CancellationToken::new();
    let canceller = {
        let token = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            token.cancel();
        })
    };

    let err = shell
        .run_command_with_cancel("x", &[], token)
        .await
        .unwrap_err();
    canceller.await.unwrap();

    assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
    assert_eq!(terminate_count(&server).await, 1);
}

#[tokio::test]
async fn receive_next_timed_out_fault_is_an_empty_poll() {
    let server = MockServer::start().await;
    mount_ok(
            &server,
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>TS</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            1,
        )
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mount_ok(&server, DONE_OK, 1).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let first = shell.receive_next("TC").await.unwrap();
    assert!(first.stdout.is_empty() && first.stderr.is_empty() && !first.done);
    assert_eq!(first.exit_code, None);
    let second = shell.receive_next("TC").await.unwrap();
    assert_eq!(second.stdout, b"ok");
    assert!(second.done);
}

/// Mount Create, Execute, then three Receives: a `#< CLIXML` marker with the
/// start of a document cut mid-escape, a `TimedOut` fault, and the rest of
/// the document with `Done`; then a catch-all for Signal/Delete.
async fn mount_clixml_split_by_timed_out_fault(server: &MockServer) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    mount_open_shell_and_command(server).await;
    let part = |bytes: &[u8], state: &str| {
        format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stderr" CommandId="TC">{}</rsp:Stream>{state}</rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            b64.encode(bytes)
        )
    };
    let running = r#"<rsp:CommandState CommandId="TC" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>"#;
    let done = r#"<rsp:CommandState CommandId="TC" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>1</rsp:ExitCode></rsp:CommandState>"#;
    let first = part(
        b"#< CLIXML\r\n<Objs><S S=\"Error\">denied_x000D__x000A",
        running,
    );
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(first))
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT))
        .up_to_n_times(1)
        .mount(server)
        .await;
    let last = part(b"_</S></Objs>", done);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(last))
        .up_to_n_times(1)
        .mount(server)
        .await;
    mount_ok(server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;
}

#[tokio::test]
async fn shell_run_command_decodes_clixml_split_by_a_timed_out_poll() {
    let server = MockServer::start().await;
    mount_clixml_split_by_timed_out_fault(&server).await;
    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let out = shell.run_command("powershell.exe", &[]).await.unwrap();
    // Decoded exactly once, no raw XML, and the empty poll lost nothing.
    assert_eq!(String::from_utf8_lossy(&out.stderr), "denied\r\n");
    assert_eq!(out.exit_code, 1);
}

#[tokio::test]
async fn receive_next_decodes_clixml_split_by_a_timed_out_poll() {
    let server = MockServer::start().await;
    mount_clixml_split_by_timed_out_fault(&server).await;
    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let cmd_id = shell.start_command("powershell.exe", &[]).await.unwrap();
    let mut stderr = Vec::new();
    let mut polls = 0;
    loop {
        let chunk = shell.receive_next(&cmd_id).await.unwrap();
        polls += 1;
        stderr.extend(chunk.stderr);
        if chunk.done {
            break;
        }
    }
    assert_eq!(polls, 3, "partial document, empty poll, then the rest");
    assert_eq!(String::from_utf8_lossy(&stderr), "denied\r\n");
}

#[tokio::test]
async fn cleanup_requests_go_through_while_data_slots_are_full() {
    use std::time::Duration;
    let server = MockServer::start().await;
    let _fake = crate::test_ntlm_server::FakeNtlmServer::mount(&server).await;
    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        port: Some(server.address().port()),
        operation_timeout_secs: 10,
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(
        config,
        WinrmCredentials::new(
            crate::test_ntlm_server::USER,
            crate::test_ntlm_server::PASS,
            "",
        ),
    )
    .unwrap();
    let host = server.address().ip().to_string();
    let _held = client
        .transport
        .host_slots(&host)
        .0
        .try_acquire_many_owned(32)
        .unwrap();
    let quick = Duration::from_secs(2);
    tokio::time::timeout(quick, client.signal_terminate(&host, "S", "C"))
        .await
        .expect("signal waited")
        .unwrap();
    let shell = super::Shell::new(&client, host.clone(), "S".into());
    tokio::time::timeout(quick, shell.signal_ctrl_c("C"))
        .await
        .expect("ctrl_c waited")
        .unwrap();
    tokio::time::timeout(quick, shell.close())
        .await
        .expect("delete waited")
        .unwrap();
    // Control: a data request does wait.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            client.receive_output(&host, "S", "C")
        )
        .await
        .is_err()
    );
}

/// A Receive on a PSRP shell asks for stdout alone, under the `CommandId` of
/// the pipeline, or under none when the caller polls the runspace pool
/// itself (an empty id, or the shell's own).
#[tokio::test]
async fn receive_next_on_a_psrp_shell_asks_for_stdout_only() {
    let server = MockServer::start().await;
    let stdout = |b64: &str| {
        ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout">{b64}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"#
        ))
    };
    Mock::given(method("POST"))
        .and(body_string_contains(
            "<rsp:DesiredStream>stdout</rsp:DesiredStream>",
        ))
        .respond_with(stdout("cG9vbA=="))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(
            r#"<rsp:DesiredStream CommandId="PIPE-1">stdout</rsp:DesiredStream>"#,
        ))
        .respond_with(stdout("cGlwZQ=="))
        .expect(1)
        .mount(&server)
        .await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client
        .reconnect_shell(
            "127.0.0.1",
            "PSRP-SHELL",
            crate::soap::namespaces::RESOURCE_URI_PSRP,
        )
        .await
        .unwrap();
    for id in ["", "PSRP-SHELL"] {
        let out = shell.receive_next(id).await.unwrap();
        assert_eq!(out.stdout, b"pool", "{id:?}");
        assert!(!out.done);
    }
    let out = shell.receive_next("PIPE-1").await.unwrap();
    assert_eq!(out.stdout, b"pipe");
    shell.close().await.unwrap();
}

/// A fault with `subcode`, as a `500` answer.
fn fault(subcode: &str) -> ResponseTemplate {
    ResponseTemplate::new(500).set_body_string(format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault>
        <s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>{subcode}</s:Value></s:Subcode></s:Code>
        <s:Reason><s:Text xml:lang="en-US">Refused.</s:Text></s:Reason>
    </s:Fault></s:Body></s:Envelope>"#
    ))
}

/// `disconnect` consumes the shell: when the server refuses it, the shell is
/// deleted, once, and the error returned is the one of the Disconnect, also
/// when the Delete fails in turn.
#[tokio::test]
async fn a_refused_disconnect_deletes_the_shell_and_returns_its_error() {
    use crate::soap::namespaces::{ACTION_DELETE, ACTION_DISCONNECT};

    for delete in [
        ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        fault("w:InvalidSelectors"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_DISCONNECT))
            .respond_with(fault("w:UnsupportedFeature"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_DELETE))
            .and(body_string_contains("SH-KEPT"))
            .respond_with(delete)
            .expect(1)
            .mount(&server)
            .await;
        mount_ok(
            &server,
            r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-KEPT</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            1,
        )
        .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let err = shell.disconnect().await.unwrap_err();
        assert!(
            matches!(
                &err,
                WinrmError::Soap(crate::error::SoapError::Fault { code, .. })
                    if code == "w:UnsupportedFeature"
            ),
            "{err:?}"
        );
        // The server checks, when dropped, that it saw one Disconnect and
        // one Delete.
        drop(server);
    }
}

/// A Disconnect whose answer is refused has failed like one the server
/// refuses, whatever the server did: the shell is deleted, once, and the
/// error is the one of the Disconnect. Returning without the Delete would
/// leave a shell nobody holds the id of.
#[tokio::test]
async fn a_disconnect_answered_by_what_is_no_answer_deletes_the_shell() {
    use crate::soap::namespaces::{ACTION_DELETE, ACTION_DISCONNECT};

    for answer in ["", "OK", "<s:Envelope><s:Body>"] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_DISCONNECT))
            .respond_with(ResponseTemplate::new(200).set_body_string(answer))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_DELETE))
            .and(body_string_contains("SH-KEPT"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        mount_ok(
            &server,
            r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-KEPT</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            1,
        )
        .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let err = shell.disconnect().await.unwrap_err();
        assert!(
            matches!(
                &err,
                WinrmError::Soap(crate::error::SoapError::ParseError(_))
            ),
            "{answer:?}: {err:?}"
        );
        drop(server);
    }
}

#[tokio::test]
async fn shell_run_command_uses_custom_resource_uri_for_execute_receive_and_terminate() {
    use crate::soap::envelope::request_action;
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_DELETE, ACTION_RECEIVE, ACTION_RECONNECT, ACTION_SIGNAL,
        RESOURCE_URI_CMD,
    };

    const CUSTOM_URI: &str = "http://schemas.example.com/custom/shell";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECONNECT))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>TC</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(DONE_OK))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_SIGNAL))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_DELETE))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client
        .reconnect_shell("127.0.0.1", "CUSTOM-SH", CUSTOM_URI)
        .await
        .unwrap();
    let out = shell.run_command("echo", &["ok"]).await.unwrap();
    assert_eq!(out.stdout, b"ok");
    assert_eq!(out.exit_code, 3);
    shell.close().await.unwrap();

    let bodies: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|r| String::from_utf8(r.body).unwrap())
        .collect();
    let actions: Vec<Option<&str>> = bodies.iter().map(|b| request_action(b)).collect();
    assert_eq!(
        actions,
        [
            Some(ACTION_RECONNECT),
            Some(ACTION_COMMAND),
            Some(ACTION_RECEIVE),
            Some(ACTION_SIGNAL),
            Some(ACTION_DELETE),
        ]
    );
    let expected_uri =
        format!(r#"<wsman:ResourceURI s:mustUnderstand="true">{CUSTOM_URI}</wsman:ResourceURI>"#);
    for body in &bodies {
        assert!(body.contains(&expected_uri), "{body}");
        assert!(!body.contains(RESOURCE_URI_CMD), "{body}");
    }
}

#[tokio::test]
async fn signal_ctrl_c_on_custom_non_psrp_shell_uses_custom_uri_and_cmd_code() {
    use crate::soap::namespaces::{
        ACTION_SIGNAL, RESOURCE_URI_CMD, SIGNAL_CTRL_C, SIGNAL_PSRP_CTRL_C,
    };

    const CUSTOM_URI: &str = "http://schemas.example.com/custom/shell";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_SIGNAL))
        .and(body_string_contains(CUSTOM_URI))
        .and(body_string_contains(SIGNAL_CTRL_C))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .expect(1)
        .mount(&server)
        .await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client
        .reconnect_shell("127.0.0.1", "CUSTOM-SH", CUSTOM_URI)
        .await
        .unwrap();
    shell.signal_ctrl_c("CMD-CUSTOM").await.unwrap();
    shell.close().await.unwrap();

    let signals: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|r| String::from_utf8(r.body).unwrap())
        .filter(|body| body.contains(ACTION_SIGNAL))
        .collect();
    assert_eq!(signals.len(), 1);
    assert!(signals[0].contains(CUSTOM_URI), "{}", signals[0]);
    assert!(signals[0].contains(SIGNAL_CTRL_C), "{}", signals[0]);
    assert!(!signals[0].contains(RESOURCE_URI_CMD), "{}", signals[0]);
    assert!(!signals[0].contains(SIGNAL_PSRP_CTRL_C), "{}", signals[0]);
}

#[tokio::test]
async fn send_input_on_non_psrp_shell_preserves_end_of_stream_even_for_empty_or_shell_id() {
    let server = MockServer::start().await;
    mount_ok(
        &server,
        "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-CMD-INP</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        1,
    )
    .await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    shell.send_input("", b"eof1", true).await.unwrap();
    shell.send_input("SH-CMD-INP", b"eof2", true).await.unwrap();
    shell.close().await.unwrap();

    let sends: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|body| body.contains("/shell/Send"))
        .collect();
    assert_eq!(sends.len(), 2);
    assert!(sends[0].contains(r#"CommandId="""#), "{}", sends[0]);
    assert!(sends[0].contains(r#"End="true""#), "{}", sends[0]);
    assert!(
        sends[1].contains(r#"CommandId="SH-CMD-INP""#),
        "{}",
        sends[1]
    );
    assert!(sends[1].contains(r#"End="true""#), "{}", sends[1]);
}

#[tokio::test]
async fn disconnect_fallback_delete_is_bounded_by_cleanup_budget() {
    use crate::soap::namespaces::{ACTION_DELETE, ACTION_DISCONNECT};
    use std::time::{Duration, Instant};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_DISCONNECT))
        .respond_with(fault("w:UnsupportedFeature"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_DELETE))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<s:Envelope><s:Body/></s:Envelope>")
                .set_delay(Duration::from_secs(30)),
        )
        .expect(1)
        .mount(&server)
        .await;
    mount_ok(
        &server,
        "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-BUDGET</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        1,
    )
    .await;

    let config = WinrmConfig {
        operation_timeout_secs: 1,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    let started = Instant::now();
    let err = shell.disconnect().await.unwrap_err();
    assert!(
        matches!(
            &err,
            WinrmError::Soap(crate::error::SoapError::Fault { code, .. })
                if code == "w:UnsupportedFeature"
        ),
        "{err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "fallback delete should be bounded by cleanup_budget (1 s), took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn shell_debug_redacts_secrets_and_shows_metadata() {
    let server = MockServer::start().await;
    mount_ok(
        &server,
        "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-DBG</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        1,
    )
    .await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let creds = WinrmCredentials::new("admin", "SHELL-SECRET-PW", "CORP");
    let client = WinrmClient::new(basic_config(server.address().port()), creds).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let dbg = format!("{shell:?}");
    assert!(dbg.contains("Shell"), "{dbg}");
    assert!(dbg.contains("SH-DBG"), "{dbg}");
    assert!(dbg.contains("windows/shell/cmd"), "{dbg}");
    assert!(!dbg.contains("SHELL-SECRET-PW"), "{dbg}");
    shell.close().await.unwrap();
}

#[tokio::test]
async fn shell_rejects_illegal_xml_1_0_chars_before_sending() {
    use crate::soap::namespaces::ACTION_COMMAND;

    let server = MockServer::start().await;
    mount_ok(
        &server,
        "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-XML</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        1,
    )
    .await;
    mount_ok(&server, "<s:Envelope><s:Body/></s:Envelope>", u64::MAX).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    assert!(matches!(
        shell.run_command("bad\0cmd", &[]).await,
        Err(WinrmError::Config(_))
    ));
    assert!(matches!(
        shell.start_command("ok", &["bad\x08arg"]).await,
        Err(WinrmError::Config(_))
    ));
    assert!(matches!(
        shell.start_command_with_id("ok", &[], "id\x0B").await,
        Err(WinrmError::Config(_))
    ));
    shell.close().await.unwrap();

    let commands = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| String::from_utf8_lossy(&r.body).contains(ACTION_COMMAND))
        .count();
    assert_eq!(commands, 0);
}

#[tokio::test]
async fn shell_run_powershell_streams_large_script_over_stdin() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-BIG</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-BIG</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_SEND))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;
    let clixml = b"#< CLIXML\r\n<Objs><S S=\"Error\">boom_x000D__x000A_</S></Objs>";
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="CMD-BIG">{}</rsp:Stream>
                <rsp:Stream Name="stderr" CommandId="CMD-BIG">{}</rsp:Stream>
                <rsp:CommandState CommandId="CMD-BIG" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>3</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            B64.encode(b"caf\xc3\xa9\n"),
            B64.encode(clixml),
        )))
        .mount(&server)
        .await;
    for action in [ACTION_SIGNAL, ACTION_DELETE] {
        Mock::given(method("POST"))
            .and(body_string_contains(action))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;
    }

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let script = format!("# {}\nWrite-Output 'caf\u{00e9}'", "x".repeat(20_000));

    let out = shell.run_powershell(&script).await.unwrap();
    assert_eq!(out.exit_code, 3);
    assert_eq!(out.stdout, "caf\u{00e9}\n".as_bytes());
    assert_eq!(String::from_utf8_lossy(&out.stderr), "boom\r\n");

    // Pre-cancelled token on a large script sends nothing.
    let cancel = crate::CancellationToken::new();
    cancel.cancel();
    let cancelled = shell.run_powershell_with_cancel(&script, cancel).await;
    assert!(matches!(cancelled, Err(WinrmError::Cancelled)));

    shell.close().await.unwrap();

    let requests = server.received_requests().await.unwrap();
    let bodies: Vec<String> = requests
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    let cmd = bodies
        .iter()
        .find(|b| b.contains(ACTION_COMMAND))
        .expect("Command sent");
    assert!(
        cmd.contains("<rsp:Arguments>-Command</rsp:Arguments>"),
        "{cmd}"
    );
    assert!(cmd.contains("<rsp:Arguments>-</rsp:Arguments>"), "{cmd}");
    assert!(!cmd.contains("-EncodedCommand"), "{cmd}");

    let sends: Vec<&String> = bodies.iter().filter(|b| b.contains(ACTION_SEND)).collect();
    assert_eq!(sends.len(), 1);
    assert!(sends[0].contains(r#"End="true""#), "{}", sends[0]);
    let stream_b64 = sends[0]
        .split_once(r#"End="true">"#)
        .unwrap()
        .1
        .split_once("</rsp:Stream>")
        .unwrap()
        .0;
    let decoded = B64.decode(stream_b64).unwrap();
    assert_eq!(decoded, format!("{script}\r\n\r\n").into_bytes());
}

#[tokio::test]
async fn shell_run_command_with_cancel_bounds_hanging_terminate() {
    use std::time::{Duration, Instant};

    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(DONE_OK)
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&server)
        .await;

    let config = WinrmConfig {
        operation_timeout_secs: 1,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let token = crate::CancellationToken::new();
    let trigger = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        trigger.cancel();
    });

    let started = Instant::now();
    let err = shell
        .run_command_with_cancel("hang", &[], token)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
    // 100 ms until cancel + 1 s cleanup budget for hanging Signal.
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "terminate was not bounded: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn shell_run_powershell_with_cancel_terminates_short_and_large_scripts() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use std::time::Duration;

    let large = format!("# {}\nStart-Sleep 60", "p".repeat(20_000));
    for script in ["Start-Sleep 60", large.as_str()] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-C</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-C</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(DONE_OK)
                    .set_delay(Duration::from_secs(5)),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SIGNAL))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let token = crate::CancellationToken::new();
        let trigger = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            trigger.cancel();
        });

        let err = shell
            .run_powershell_with_cancel(script, token)
            .await
            .unwrap_err();
        assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
        assert_eq!(terminate_count(&server).await, 1);
    }
}

#[tokio::test]
async fn shell_run_command_with_timeout_honours_zero_expiry_and_override() {
    use crate::soap::namespaces::ACTION_COMMAND;
    use std::time::Duration;

    // 1. Duration::ZERO returns Timeout(1) without sending Command.
    {
        let server = MockServer::start().await;
        mount_ok(
            &server,
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>TS</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            1,
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let err = shell
            .run_command_with_timeout("cmd", &[], Duration::ZERO)
            .await
            .unwrap_err();
        assert!(matches!(err, WinrmError::Timeout(1)), "got {err:?}");
        let cmds = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.body).contains(ACTION_COMMAND))
            .count();
        assert_eq!(cmds, 0);
    }

    // 2. Explicit short timeout terminates the command and rounds up to >= 1 s.
    {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(200)
                .set_body_string(DONE_OK)
                .set_delay(Duration::from_secs(5)),
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let err = shell
            .run_command_with_timeout("slow", &[], Duration::from_millis(150))
            .await
            .unwrap_err();
        assert!(matches!(err, WinrmError::Timeout(1)), "got {err:?}");
        assert_eq!(terminate_count(&server).await, 1);
    }

    // 3. Explicit timeout longer than 2 * operation_timeout_secs lets the command finish.
    {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(200)
                .set_body_string(DONE_OK)
                .set_delay(Duration::from_millis(2300)),
        )
        .await;
        let config = WinrmConfig {
            operation_timeout_secs: 1, // default Shell::run_command would time out at 2 s
            ..basic_config(server.address().port())
        };
        let client = WinrmClient::new(config, test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let out = shell
            .run_command_with_timeout("longer", &[], Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(out.stdout, b"ok");
        assert_eq!(out.exit_code, 3);
        assert_eq!(terminate_count(&server).await, 1);
    }
}

#[tokio::test]
async fn shell_run_powershell_with_timeout_handles_short_and_large_scripts() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use std::time::Duration;

    let large = format!("# {}\nWrite-Output 'ok'", "q".repeat(20_000));
    for script in ["Write-Output 'ok'", large.as_str()] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-PT</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-PT</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(DONE_OK))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SIGNAL))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let out = shell
            .run_powershell_with_timeout(script, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(out.stdout, b"ok");
        assert_eq!(out.exit_code, 3);
    }
}

// === CommandStream & StreamEvent tests ===

#[tokio::test]
async fn command_stream_yields_split_utf8_clixml_timed_out_and_exited() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;

    // Poll 1: w:TimedOut fault -> transparent empty poll.
    Mock::given(method("POST"))
        .and(body_string_contains("windows/shell/Receive"))
        .respond_with(ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // Poll 2: first 2 bytes of '€' (0xE2, 0x82) on stdout + incomplete CLIXML on stderr.
    let part1_out = B64.encode([0xE2_u8, 0x82]);
    let part1_err = B64.encode(b"#< CLIXML\r\n<Objs><S S=\"Error\">err-\xc3");
    Mock::given(method("POST"))
        .and(body_string_contains("windows/shell/Receive"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="TC">{part1_out}</rsp:Stream>
                <rsp:Stream Name="stderr" CommandId="TC">{part1_err}</rsp:Stream>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
        )))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // Poll 3: completing byte of '€' (0xAC) + " ok", completing CLIXML + 'é' (0xA9), Done + ExitCode 5.
    let part2_out = B64.encode([0xAC_u8, b' ', b'o', b'k']);
    let part2_err = B64.encode(b"\xa9</S></Objs>");
    Mock::given(method("POST"))
        .and(body_string_contains("windows/shell/Receive"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="TC">{part2_out}</rsp:Stream>
                <rsp:Stream Name="stderr" CommandId="TC">{part2_err}</rsp:Stream>
                <rsp:CommandState CommandId="TC" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>5</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
        )))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(body_string_contains("signal/terminate"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .mount(&server)
        .await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let mut stream = shell.stream_command("echo", &["hi"]).await.unwrap();
    assert_eq!(stream.command_id(), "TC");
    let dbg = format!("{stream:?}");
    assert!(dbg.contains("CommandStream") && dbg.contains("TC"), "{dbg}");

    let mut events = Vec::new();
    while let Some(ev) = stream.next().await.unwrap() {
        events.push(ev);
    }
    // Calling next() again after completion returns Ok(None) without more requests.
    assert_eq!(stream.next().await.unwrap(), None);
    // Calling terminate() after clean completion is a no-op (no duplicate signal).
    stream.terminate().await.unwrap();

    assert_eq!(
        events,
        vec![
            StreamEvent::Stdout("€ ok".into()),
            StreamEvent::Stderr("err-é".into()),
            StreamEvent::Exited(Some(5)),
        ]
    );
    assert_eq!(terminate_count(&server).await, 1);
}

#[tokio::test]
async fn command_stream_missing_exit_code_yields_exited_none() {
    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    mount_receive_and_signal(
        &server,
        ResponseTemplate::new(200).set_body_string(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:CommandState CommandId="TC" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"/>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
        ),
    )
    .await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let mut stream = shell.stream_command("noop", &[]).await.unwrap();
    assert_eq!(
        stream.next().await.unwrap(),
        Some(StreamEvent::Exited(None))
    );
    assert_eq!(stream.next().await.unwrap(), None);
    assert_eq!(terminate_count(&server).await, 1);
}

#[tokio::test]
async fn command_stream_paces_quick_empty_polls() {
    use std::time::{Duration, Instant};

    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    Mock::given(method("POST"))
        .and(body_string_contains("windows/shell/Receive"))
        .respond_with(ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT))
        .up_to_n_times(6)
        .mount(&server)
        .await;
    mount_receive_and_signal(&server, ResponseTemplate::new(200).set_body_string(DONE_OK)).await;

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let mut stream = shell.stream_command("quiet", &[]).await.unwrap();
    let started = Instant::now();
    let mut events = Vec::new();
    while let Some(ev) = stream.next().await.unwrap() {
        events.push(ev);
    }
    let elapsed = started.elapsed();
    assert_eq!(
        events,
        vec![
            StreamEvent::Stdout("ok".into()),
            StreamEvent::Exited(Some(3))
        ]
    );
    // 50 + 100 + 200 + 400 ms after 3rd..6th quick empty polls.
    assert!(
        elapsed >= Duration::from_millis(700) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn command_stream_enforces_timeout_cancel_and_max_output_bytes_with_terminate() {
    use std::time::Duration;

    // 1. Pre-elapsed timeout (Duration::ZERO) terminates immediately without calling Receive.
    {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(200)
                .set_body_string(DONE_OK)
                .set_delay(Duration::from_secs(5)),
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell
            .stream_command("slow", &[])
            .await
            .unwrap()
            .with_timeout(Duration::ZERO);
        let err = stream.next().await.unwrap_err();
        assert!(matches!(err, WinrmError::Timeout(1)), "got {err:?}");
        assert_eq!(stream.next().await.unwrap(), None);
        assert_eq!(terminate_count(&server).await, 1);
    }

    // 2. Mid-Receive cancellation terminates and returns Cancelled.
    {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(200)
                .set_body_string(DONE_OK)
                .set_delay(Duration::from_secs(5)),
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let token = crate::CancellationToken::new();
        let trigger = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.cancel();
        });
        let mut stream = shell
            .stream_command("slow", &[])
            .await
            .unwrap()
            .with_cancel(token)
            .with_timeout(Duration::from_secs(30));
        let err = stream.next().await.unwrap_err();
        assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
        assert_eq!(terminate_count(&server).await, 1);
    }

    // 3. Cancellation wakes up during PollPacer's 1 s backoff sleep promptly
    //    (proves sleep_bounded actually listens to cancel instead of waiting 1 s).
    {
        use std::time::Instant;

        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(500).set_body_string(TIMED_OUT_FAULT),
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let token = crate::CancellationToken::new();
        let trigger = token.clone();
        // Polls 1..2: 0 ms, poll 3: 50 ms, poll 4: 100 ms, poll 5: 200 ms,
        // poll 6: 400 ms -> at ~750 ms poll 7 enters an 800 ms sleep; cancel at
        // 850 ms must wake up well before 1550 ms.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(850)).await;
            trigger.cancel();
        });
        let started = Instant::now();
        let mut stream = shell
            .stream_command("spin", &[])
            .await
            .unwrap()
            .with_cancel(token);
        let err = stream.next().await.unwrap_err();
        let elapsed = started.elapsed();
        assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
        assert!(
            elapsed < Duration::from_millis(1350),
            "cancel did not wake PollPacer sleep promptly: {elapsed:?}"
        );
        assert_eq!(terminate_count(&server).await, 1);
    }

    // 4. max_output_bytes terminates command and returns OutputLimit.
    {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stdout" CommandId="TC">aGVsbG8=</rsp:Stream>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ),
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell
            .stream_command("noisy", &[])
            .await
            .unwrap()
            .with_max_output_bytes(Some(4));
        let err = stream.next().await.unwrap_err();
        assert!(
            matches!(
                err,
                WinrmError::OutputLimit {
                    kind: crate::OutputKind::CommandOutput,
                    limit: 4
                }
            ),
            "got {err:?}"
        );
        assert_eq!(stream.next().await.unwrap(), None);
        assert_eq!(terminate_count(&server).await, 1);
    }
}

#[tokio::test]
async fn command_stream_supports_send_input_ctrl_c_and_early_terminate() {
    use crate::soap::namespaces::{ACTION_SEND, ACTION_SIGNAL};

    let server = MockServer::start().await;
    mount_open_shell_and_command(&server).await;
    for action in [ACTION_SEND, ACTION_SIGNAL] {
        Mock::given(method("POST"))
            .and(body_string_contains(action))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;
    }

    let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();
    let stream = shell.stream_command("interactive", &[]).await.unwrap();
    stream.send_input(b"hello\n", true).await.unwrap();
    stream.signal_ctrl_c().await.unwrap();
    stream.terminate().await.unwrap();

    let bodies: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    assert!(bodies.iter().any(|b| b.contains(ACTION_SEND)));
    assert!(bodies.iter().any(|b| b.contains("signal/ctrl_c")));
    assert_eq!(terminate_count(&server).await, 1);
}

#[tokio::test]
async fn shell_stream_powershell_handles_short_large_and_early_exit_scripts() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let large = format!("# {}\nWrite-Output 'big'", "x".repeat(20_000));

    // 1. Short script -> -EncodedCommand; large script -> -Command - + Send.
    for (script, expect_stdin) in [("Write-Output 'small'", false), (large.as_str(), true)] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-SP</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-SP</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(DONE_OK))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SIGNAL))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell.stream_powershell(script).await.unwrap();
        let mut events = Vec::new();
        while let Some(ev) = stream.next().await.unwrap() {
            events.push(ev);
        }
        assert_eq!(
            events,
            vec![
                StreamEvent::Stdout("ok".into()),
                StreamEvent::Exited(Some(3))
            ]
        );
        let bodies: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .collect();
        let saw_send = bodies.iter().any(|b| b.contains(ACTION_SEND));
        assert_eq!(saw_send, expect_stdin);
    }

    // 2. Large script exiting early during Send delivers prefetched stdout/stderr/Exited.
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-EA</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-EA</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(ResponseTemplate::new(500).set_body_string(
                r#"<s:Envelope><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="en-US">The pipe has been ended.</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
            ))
            .mount(&server)
            .await;
        let clixml = b"#< CLIXML\r\n<Objs><S S=\"Error\">early-boom</S></Objs>";
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stdout" CommandId="CMD-EA">{}</rsp:Stream>
                    <rsp:Stream Name="stderr" CommandId="CMD-EA">{}</rsp:Stream>
                    <rsp:CommandState CommandId="CMD-EA" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>42</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
                B64.encode(b"early-out"),
                B64.encode(clixml),
            )))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SIGNAL))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell.stream_powershell(&large).await.unwrap();
        let mut events = Vec::new();
        while let Some(ev) = stream.next().await.unwrap() {
            events.push(ev);
        }
        assert_eq!(
            events,
            vec![
                StreamEvent::Stdout("early-out".into()),
                StreamEvent::Stderr("early-boom".into()),
                StreamEvent::Exited(Some(42)),
            ]
        );
        assert_eq!(terminate_count(&server).await, 1);
    }
}

#[tokio::test]
async fn command_stream_paces_zero_event_clixml_chunks_and_covers_edge_cases() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use std::time::{Duration, Instant};

    // 1. Zero-event CLIXML progress/whitespace chunks must NOT bypass PollPacer.
    {
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        let open_clixml = B64.encode(b"#< CLIXML\r\n<Objs>");
        let progress_only = B64.encode(b"<Obj S=\"progress\"><S>spin</S></Obj>");
        Mock::given(method("POST"))
            .and(body_string_contains("windows/shell/Receive"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stderr" CommandId="TC">{open_clixml}</rsp:Stream>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#
            )))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains("windows/shell/Receive"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stderr" CommandId="TC">{progress_only}</rsp:Stream>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#
            )))
            .up_to_n_times(5)
            .mount(&server)
            .await;
        mount_receive_and_signal(&server, ResponseTemplate::new(200).set_body_string(DONE_OK))
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell.stream_command("clixml-spin", &[]).await.unwrap();
        let started = Instant::now();
        let mut events = Vec::new();
        while let Some(ev) = stream.next().await.unwrap() {
            events.push(ev);
        }
        let elapsed = started.elapsed();
        assert_eq!(
            events,
            vec![
                StreamEvent::Stdout("ok".into()),
                StreamEvent::Exited(Some(3))
            ]
        );
        // 6 consecutive 0-event polls -> 50 + 100 + 200 + 400 ms = 750 ms backoff.
        assert!(
            elapsed >= Duration::from_millis(700),
            "0-event CLIXML chunks bypassed PollPacer: {elapsed:?}"
        );
    }

    // 2. Pre-cancelled token, mid-Receive timeout (alone and alongside an
    //    uncancelled token), Duration::MAX, transport error, and lone CLIXML
    //    marker flushed on Done.
    {
        // Pre-cancelled token terminates immediately without calling Receive.
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(&server, ResponseTemplate::new(200).set_body_string(DONE_OK))
            .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let tok = crate::CancellationToken::new();
        tok.cancel();
        let mut stream = shell
            .stream_command("pre", &[])
            .await
            .unwrap()
            .with_cancel(tok);
        assert!(matches!(stream.next().await, Err(WinrmError::Cancelled)));
        assert_eq!(terminate_count(&server).await, 1);
    }

    {
        // Timeout alone (no cancel) + timeout winning over uncancelled token.
        for with_cancel in [false, true] {
            let server = MockServer::start().await;
            mount_open_shell_and_command(&server).await;
            mount_receive_and_signal(
                &server,
                ResponseTemplate::new(200)
                    .set_body_string(DONE_OK)
                    .set_delay(Duration::from_secs(5)),
            )
            .await;
            let client =
                WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
            let shell = client.open_shell("127.0.0.1").await.unwrap();
            let mut stream = shell
                .stream_command("to", &[])
                .await
                .unwrap()
                .with_timeout(Duration::from_millis(120));
            if with_cancel {
                stream = stream.with_cancel(crate::CancellationToken::new());
            }
            assert!(matches!(stream.next().await, Err(WinrmError::Timeout(1))));
            assert_eq!(terminate_count(&server).await, 1);
        }
    }

    {
        // Receive transport error does not send terminate; stream.terminate() still works.
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        mount_receive_and_signal(&server, ResponseTemplate::new(503).set_body_string("busy")).await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell
            .stream_command("err", &[])
            .await
            .unwrap()
            .with_timeout(Duration::MAX);
        assert!(matches!(
            stream.next().await,
            Err(WinrmError::HttpStatus { status: 503, .. })
        ));
        assert_eq!(terminate_count(&server).await, 0);
        stream.terminate().await.unwrap();
        assert_eq!(terminate_count(&server).await, 1);
    }

    {
        // Held `#< CLIXML\r\n` marker followed by plain text flushes on Done.
        let server = MockServer::start().await;
        mount_open_shell_and_command(&server).await;
        let lone_marker = B64.encode(b"#< CLIXML\r\nplain\r\n");
        mount_receive_and_signal(
            &server,
            ResponseTemplate::new(200).set_body_string(format!(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stderr" CommandId="TC">{lone_marker}</rsp:Stream>
                    <rsp:CommandState CommandId="TC" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>0</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#
            )),
        )
        .await;
        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let mut stream = shell.stream_command("marker", &[]).await.unwrap();
        let mut events = Vec::new();
        while let Some(ev) = stream.next().await.unwrap() {
            events.push(ev);
        }
        assert_eq!(
            events,
            vec![
                StreamEvent::Stderr("plain\r\n#< CLIXML\r\n".into()),
                StreamEvent::Exited(Some(0)),
            ]
        );
    }
}

#[tokio::test]
async fn shell_terminates_orphaned_command_on_stdin_failure_and_mid_execute_cancel() {
    use crate::soap::namespaces::{ACTION_COMMAND, ACTION_CREATE, ACTION_SEND, ACTION_SIGNAL};
    use std::time::Duration;

    let large = format!("# {}\nWrite-Output 'hi'", "a".repeat(20_000));

    // 1. Shell::stream_powershell and Shell::run_powershell terminate the started
    //    `powershell.exe -Command -` when Send fails with a transport error.
    for is_stream in [true, false] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-SF</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-SF</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(ResponseTemplate::new(503).set_body_string("send failed"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SIGNAL))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let err = if is_stream {
            shell.stream_powershell(&large).await.unwrap_err()
        } else {
            shell.run_powershell(&large).await.unwrap_err()
        };
        assert!(
            matches!(err, WinrmError::HttpStatus { status: 503, .. }),
            "is_stream={is_stream}: {err:?}"
        );
        assert_eq!(
            terminate_count(&server).await,
            1,
            "is_stream={is_stream}: orphaned powershell.exe -Command - was not terminated"
        );
    }

    // 2. Cancelling Shell::run_command_with_cancel mid-Execute waits bounded for
    //    CommandResponse and terminates the started command.
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-EX</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(
                        "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-EX</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
                    )
                    .set_delay(Duration::from_millis(250)),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SIGNAL))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;

        let client = WinrmClient::new(basic_config(server.address().port()), test_creds()).unwrap();
        let shell = client.open_shell("127.0.0.1").await.unwrap();
        let tok = crate::CancellationToken::new();
        let trigger = tok.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            trigger.cancel();
        });
        let err = shell
            .run_command_with_cancel("slow-exec", &[], tok)
            .await
            .unwrap_err();
        assert!(matches!(err, WinrmError::Cancelled), "got {err:?}");
        assert_eq!(
            terminate_count(&server).await,
            1,
            "command started mid-Execute must be terminated"
        );
    }
}

#[tokio::test]
async fn large_non_ascii_powershell_script_refused_under_non_utf8_codepage() {
    use crate::soap::namespaces::{ACTION_COMMAND, ACTION_CREATE};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SH-CP</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;

    let config = WinrmConfig {
        codepage: 1252,
        ..basic_config(server.address().port())
    };
    let client = WinrmClient::new(config, test_creds()).unwrap();
    let shell = client.open_shell("127.0.0.1").await.unwrap();

    // Large non-ASCII script (> 8100 chars, contains '€') must be refused with Config.
    let large_unicode = format!("# {}\nWrite-Output '€'", "x".repeat(20_000));
    assert!(matches!(
        client.run_powershell("127.0.0.1", &large_unicode).await,
        Err(WinrmError::Config(_))
    ));
    assert!(matches!(
        shell.run_powershell(&large_unicode).await,
        Err(WinrmError::Config(_))
    ));
    assert!(matches!(
        shell.stream_powershell(&large_unicode).await,
        Err(WinrmError::Config(_))
    ));

    // Zero Command requests must have been sent.
    let cmds = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| String::from_utf8_lossy(&r.body).contains(ACTION_COMMAND))
        .count();
    assert_eq!(cmds, 0);
}
