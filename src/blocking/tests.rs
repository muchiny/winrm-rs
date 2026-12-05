use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::*;
use crate::{AuthMethod, EncryptionMode, WinrmClientBuilder};

const CREATE_RESP: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body><rsp:Shell><rsp:ShellId>SHELL-BLK</rsp:ShellId></rsp:Shell></s:Body>
</s:Envelope>"#;

const EXEC_RESP: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body><rsp:CommandResponse><rsp:CommandId>CMD-BLK</rsp:CommandId></rsp:CommandResponse></s:Body>
</s:Envelope>"#;

const EMPTY_OK: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body/>
</s:Envelope>"#;

const WQL_RESP: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
    xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Body>
    <wsen:EnumerateResponse>
      <wsman:Items><p:Win32_OS xmlns:p="urn:t"><p:Caption>Win</p:Caption></p:Win32_OS></wsman:Items>
      <wsman:EndOfSequence/>
    </wsen:EnumerateResponse>
  </s:Body>
</s:Envelope>"#;

fn receive_resp(stdout: &[u8], stderr: &[u8], done: bool, exit_code: i32) -> String {
    let out_b64 = B64.encode(stdout);
    let err_b64 = B64.encode(stderr);
    let state = if done {
        format!(
            r#"<rsp:CommandState CommandId="CMD-BLK" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                <rsp:ExitCode>{exit_code}</rsp:ExitCode>
            </rsp:CommandState>"#
        )
    } else {
        r#"<rsp:CommandState CommandId="CMD-BLK" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>"#.to_string()
    };
    format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
          <s:Body><rsp:ReceiveResponse>
            <rsp:Stream Name="stdout" CommandId="CMD-BLK">{out_b64}</rsp:Stream>
            <rsp:Stream Name="stderr" CommandId="CMD-BLK">{err_b64}</rsp:Stream>
            {state}
          </rsp:ReceiveResponse></s:Body>
        </s:Envelope>"#
    )
}

/// Action-dispatched mock WinRM responder driven on its own OS thread so the
/// calling test thread runs `BlockingClient` outside any Tokio runtime.
struct SoapResponder {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_code: i32,
}

impl Respond for SoapResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = String::from_utf8_lossy(&request.body);
        let xml = if body.contains("transfer/Create") {
            CREATE_RESP.to_string()
        } else if body.contains("shell/Command") {
            EXEC_RESP.to_string()
        } else if body.contains("shell/Receive") {
            receive_resp(&self.stdout, &self.stderr, true, self.exit_code)
        } else if body.contains("enumeration/Enumerate") {
            WQL_RESP.to_string()
        } else {
            EMPTY_OK.to_string()
        };
        ResponseTemplate::new(200).set_body_raw(xml, "application/soap+xml;charset=UTF-8")
    }
}

struct BgMock {
    port: u16,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BgMock {
    fn start(stdout: &[u8], stderr: &[u8], exit_code: i32) -> Self {
        let (port_tx, port_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let stdout = stdout.to_vec();
        let stderr = stderr.to_vec();
        let handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let server = MockServer::start().await;
                let responder = SoapResponder {
                    stdout,
                    stderr,
                    exit_code,
                };
                Mock::given(method("POST"))
                    .respond_with(responder)
                    .mount(&server)
                    .await;
                let _ = port_tx.send(server.address().port());
                let _ = stop_rx.await;
                drop(server);
            });
        });
        let port = port_rx.recv().unwrap();
        Self {
            port,
            stop: Some(stop_tx),
            handle: Some(handle),
        }
    }
}

impl Drop for BgMock {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn blocking_client(port: u16) -> BlockingClient {
    let config = WinrmConfig {
        port: Some(port),
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        connect_timeout_secs: 5,
        operation_timeout_secs: 5,
        ..WinrmConfig::http()
    };
    BlockingClient::new(config, WinrmCredentials::new("user", "secret-pass", "")).unwrap()
}

#[test]
fn runtime_is_reusable_and_debug_redacts_secrets() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>() {}
    fn assert_fused<T: std::iter::FusedIterator>() {}

    assert_send_sync::<BlockingClient>();
    assert_send::<BlockingShell<'_>>();
    assert_send::<BlockingCommandStream<'_>>();
    assert_fused::<BlockingCommandStream<'_>>();

    let rt1 = std::ptr::from_ref(runtime().unwrap());
    let rt2 = std::ptr::from_ref(runtime().unwrap());
    assert_eq!(rt1, rt2);

    let client = blocking_client(1);
    let dbg = format!("{client:?}");
    assert!(dbg.contains("BlockingClient"), "{dbg}");
    assert!(!dbg.contains("secret-pass"), "{dbg}");

    let async_client = WinrmClientBuilder::new(WinrmConfig::http())
        .credentials(WinrmCredentials::new("u", "p", ""))
        .build()
        .unwrap();
    let wrapped = BlockingClient::from_async(async_client);
    assert_eq!(wrapped.as_async().config().effective_port(), 5985);
    let unwrapped = wrapped.into_async();
    assert_eq!(unwrapped.config().effective_port(), 5985);

    // From<WinrmClient> / From<BlockingClient> and builder::build_blocking.
    let via_from = BlockingClient::from(unwrapped);
    let back: WinrmClient = via_from.into();
    assert_eq!(back.config().effective_port(), 5985);

    let via_builder = WinrmClientBuilder::new(WinrmConfig::http())
        .credentials(WinrmCredentials::new("u", "p", ""))
        .build_blocking()
        .unwrap();
    assert_eq!(via_builder.as_async().config().effective_port(), 5985);
}

#[test]
fn blocking_inside_active_tokio_runtime_returns_internal_error() {
    let (async_err, spawn_blocking_err) = thread::spawn(|| {
        let outer = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        outer.block_on(async {
            let direct = run_on_runtime(async { Ok(()) }).unwrap_err();
            let in_spawn_blocking =
                tokio::task::spawn_blocking(|| run_on_runtime(async { Ok(()) }))
                    .await
                    .unwrap()
                    .unwrap_err();
            (direct, in_spawn_blocking)
        })
    })
    .join()
    .unwrap();
    assert!(
        matches!(&async_err, WinrmError::Internal(m) if m.contains("active Tokio runtime")),
        "{async_err:?}"
    );
    assert!(
        matches!(&spawn_blocking_err, WinrmError::Internal(m) if m.contains("active Tokio runtime")),
        "{spawn_blocking_err:?}"
    );

    // Offloading to a fresh OS thread outside any Tokio runtime succeeds.
    let ok = thread::spawn(|| run_on_runtime(async { Ok(42u32) }))
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(ok, 42);
}

#[test]
fn blocking_concurrent_calls_across_os_threads() {
    let mock = BgMock::start(b"multi\r\n", b"", 0);
    let client = Arc::new(blocking_client(mock.port));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let cli = Arc::clone(&client);
            thread::spawn(move || cli.run_command("127.0.0.1", "echo", &["hi"]).unwrap())
        })
        .collect();
    for h in handles {
        let out = h.join().unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"multi\r\n");
    }
}

#[test]
fn blocking_stream_iterator_fuses_on_error_and_completion() {
    let mock = BgMock::start(b"chunk", b"", 0);
    let client = blocking_client(mock.port);
    let shell = client.open_shell("127.0.0.1").unwrap();

    // Direct `next_event()` and fused completion via `Iterator::next`.
    let mut stream = shell.stream_command("echo", &["ok"]).unwrap();
    let first = stream.next_event().unwrap();
    assert!(first.is_some());
    while stream.next().is_some() {}
    assert!(stream.next().is_none(), "fused iterator must stay None");
    assert!(stream.next().is_none(), "fused iterator must stay None");

    // On error (e.g. cancelled token), `Iterator::next` yields the error once
    // and then terminates permanently instead of looping forever.
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut err_stream = shell
        .stream_command("echo", &["cancelled"])
        .unwrap()
        .with_cancel(cancel);
    let err = err_stream.next().expect("first item must be Err");
    assert!(matches!(err, Err(WinrmError::Cancelled)), "{err:?}");
    assert!(
        err_stream.next().is_none(),
        "iterator must fuse to None after Err"
    );
    assert!(err_stream.next().is_none());

    shell.close().unwrap();
}

#[test]
fn blocking_client_command_powershell_wql_and_low_level() {
    let mock = BgMock::start(b"hello\r\n", b"err\r\n", 0);
    let client = blocking_client(mock.port);

    let out = client.run_command("127.0.0.1", "echo", &["hello"]).unwrap();
    assert_eq!(out.stdout, b"hello\r\n");
    assert_eq!(out.stderr, b"err\r\n");
    assert_eq!(out.exit_code, 0);

    let out_to = client
        .run_command_with_timeout("127.0.0.1", "echo", &[], Duration::from_secs(5))
        .unwrap();
    assert_eq!(out_to.exit_code, 0);

    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let err = client
        .run_command_with_cancel("127.0.0.1", "echo", &[], pre_cancelled.clone())
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "{err:?}");

    let ps = client.run_powershell("127.0.0.1", "'ok'").unwrap();
    assert_eq!(ps.exit_code, 0);
    let ps_to = client
        .run_powershell_with_timeout("127.0.0.1", "'ok'", Duration::from_secs(5))
        .unwrap();
    assert_eq!(ps_to.exit_code, 0);
    let err = client
        .run_powershell_with_cancel("127.0.0.1", "'ok'", pre_cancelled.clone())
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "{err:?}");

    let wql = client
        .run_wql("127.0.0.1", "SELECT Caption FROM Win32_OS", None)
        .unwrap();
    assert!(wql.contains("Win32_OS"), "{wql}");
    let wql_to = client
        .run_wql_with_timeout(
            "127.0.0.1",
            "SELECT Caption FROM Win32_OS",
            None,
            Duration::from_secs(5),
        )
        .unwrap();
    assert!(wql_to.contains("Win32_OS"), "{wql_to}");
    let err = client
        .run_wql_with_cancel(
            "127.0.0.1",
            "SELECT Caption FROM Win32_OS",
            None,
            pre_cancelled,
        )
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "{err:?}");

    // Low-level shell lifecycle.
    let shell_id = client.create_shell("127.0.0.1").unwrap();
    assert_eq!(shell_id, "SHELL-BLK");
    let cmd_id = client
        .execute_command("127.0.0.1", &shell_id, "whoami", &[])
        .unwrap();
    assert_eq!(cmd_id, "CMD-BLK");
    let recv = client
        .receive_output("127.0.0.1", &shell_id, &cmd_id)
        .unwrap();
    assert!(recv.done);
    let recv_raw = client
        .receive_output_raw("127.0.0.1", &shell_id, &cmd_id)
        .unwrap();
    assert!(recv_raw.done);
    client
        .signal_terminate("127.0.0.1", &shell_id, &cmd_id)
        .unwrap();
    client.delete_shell("127.0.0.1", &shell_id).unwrap();
}

#[test]
fn blocking_shell_and_stream_iterator() {
    let mock = BgMock::start(b"streamed", b"", 7);
    let client = blocking_client(mock.port);

    let shell = client.open_shell("127.0.0.1").unwrap();
    assert_eq!(shell.shell_id(), "SHELL-BLK");
    assert!(shell.resource_uri().contains("windows/shell/cmd"));
    assert!(format!("{shell:?}").contains("BlockingShell"));

    let out = shell.run_command("echo", &["hi"]).unwrap();
    assert_eq!(out.exit_code, 7);
    let out_to = shell
        .run_command_with_timeout("echo", &["hi"], Duration::from_secs(5))
        .unwrap();
    assert_eq!(out_to.exit_code, 7);
    let ps = shell.run_powershell("'hi'").unwrap();
    assert_eq!(ps.exit_code, 7);
    let ps_to = shell
        .run_powershell_with_timeout("'hi'", Duration::from_secs(5))
        .unwrap();
    assert_eq!(ps_to.exit_code, 7);

    let cancel = CancellationToken::new();
    cancel.cancel();
    assert!(matches!(
        shell.run_command_with_cancel("echo", &[], cancel.clone()),
        Err(WinrmError::Cancelled)
    ));
    assert!(matches!(
        shell.run_powershell_with_cancel("'hi'", cancel.clone()),
        Err(WinrmError::Cancelled)
    ));

    // Streaming iterator over BlockingCommandStream.
    let stream = shell
        .stream_command("echo", &["hi"])
        .unwrap()
        .with_timeout(Duration::from_secs(5))
        .with_cancel(CancellationToken::new())
        .with_max_output_bytes(Some(1024));
    assert_eq!(stream.command_id(), "CMD-BLK");
    assert!(format!("{stream:?}").contains("BlockingCommandStream"));
    stream.send_input(b"in", true).unwrap();
    stream.signal_ctrl_c().unwrap();
    let events: Vec<StreamEvent> = stream.collect::<Result<_, _>>().unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, StreamEvent::Exited(Some(7)))),
        "{events:?}"
    );

    // stream_powershell + terminate.
    let ps_stream = shell.stream_powershell("'hi'").unwrap();
    ps_stream.terminate().unwrap();

    // Low-level shell helpers.
    let cid = shell.start_command("dir", &[]).unwrap();
    assert_eq!(cid, "CMD-BLK");
    let cid2 = shell.start_command_with_id("dir", &[], "CUSTOM-1").unwrap();
    assert_eq!(cid2, "CMD-BLK");
    shell.send_input(&cid, b"x", true).unwrap();
    shell.signal_ctrl_c(&cid).unwrap();
    assert!(shell.receive_next(&cid).unwrap().done);

    // Disconnect & reconnect & close.
    let disconnected_id = shell.disconnect().unwrap();
    assert_eq!(disconnected_id, "SHELL-BLK");
    let reconnected = client
        .reconnect_shell(
            "127.0.0.1",
            &disconnected_id,
            crate::soap::namespaces::RESOURCE_URI_CMD,
        )
        .unwrap();
    reconnected.close().unwrap();

    // PSRP shell open + close.
    let psrp = client
        .open_psrp_shell("127.0.0.1", "AAAA", crate::RESOURCE_URI_PSRP)
        .unwrap();
    assert_eq!(psrp.resource_uri(), crate::RESOURCE_URI_PSRP);
    psrp.close().unwrap();
}

#[test]
fn blocking_transfer_methods_surface_validation_and_cancel_errors() {
    let client = blocking_client(1);
    let local = Path::new("/nonexistent-winrm-blocking-test");
    let cancelled = CancellationToken::new();
    cancelled.cancel();

    // LocalDrive policy rejects UNC paths synchronously before any I/O.
    assert!(matches!(
        client.upload_file("127.0.0.1", local, r"\\server\share\f.bin"),
        Err(WinrmError::Transfer(_))
    ));
    assert!(matches!(
        client.upload_file_with_timeout(
            "127.0.0.1",
            local,
            r"\\server\share\f.bin",
            Duration::from_secs(1)
        ),
        Err(WinrmError::Transfer(_))
    ));
    assert!(matches!(
        client.upload_file_with_cancel("127.0.0.1", local, r"C:\temp\f.bin", cancelled.clone()),
        Err(WinrmError::Cancelled)
    ));
    assert!(matches!(
        client.upload_file_with_progress("127.0.0.1", local, r"\\server\share\f.bin", |_| {}),
        Err(WinrmError::Transfer(_))
    ));
    assert!(matches!(
        client.upload_file_with_options(
            "127.0.0.1",
            local,
            r"C:\temp\f.bin",
            TransferOptions::new().cancel(cancelled.clone())
        ),
        Err(WinrmError::Cancelled)
    ));

    assert!(matches!(
        client.download_file("127.0.0.1", r"\\server\share\f.bin", local),
        Err(WinrmError::Transfer(_))
    ));
    assert!(matches!(
        client.download_file_with_timeout(
            "127.0.0.1",
            r"\\server\share\f.bin",
            local,
            Duration::from_secs(1)
        ),
        Err(WinrmError::Transfer(_))
    ));
    assert!(matches!(
        client.download_file_with_cancel("127.0.0.1", r"C:\temp\f.bin", local, cancelled.clone()),
        Err(WinrmError::Cancelled)
    ));
    assert!(matches!(
        client.download_file_with_progress("127.0.0.1", r"\\server\share\f.bin", local, |_| {}),
        Err(WinrmError::Transfer(_))
    ));
    assert!(matches!(
        client.download_file_with_options(
            "127.0.0.1",
            r"C:\temp\f.bin",
            local,
            TransferOptions::new().cancel(cancelled)
        ),
        Err(WinrmError::Cancelled)
    ));
}
