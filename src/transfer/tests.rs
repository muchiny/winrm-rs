//! The FIFO tests need the `mkfifo` command; without it they print
//! "mkfifo not available: test skipped" and pass without testing anything
//! (`with_fifo_guard` gives `None`).
use super::local::*;
use super::scripts::transfer_command_line_len;
use super::*;
use crate::command::base64_len;

#[test]
fn transfer_launch_is_the_full_path_without_profile_or_prompts() {
    assert_eq!(
        crate::command::POWERSHELL_EXE,
        r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
    );
    assert_eq!(
        transfer_args("QQBB"),
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", "QQBB"]
    );
}

/// The two policies, for the tests that hold under both.
const POLICIES: [RemotePathPolicy; 2] = [RemotePathPolicy::Any, RemotePathPolicy::LocalDrive];

#[test]
fn upload_raw_chunk_size_fits_inside_max_envelope_size() {
    assert_eq!(upload_raw_chunk_size(153_600), 64 * 1024);
    assert_eq!(upload_raw_chunk_size(u32::MAX), 64 * 1024);
    assert_eq!(upload_raw_chunk_size(0), 708);
    for env in [8_192_u32, 32_768, 65_536, 153_600, 512_000] {
        let raw = upload_raw_chunk_size(env);
        let stdin_bytes = base64_len(raw) + 80;
        let soap_b64 = base64_len(stdin_bytes);
        assert!(
            soap_b64 + 4_096 <= env as usize,
            "env={env} raw={raw} soap_b64={soap_b64}"
        );
    }
}

#[test]
fn every_valid_path_fits_the_command_line() {
    // The longest escaped paths validate_remote_path admits: 260 ASCII
    // quotes, and 86 U+2019 (3 bytes each), both doubled by the escape.
    let temp_name = ".winrm-rs-0123456789abcdef0123456789abcdef.tmp";
    for policy in POLICIES {
        for verify in [false, true] {
            for raw in ["'".repeat(260), "\u{2019}".repeat(86), "a".repeat(260)] {
                assert!(validate_remote_path(&raw).is_ok());
                let up = streaming_upload_script(&raw, policy, temp_name, verify);
                assert!(
                    transfer_command_line_len(&up) <= CMD_LINE_BUDGET,
                    "upload len {} > {CMD_LINE_BUDGET} for {raw:?} under {policy:?} sha={verify}",
                    transfer_command_line_len(&up)
                );
                let down = streaming_download_script(&raw, policy, verify);
                assert!(
                    transfer_command_line_len(&down) <= CMD_LINE_BUDGET,
                    "download len {} > {CMD_LINE_BUDGET} for {raw:?} under {policy:?} sha={verify}",
                    transfer_command_line_len(&down)
                );
                let rm = cleanup_temp_script(&raw, policy, temp_name);
                assert!(
                    transfer_command_line_len(&rm) <= CMD_LINE_BUDGET,
                    "cleanup len {} > {CMD_LINE_BUDGET}",
                    transfer_command_line_len(&rm)
                );
            }
        }
    }
}

#[test]
fn transfer_command_line_len_counts_the_full_launch() {
    let script = "Write-Output x";
    let encoded = crate::command::encode_powershell_command(script);
    assert_eq!(
        transfer_command_line_len(script),
        crate::command::POWERSHELL_EXE.len()
            + " -NoProfile -NonInteractive -EncodedCommand ".len()
            + encoded.len()
    );
}

/// How every transfer script starts under `Any`, for the escaped path
/// `C:\a''b`: it stops at its first error and names the path `$p`.
const UNCHECKED_HEAD: &str = r"$ErrorActionPreference = 'Stop'; $p = 'C:\a''b'; ";

/// What stands before the action of a script under `LocalDrive`, for the
/// same path: the host reads the type of the drive from the text, resolves
/// the path only on a local drive, and runs the action only on a path that
/// is still on a drive letter and resolves to itself.
const CHECK_HEAD: &str = r"$ErrorActionPreference = 'Stop'; $p = 'C:\a''b'; $t = if ($p -cmatch '^[A-Za-z]:[\\/]') { ([IO.DriveInfo]$p.Substring(0, 1)).DriveType }; $l = 'Fixed', 'Removable', 'CDRom', 'Ram' -ccontains $t; if ($l) { $p = [IO.Path]::GetFullPath($p) }; if ($l -and $p -cmatch '^[A-Za-z]:\\' -and [IO.Path]::GetFullPath($p) -ceq $p) { ";

/// What stands after it: the refusal, in the other branch.
const CHECK_TAIL: &str = r#" } else { [Console]::Error.WriteLine("RemotePathPolicy::LocalDrive refuses '$p' (drive type '$t')"); exit 1 }"#;

/// The order the host's check depends on: nothing is asked of the drive
/// before its type is known. Resolving a name that holds a `~` looks it up
/// on the drive, which on a share is a request to the file server.
#[test]
fn the_host_reads_the_drive_type_before_it_resolves_the_path() {
    let scripts = [
        streaming_download_script("C:\\a", RemotePathPolicy::LocalDrive, false),
        streaming_download_script("C:\\a", RemotePathPolicy::LocalDrive, true),
        streaming_upload_script(
            "C:\\a",
            RemotePathPolicy::LocalDrive,
            ".winrm-rs-t.tmp",
            false,
        ),
        streaming_upload_script(
            "C:\\a",
            RemotePathPolicy::LocalDrive,
            ".winrm-rs-t.tmp",
            true,
        ),
        cleanup_temp_script("C:\\a", RemotePathPolicy::LocalDrive, ".winrm-rs-t.tmp"),
    ];
    for script in scripts {
        let at = |part: &str| {
            script
                .find(part)
                .unwrap_or_else(|| panic!("{part}: {script}"))
        };
        let type_read = at("[IO.DriveInfo]");
        let local_only = at("if ($l) {");
        let resolved = at("[IO.Path]::GetFullPath");
        let action = at("[IO.File]::");
        assert!(type_read < local_only, "{script}");
        assert!(local_only < resolved, "{script}");
        assert!(resolved < action, "{script}");
    }
}

/// Under `LocalDrive` a script is the one of `Any` with the host's check
/// around its action. The path is written once: the check and the action
/// read it from `$p`, and the action sits inside the branch the check
/// allows.
#[test]
fn local_drive_scripts_run_their_action_inside_the_host_check() {
    let (any, local) = (RemotePathPolicy::Any, RemotePathPolicy::LocalDrive);
    let tmp = ".winrm-rs-tmp.tmp";
    let pairs = [
        (
            streaming_upload_script("C:\\a'b", local, tmp, false),
            streaming_upload_script("C:\\a'b", any, tmp, false),
        ),
        (
            streaming_upload_script("C:\\a'b", local, tmp, true),
            streaming_upload_script("C:\\a'b", any, tmp, true),
        ),
        (
            streaming_download_script("C:\\a'b", local, false),
            streaming_download_script("C:\\a'b", any, false),
        ),
        (
            streaming_download_script("C:\\a'b", local, true),
            streaming_download_script("C:\\a'b", any, true),
        ),
        (
            cleanup_temp_script("C:\\a'b", local, tmp),
            cleanup_temp_script("C:\\a'b", any, tmp),
        ),
    ];
    for (checked, unchecked) in pairs {
        let action = unchecked
            .strip_prefix(UNCHECKED_HEAD)
            .unwrap_or_else(|| panic!("{unchecked}"));
        assert!(action.contains("[IO.File]::"), "{action}");
        assert!(!action.contains("C:"), "{action}");
        assert_eq!(checked, format!("{CHECK_HEAD}{action}{CHECK_TAIL}"));
        assert_eq!(checked.matches("C:\\a''b").count(), 1, "{checked}");
    }
}

#[test]
fn validate_remote_path_ok() {
    assert!(validate_remote_path("C:\\Users\\admin\\file.txt").is_ok());
}

#[test]
fn validate_remote_path_too_long() {
    let long_path = "C:\\".to_string() + &"a".repeat(260);
    assert!(validate_remote_path(&long_path).is_err());
}

#[test]
fn validate_remote_path_control_chars() {
    assert!(validate_remote_path("C:\\bad\x00path").is_err());
    assert!(validate_remote_path("C:\\bad\x01path").is_err());
}

#[test]
fn validate_remote_path_tab_allowed() {
    // Tab (\t) is explicitly allowed
    assert!(validate_remote_path("C:\\path\twith\ttabs").is_ok());
}

#[test]
fn validate_remote_path_max_length_boundary() {
    let exact = "a".repeat(260);
    assert!(validate_remote_path(&exact).is_ok());
    let over = "a".repeat(261);
    assert!(validate_remote_path(&over).is_err());
}

#[test]
fn local_drive_policy_refuses_unc_and_device_paths() {
    for p in [
        r"\\h\s\f",
        "//h/s/f",
        r"\/h\s",
        r"/\h\s",
        r"\\?\UNC\h\s\f",
        r"\??\UNC\h\s\f",
        r"\\.\pipe\x",
        r"\\h@80\x",
        r"\\?\C:\x",
        "C:x",
        r"x\y",
        r"\x",
        "",
        r"1:\x",
        "C:",
    ] {
        assert!(
            matches!(
                validate_remote_path_for(p, RemotePathPolicy::LocalDrive),
                Err(WinrmError::Transfer(_))
            ),
            "{p:?} accepted"
        );
    }
}

#[test]
fn local_drive_policy_accepts_drive_absolute_paths() {
    for p in [r"C:\a\b", "c:/a/b", r"Z:\"] {
        assert!(
            validate_remote_path_for(p, RemotePathPolicy::LocalDrive).is_ok(),
            "{p:?}"
        );
    }
}

/// A last component that legacy Win32 path rules map to a DOS device
/// (`C:\x\LPT1` opens the printer port, which may be redirected to a
/// network printer) is refused under `LocalDrive`, whatever its case,
/// extension or trailing dots and spaces.
#[test]
fn local_drive_policy_refuses_dos_device_names() {
    for p in [
        r"C:\x\LPT1",
        r"C:\x\com1.txt",
        r"C:\CON",
        r"C:\dir\nul.",
        r"C:\dir\aux ",
        r"C:\dir\COM¹",
        r"C:\x\lpt³.log",
        r"C:\x\LPT0",
        r"C:\x\COM9",
        r"C:\x\prn.tar.gz",
        r"C:\x\con .txt",
        r"C:\x\NUL:",
        "C:/x/conin$",
        r"C:\x\CONOUT$",
    ] {
        match validate_remote_path_for(p, RemotePathPolicy::LocalDrive) {
            Err(WinrmError::Transfer(TransferError::RemotePath(m))) => {
                assert!(m.contains("DOS device"), "{p:?}: {m}");
            }
            other => panic!("{p:?}: expected Transfer, got {other:?}"),
        }
        assert!(
            validate_remote_path_for(p, RemotePathPolicy::Any).is_ok(),
            "{p:?} refused under Any"
        );
    }
}

/// `.` and `..` are resolved before the last component is read, as
/// Windows does when it opens the path: `C:\x\LPT1\.` names `LPT1`.
#[test]
fn local_drive_policy_resolves_dot_segments_before_the_device_check() {
    for p in [
        r"C:\x\LPT1\.",
        r"C:\x\LPT1\a\..",
        r"C:\x\NUL\.\.",
        "C:/x/com1/.",
        r"C:\a\..\CON",
        r"C:\..\..\aux",
        r"C:\x\LPT1.\a\..",
        r"C:\x\LPT1\",
    ] {
        match validate_remote_path_for(p, RemotePathPolicy::LocalDrive) {
            Err(WinrmError::Transfer(TransferError::RemotePath(m))) => {
                assert!(m.contains("DOS device"), "{p:?}: {m}");
            }
            other => panic!("{p:?}: expected Transfer, got {other:?}"),
        }
    }
    for p in [
        r"C:\x\LPT1\..\file.txt",
        r"C:\x\..\ok.txt",
        r"C:\x\.\console.txt",
        r"C:\CON\..",
    ] {
        assert!(
            validate_remote_path_for(p, RemotePathPolicy::LocalDrive).is_ok(),
            "{p:?}"
        );
    }
}

/// A component made only of dots and blanks, other than `.` and `..`, is
/// read as nothing, as `.` or as `..` depending on the Windows code that
/// opens the path (`C:\x\LPT1\. ` and `C:\x\LPT1\a\...` can both name
/// `LPT1`), so `LocalDrive` refuses the path wherever the component is.
#[test]
fn local_drive_policy_refuses_components_of_dots_and_blanks() {
    for p in [
        "C:\\x\\LPT1\\. ",
        "C:\\x\\LPT1\\a\\.. ",
        "C:\\x\\LPT1\\a\\...",
        "C:\\x\\COM1\\a\\.. \\.",
        "C:\\x\\nul\\a\\....",
        "C:\\x\\NUL\\...",
        "C:\\x\\LPT1\\ ",
        "C:\\x\\LPT1\\\t",
        "C:\\x\\LPT1\\\u{a0}",
        "C:\\x\\LPT1\\a\\..\u{a0}",
        "C:\\x\\ . .\\LPT1\\file.txt",
        "C:/x/ /file.txt",
        "C:\\... \\file.txt",
        "C:\\x\\ \\",
        "C:\\x\\LPT1\\. \\",
        "C:\\ ",
        "C:\\...",
    ] {
        match validate_remote_path_for(p, RemotePathPolicy::LocalDrive) {
            Err(WinrmError::Transfer(TransferError::RemotePath(m))) => {
                assert!(m.contains("only of dots and blanks"), "{p:?}: {m}");
            }
            other => panic!("{p:?}: expected Transfer, got {other:?}"),
        }
        assert!(
            validate_remote_path_for(p, RemotePathPolicy::Any).is_ok(),
            "{p:?} refused under Any"
        );
    }
    // Dots and blanks inside a real name are not such a component.
    for p in [
        "C:\\x\\.config\\file.txt",
        "C:\\x\\a..b\\file .txt",
        "C:\\x\\...a\\file",
        "C:\\x\\a ...\\file",
        "C:\\x\\file\u{a0}",
        "C:\\x\\LPT1\\..\\file.txt",
    ] {
        assert!(
            validate_remote_path_for(p, RemotePathPolicy::LocalDrive).is_ok(),
            "{p:?}"
        );
    }
}

/// The .NET Framework path code trims a TAB or a no-break space from
/// the end of a path, like a space: a device name followed by one is
/// still the device.
#[test]
fn local_drive_policy_drops_a_trailing_tab_or_no_break_space_before_the_device_check() {
    for p in [
        "C:\\x\\LPT1\t",
        "C:\\x\\LPT1\u{a0}",
        "C:\\x\\nul.\u{a0} \t",
        "C:\\x\\COM1 \u{a0}.",
    ] {
        match validate_remote_path_for(p, RemotePathPolicy::LocalDrive) {
            Err(WinrmError::Transfer(TransferError::RemotePath(m))) => {
                assert!(m.contains("DOS device"), "{p:?}: {m}");
            }
            other => panic!("{p:?}: expected Transfer, got {other:?}"),
        }
    }
    // In the middle of the name they are part of it.
    assert!(validate_remote_path_for("C:\\x\\LPT1\u{a0}x", RemotePathPolicy::LocalDrive).is_ok());
}

/// Only a last component that is exactly a device name counts: longer
/// names, other digits and directory components named like a device
/// pass.
#[test]
fn local_drive_policy_accepts_names_that_only_look_like_devices() {
    for p in [
        r"C:\x\console.txt",
        r"C:\x\com10",
        r"C:\x\LPT11",
        r"C:\x\lpt.txt",
        r"C:\CONFIG",
        r"C:\con\file.txt",
        r"C:\x\COM⁴",
        r"C:\x\nul_file",
        r"C:\x\.con",
        r"C:\x\auxiliary.log",
    ] {
        assert!(
            validate_remote_path_for(p, RemotePathPolicy::LocalDrive).is_ok(),
            "{p:?}"
        );
    }
}

#[test]
fn local_drive_policy_keeps_the_base_checks() {
    assert!(validate_remote_path_for("C:\\bad\x00", RemotePathPolicy::LocalDrive).is_err());
    assert!(
        validate_remote_path_for(
            &format!("C:\\{}", "a".repeat(260)),
            RemotePathPolicy::LocalDrive
        )
        .is_err()
    );
}

#[test]
fn local_drive_policy_names_itself_in_the_error() {
    match validate_remote_path_for(r"\\h\s\f", RemotePathPolicy::LocalDrive) {
        Err(WinrmError::Transfer(TransferError::RemotePath(m))) => {
            assert!(m.contains("RemotePathPolicy::LocalDrive"), "{m}");
            assert!(m.contains(r#""\\\\h\\s\\f""#), "{m}");
        }
        other => panic!("expected Transfer, got {other:?}"),
    }
}

#[test]
fn default_policy_refuses_unc_paths() {
    assert_eq!(RemotePathPolicy::default(), RemotePathPolicy::LocalDrive);
    assert!(validate_remote_path_for(r"\\h\s\f", RemotePathPolicy::default()).is_err());
    assert!(validate_remote_path_for(r"\\h\s\f", RemotePathPolicy::Any).is_ok());
}

/// `Any` is exactly the check every transfer ran before the policy
/// existed: same verdict as `validate_remote_path` on every form.
#[test]
fn any_policy_matches_the_base_check() {
    let long = format!("C:\\{}", "a".repeat(260));
    for p in [
        r"\\h\s\f",
        "//h/s/f",
        r"\\?\UNC\h\s\f",
        r"\\.\pipe\x",
        "C:x",
        r"x\y",
        "",
        r"C:\a\b",
        "C:\\bad\x00",
        long.as_str(),
    ] {
        assert_eq!(
            validate_remote_path_for(p, RemotePathPolicy::Any).is_ok(),
            validate_remote_path(p).is_ok(),
            "{p:?}"
        );
    }
}

#[test]
fn download_script_keeps_a_unicode_quote_inside_the_literal() {
    let path = "C:\\temp\\a\u{2019})); x #";
    let any = streaming_download_script(path, RemotePathPolicy::Any, false);
    assert!(
        any.starts_with(
            "$ErrorActionPreference = 'Stop'; $p = 'C:\\temp\\a\u{2019}\u{2019})); x #'; $fs = $null; try { $fs = [IO.File]::OpenRead($p);"
        ),
        "{any}"
    );
    assert!(
        streaming_download_script(path, RemotePathPolicy::LocalDrive, false).starts_with(
            "$ErrorActionPreference = 'Stop'; $p = 'C:\\temp\\a\u{2019}\u{2019})); x #'; $t = "
        ),
    );
}

/// The remote stderr quoted in a failed download holds no control character.
#[tokio::test]
async fn transfer_error_quotes_stderr_without_control_characters() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    let raw_stderr = B64.encode(b"Cannot find path\r\n\x1b[31mC:\\x\x1b[0m\r\n");
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stderr" CommandId="C1">{raw_stderr}</rsp:Stream>
                <rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>1</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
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

    let dir = test_dir("dl-stderr-ctrl");
    let dest = dir.join("out.bin");
    let client = transfer_test_client(server.address().port());
    match client.download_file("127.0.0.1", r"C:\x", &dest).await {
        Err(WinrmError::Transfer(TransferError::Host(msg))) => {
            assert_eq!(
                msg,
                r"download failed: Cannot find path \u{1b}[31mC:\x\u{1b}[0m"
            );
        }
        other => panic!("expected a transfer error, got {other:?}"),
    }
    assert!(!dest.exists());
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// The remote stderr quoted in a failed download is bounded.
#[tokio::test]
async fn download_failure_quotes_a_bounded_stderr() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    let raw_stderr = B64.encode("E".repeat(100_000).as_bytes());
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stderr" CommandId="C1">{raw_stderr}</rsp:Stream>
                <rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>1</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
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

    let dir = test_dir("dl-stderr-bound");
    let dest = dir.join("out.bin");
    let client = transfer_test_client(server.address().port());
    match client.download_file("127.0.0.1", r"C:\x", &dest).await {
        Err(WinrmError::Transfer(TransferError::Host(msg))) => {
            assert!(msg.len() < 1_000, "{} bytes", msg.len());
            assert!(msg.starts_with("download failed: EEE"), "{msg}");
            assert!(msg.ends_with("[100000 bytes in total]"), "{msg}");
        }
        other => panic!("expected a transfer error, got {other:?}"),
    }
    assert!(!dest.exists());
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// Run `body` with the path of a fresh FIFO, on its own thread, and wait
/// at most 10 s for its result. `None` when `mkfifo` is not available.
///
/// Whatever happens, a reader still blocked in `open(2)` is released by
/// opening the write end, and the FIFO is removed. Panics when `body` did
/// not return in time.
#[cfg(unix)]
fn with_fifo_guard<R: Send + 'static>(
    body: impl FnOnce(std::path::PathBuf) -> R + Send + 'static,
) -> Option<R> {
    use std::time::Duration;

    let fifo = std::env::temp_dir().join(format!("winrm-rs-fifo-{}", uuid::Uuid::new_v4()));
    #[expect(clippy::disallowed_methods, reason = "test-only subprocess")]
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|status| status.success()) {
        return None;
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let for_body = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(body(for_body));
    });
    let received = rx.recv_timeout(Duration::from_secs(10));

    // Open the write end from a detached thread: it lets a reader stuck in
    // open(2) go, and only ever blocks itself.
    let for_writer = fifo.clone();
    std::thread::spawn(move || {
        let _ = std::fs::OpenOptions::new().write(true).open(for_writer);
    });
    std::thread::sleep(Duration::from_millis(200));
    let _ = std::fs::remove_file(&fifo);

    match received {
        Ok(result) => Some(result),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("blocked for 10 s on a FIFO")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the FIFO test body panicked")
        }
    }
}

#[cfg(unix)]
#[test]
fn upload_file_local_read_does_not_block_the_runtime() {
    let outcome = with_fifo_guard(|fifo| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let config = crate::config::WinrmConfig {
            port: Some(9),
            connect_timeout_secs: 1,
            ..Default::default()
        };
        let client =
            WinrmClient::new(config, crate::config::WinrmCredentials::new("u", "p", "")).unwrap();
        // The timer is created inside the runtime, not before block_on.
        let result = rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_millis(300),
                client.upload_file("127.0.0.1", &fifo, "C:\\x"),
            )
            .await
        });
        // A blocking-pool thread is still stuck in open(2): dropping the
        // runtime normally would wait for it forever.
        rt.shutdown_background();
        result.is_err()
    });
    match outcome {
        None => eprintln!("mkfifo not available: test skipped"),
        Some(elapsed) => assert!(
            elapsed,
            "upload_file returned instead of waiting on the FIFO"
        ),
    }
}

/// A fresh, empty directory of its own for one test.
fn test_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "winrm-rs-{name}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The temporary files a replacement left in `dir`.
fn leftover_temp_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".winrm-rs-")
        })
        .count()
}

#[test]
fn replace_local_file_keeps_the_old_content_when_the_write_fails() {
    let dir = test_dir("replace-fail");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    let err = replace_local_file_with(&dest, b"new content", |f, d| {
        std::io::Write::write_all(f, &d[..d.len() / 2])?;
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
    })
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
    assert_eq!(std::fs::read(&dest).unwrap(), b"old");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_creates_new_files_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-new");
    let dest = dir.join("f.bin");
    replace_local_file(&dest, b"secret").unwrap();
    let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"secret");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_keeps_the_mode_of_an_existing_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-mode");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o640)).unwrap();
    replace_local_file(&dest, b"new").unwrap();
    let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640, "mode {mode:o}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_refuses_a_symlink_destination() {
    let dir = test_dir("replace-link");
    let target = dir.join("t.txt");
    let link = dir.join("l");
    std::fs::write(&target, b"target").unwrap();
    std::os::unix::fs::symlink("t.txt", &link).unwrap();
    let err = replace_local_file(&link, b"new").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("symbolic link"), "{err}");
    assert_eq!(std::fs::read(&target).unwrap(), b"target");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn replace_local_file_refuses_a_directory() {
    let dir = test_dir("replace-dir");
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let err = replace_local_file(&sub, b"new").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("not a regular file"), "{err}");
    assert!(sub.is_dir());
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_refuses_a_read_only_destination() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-ro-file");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o444)).unwrap();
    if std::fs::OpenOptions::new().write(true).open(&dest).is_ok() {
        eprintln!("a read-only file is writable here (root): test skipped");
    } else {
        let err = replace_local_file(&dest, b"new").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        assert_eq!(leftover_temp_files(&dir), 0);
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_writes_in_place_in_a_read_only_directory() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = test_dir("replace-ro-dir");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
    let ino = std::fs::metadata(&dest).unwrap().ino();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(dir.join("probe"), b"").is_ok() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("a read-only directory is writable here (root): test skipped");
    } else {
        let result = replace_local_file(&dest, b"new");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        result.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&dest).unwrap().ino(), ino);
        assert_eq!(leftover_temp_files(&dir), 0);
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_keeps_a_hard_link() {
    use std::os::unix::fs::MetadataExt;

    let dir = test_dir("replace-hard-link");
    let dest = dir.join("f.bin");
    let other = dir.join("g.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::hard_link(&dest, &other).unwrap();
    replace_local_file(&dest, b"new").unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"new");
    assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    assert_eq!(std::fs::metadata(&dest).unwrap().nlink(), 2);
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn sticky_rule_allows_matches_the_kernel_rule() {
    // Named cases: /tmp is 1777 root-owned; this user is 1000.
    assert!(sticky_rule_allows(0o1777, 0, 1000, Some(1000)));
    assert!(sticky_rule_allows(0o1777, 0, 0, Some(1000)));
    assert!(!sticky_rule_allows(0o1777, 0, 2000, Some(1000)));
    assert!(!sticky_rule_allows(0o1777, 0, 1000, None));
    assert!(sticky_rule_allows(0o1777, 0, 0, None));
    assert!(sticky_rule_allows(0o0777, 0, 2000, Some(1000)));
    assert!(sticky_rule_allows(0o1775, 0, 2000, Some(1000)));
    assert!(sticky_rule_allows(0o1002, 1000, 1000, None));
    assert!(!sticky_rule_allows(0o41777, 0, 2000, Some(1000)));

    // Every permission mode against every owner combination.
    let uids = [0_u32, 1000, 2000];
    let ours = [None, Some(0_u32), Some(1000), Some(2000)];
    for mode in 0..=0o7777_u32 {
        let refused_dir = mode & 0o1000 != 0 && mode & 0o0002 != 0;
        for dir_uid in uids {
            for file_uid in uids {
                for our_uid in ours {
                    let owner_ok = file_uid == dir_uid || our_uid == Some(file_uid);
                    assert_eq!(
                        sticky_rule_allows(mode, dir_uid, file_uid, our_uid),
                        !refused_dir || owner_ok,
                        "mode {mode:o} dir {dir_uid} file {file_uid} ours {our_uid:?}"
                    );
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn replace_local_file_accepts_its_own_file_in_a_sticky_directory() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-sticky");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    replace_local_file(&dest, b"new").unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    let other = dir.join("g.bin");
    std::fs::write(&other, b"old").unwrap();
    std::fs::hard_link(&other, dir.join("h.bin")).unwrap();
    replace_local_file(&other, b"new").unwrap();
    assert_eq!(std::fs::read(dir.join("h.bin")).unwrap(), b"new");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// In a sticky, world-writable directory owned by another user (the
/// system temporary directory, usually root's), this user's own file is
/// replaced: the rule reads this user's uid from the temporary file.
#[cfg(unix)]
#[test]
fn replace_local_file_accepts_its_own_file_in_a_shared_sticky_directory() {
    use std::os::unix::fs::MetadataExt;

    let shared = std::env::temp_dir();
    let dest = shared.join(format!("winrm-rs-sticky-own-{}", uuid::Uuid::new_v4()));
    std::fs::write(&dest, b"old").unwrap();
    let shared_meta = std::fs::metadata(&shared).unwrap();
    let ours = std::fs::metadata(&dest).unwrap().uid();
    if shared_meta.mode() & 0o1002 != 0o1002 || shared_meta.uid() == ours {
        eprintln!("the temporary directory is not a shared sticky one: test skipped");
    } else {
        // Without this user's uid the file is not the directory owner's,
        // so the rule refuses it.
        let meta = std::fs::symlink_metadata(&dest).unwrap();
        let err = check_sticky_rule(&dest, &shared, &meta, None).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("sticky, world-writable"), "{err}");
        check_sticky_rule(&dest, &shared, &meta, Some(ours)).unwrap();
        // `owner_rule`, the rule `replace_local_file` applies, is that one.
        let err = owner_rule(&dest, &shared, &meta, None).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        owner_rule(&dest, &shared, &meta, Some(ours)).unwrap();

        replace_local_file(&dest, b"new").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&dest).unwrap().uid(), ours);
    }
    std::fs::remove_file(&dest).ok();
}

/// Only "no such file" means there is nothing to replace: any other error
/// of `lstat` is returned.
#[cfg(unix)]
#[test]
fn open_existing_returns_an_lstat_error_that_is_not_not_found() {
    let dir = test_dir("open-existing-errors");
    assert!(open_existing(&dir.join("missing")).unwrap().is_none());
    let file = dir.join("f.bin");
    std::fs::write(&file, b"x").unwrap();
    // A path through a regular file: ENOTDIR.
    let err = open_existing(&file.join("child")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotADirectory);
    std::fs::remove_dir_all(&dir).ok();
}

/// A file of another group this user belongs to keeps that group: the
/// temporary file is given it before the rename.
#[cfg(target_os = "linux")]
#[test]
fn replace_local_file_keeps_the_group_of_the_file() {
    use std::os::unix::fs::MetadataExt;

    let dir = test_dir("replace-keeps-group");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    let primary = std::fs::metadata(&dest).unwrap().gid();
    // The first other group of this process (from /proc) the file can be
    // given: in a user namespace, a group that is not mapped cannot.
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let other = status
        .lines()
        .find_map(|line| line.strip_prefix("Groups:"))
        .into_iter()
        .flat_map(str::split_whitespace)
        .filter_map(|gid| gid.parse::<u32>().ok())
        .filter(|&gid| gid != primary)
        .find(|&gid| std::os::unix::fs::chown(&dest, None, Some(gid)).is_ok());
    if let Some(other) = other {
        replace_local_file(&dest, b"new").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&dest).unwrap().gid(), other);
        assert_eq!(leftover_temp_files(&dir), 0);
    } else {
        eprintln!("this user has no other group to give the file: test skipped");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// A rewrite in place changes the mode of the file only to clear set-id
/// bits. A file of another user that this user may write, with none to
/// clear, is left as it is: its mode is not this user's to set, and the
/// attempt would be refused before any byte is written.
///
/// `/dev/null` is such a file (root's, writable by all). The rewrite gets
/// as far as the truncation, which a device refuses. Root may set the mode,
/// so as root this shows nothing.
#[cfg(target_os = "linux")]
#[test]
fn write_in_place_leaves_the_mode_of_a_file_without_set_id_bits() {
    let mut null = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let err = write_in_place(
        &mut null,
        b"new",
        <std::fs::File as std::io::Write>::write_all,
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
}

/// A temporary file that cannot be created for another reason than a refusal
/// of the directory is an error. The file is not rewritten in place: on a
/// full disk that would empty it and then fail.
#[cfg(target_os = "linux")]
#[test]
fn replace_local_file_returns_another_error_of_the_temporary_file() {
    // A directory whose path leaves room for `f` under it, but not for the
    // 46 bytes of a temporary file name: creating one gives ENAMETOOLONG
    // (paths are at most 4095 bytes on Linux).
    const DIR_LEN: usize = 4060;
    let root = test_dir("replace-temp-name-too-long");
    let mut dir = root.clone();
    while DIR_LEN - dir.as_os_str().len() - 1 > 255 {
        dir.push("d".repeat(100));
    }
    dir.push("d".repeat(DIR_LEN - dir.as_os_str().len() - 1));
    assert_eq!(dir.as_os_str().len(), DIR_LEN);
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("f");
    std::fs::write(&dest, b"old").unwrap();

    let err = replace_local_file(&dest, b"new").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidFilename, "{err}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"old");
    std::fs::remove_dir_all(&root).ok();
}

/// A directory and a file owner that are neither this user nor each
/// other, for the ownership facts these tests supply.
#[cfg(unix)]
const OTHER_DIR_UID: u32 = u32::MAX - 1;
#[cfg(unix)]
const OTHER_FILE_UID: u32 = u32::MAX - 2;

/// Replace `dest` as if it were a third user's file in a 1777 directory
/// owned by a fourth one; this user's uid is the real one.
#[cfg(unix)]
fn replace_as_third_users_file(dest: &Path) -> std::io::Result<()> {
    replace_local_file_checked(
        dest,
        b"new",
        <std::fs::File as std::io::Write>::write_all,
        |path, _dir, _file, our_uid| {
            sticky_rule_verdict(path, 0o1777, OTHER_DIR_UID, OTHER_FILE_UID, our_uid)
        },
    )
}

#[cfg(unix)]
#[test]
fn replace_local_file_refuses_a_third_users_file_in_a_sticky_directory() {
    let dir = test_dir("replace-sticky-refused");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    let err = replace_as_third_users_file(&dest).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        err.to_string().contains("owned by neither this user"),
        "{err}"
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"old");
    assert_eq!(leftover_temp_files(&dir), 0);

    // The same facts with the file owned by this user pass: the rule is
    // given the uid read from the temporary file.
    replace_local_file_checked(
        &dest,
        b"new",
        <std::fs::File as std::io::Write>::write_all,
        |path, _dir, _file, our_uid| {
            let ours = our_uid.expect("this user's uid from the temporary file");
            sticky_rule_verdict(path, 0o1777, OTHER_DIR_UID, ours, our_uid)
        },
    )
    .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_refuses_a_third_users_hard_linked_file_in_a_sticky_directory() {
    let dir = test_dir("replace-sticky-refused-link");
    let dest = dir.join("f.bin");
    let other = dir.join("g.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::hard_link(&dest, &other).unwrap();
    let err = replace_as_third_users_file(&dest).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(std::fs::read(&dest).unwrap(), b"old");
    assert_eq!(std::fs::read(&other).unwrap(), b"old");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_refuses_a_third_users_file_when_no_temp_file_can_be_made() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-sticky-refused-ro");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(dir.join("probe"), b"").is_ok() {
        eprintln!("a read-only directory is writable here (root): test skipped");
    } else {
        let result = replace_as_third_users_file(&dest);
        let err = result.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("could not be determined"), "{err}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        assert_eq!(leftover_temp_files(&dir), 0);
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// In place, the set-id bits are gone before the first byte is written,
/// and stay gone when the write fails. Mode 0o2644 (set-group-ID without
/// group execute) is one the kernel keeps through a non-root write, so
/// the check means something without root.
#[cfg(unix)]
#[test]
fn replace_local_file_clears_set_id_bits_before_writing_in_place() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-set-id-first");
    for (i, start) in [0o2644_u32, 0o6755].into_iter().enumerate() {
        let dest = dir.join(format!("f{i}.bin"));
        std::fs::write(&dest, b"old").unwrap();
        std::fs::hard_link(&dest, dir.join(format!("f{i}.link"))).unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(start)).unwrap();
        let before = std::fs::metadata(&dest).unwrap().permissions().mode();
        if before & 0o6000 == 0 {
            eprintln!("set-id bits not kept here ({before:o}): {start:o} skipped");
            continue;
        }
        let err = replace_local_file_with(&dest, b"new", |f, _| {
            let mode = f.metadata()?.permissions().mode();
            assert_eq!(mode & 0o6000, 0, "mode {mode:o} while writing");
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, start & 0o777, "{start:o}: mode {mode:o}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_drops_set_id_bits() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-set-id");
    for (name, hard_link) in [("renamed.bin", false), ("in-place.bin", true)] {
        let dest = dir.join(name);
        std::fs::write(&dest, b"old").unwrap();
        if hard_link {
            std::fs::hard_link(&dest, dir.join(format!("{name}.link"))).unwrap();
        }
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o6755)).unwrap();
        let before = std::fs::metadata(&dest).unwrap().permissions().mode();
        if before & 0o6000 == 0 {
            eprintln!("set-id bits not kept here ({before:o}): {name} skipped");
            continue;
        }
        replace_local_file(&dest, b"new").unwrap();
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755, "{name}: mode {mode:o}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    }
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn replace_local_file_writes_into_an_owner_only_temp_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("replace-temp-mode");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old").unwrap();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
    replace_local_file_with(&dest, b"new", |f, d| {
        let mode = f.metadata()?.permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "temp file mode {mode:o} during the write"
        );
        std::io::Write::write_all(f, d)
    })
    .unwrap();
    let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644, "mode {mode:o}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn temp_dir_of_handles_bare_and_rootless_paths() {
    assert_eq!(temp_dir_of(Path::new("app.log")).unwrap(), Path::new("."));
    assert_eq!(
        temp_dir_of(Path::new("logs/app.log")).unwrap(),
        Path::new("logs")
    );
    for no_name in ["/", ".."] {
        let err = temp_dir_of(Path::new(no_name)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{no_name}");
        assert!(err.to_string().contains("no file name"), "{err}");
    }
}

#[test]
fn replace_local_file_accepts_a_long_destination_name() {
    let dir = test_dir("replace-long");
    let dest = dir.join("n".repeat(250));
    replace_local_file(&dest, b"long").unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"long");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// Basic-auth HTTP client aimed at a local wiremock `port`.
fn transfer_test_client(port: u16) -> WinrmClient {
    let config = crate::config::WinrmConfig {
        port: Some(port),
        auth_method: crate::config::AuthMethod::Basic,
        encryption: crate::config::EncryptionMode::Never,
        operation_timeout_secs: 2,
        ..crate::config::WinrmConfig::http()
    };
    WinrmClient::new(config, crate::config::WinrmCredentials::new("u", "p", "")).unwrap()
}

/// Mount Create, Command, Send, Receive (with optional delay and stdout),
/// Signal, and Delete responders on `server`.
async fn mount_transfer_mocks(
    server: &wiremock::MockServer,
    stdout_b64: &str,
    receive_delay: Option<Duration>,
) {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r"<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>TR-SHELL</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r"<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>TR-CMD</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(server)
        .await;

    let stream = if stdout_b64.is_empty() {
        String::new()
    } else {
        format!(r#"<rsp:Stream Name="stdout" CommandId="TR-CMD">{stdout_b64}</rsp:Stream>"#)
    };
    let receive_body = format!(
        r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
            {stream}
            <rsp:CommandState CommandId="TR-CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                <rsp:ExitCode>0</rsp:ExitCode>
            </rsp:CommandState>
        </rsp:ReceiveResponse></s:Body></s:Envelope>"#
    );
    let mut receive_resp = ResponseTemplate::new(200).set_body_string(receive_body);
    if let Some(delay) = receive_delay {
        receive_resp = receive_resp.set_delay(delay);
    }
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(receive_resp)
        .mount(server)
        .await;

    for action in [ACTION_SEND, ACTION_SIGNAL, ACTION_DELETE] {
        Mock::given(method("POST"))
            .and(body_string_contains(action))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(server)
            .await;
    }
}

#[tokio::test]
async fn new_transfer_entry_points_apply_remote_path_policy_first() {
    let server = wiremock::MockServer::start().await;
    let client = transfer_test_client(server.address().port());
    let local = Path::new("/nonexistent/winrm-rs");
    let remote = "//h/s/f";

    let results = [
        (
            "upload_file_with_timeout",
            client
                .upload_file_with_timeout("127.0.0.1", local, remote, Duration::from_secs(5))
                .await,
        ),
        (
            "upload_file_with_cancel",
            client
                .upload_file_with_cancel(
                    "127.0.0.1",
                    local,
                    remote,
                    crate::CancellationToken::new(),
                )
                .await,
        ),
        (
            "download_file_with_cancel",
            client
                .download_file_with_cancel(
                    "127.0.0.1",
                    remote,
                    local,
                    crate::CancellationToken::new(),
                )
                .await,
        ),
    ];
    for (name, result) in results {
        match result {
            Err(WinrmError::Transfer(TransferError::RemotePath(m))) => {
                assert!(m.contains("RemotePathPolicy::LocalDrive"), "{name}: {m}");
            }
            other => panic!("{name}: expected Transfer(RemotePath), got {other:?}"),
        }
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn transfer_with_cancel_honours_pre_cancelled_token() {
    let server = wiremock::MockServer::start().await;
    let client = transfer_test_client(server.address().port());
    let token = crate::CancellationToken::new();
    token.cancel();

    let missing = Path::new("/nonexistent/winrm-rs-cancelled");
    let up = client
        .upload_file_with_cancel("127.0.0.1", missing, r"C:\temp\a.bin", token.clone())
        .await;
    assert!(matches!(up, Err(WinrmError::Cancelled)), "{up:?}");

    let down = client
        .download_file_with_cancel("127.0.0.1", r"C:\temp\a.bin", missing, token)
        .await;
    assert!(matches!(down, Err(WinrmError::Cancelled)), "{down:?}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn upload_file_with_timeout_zero_returns_timeout_without_sending() {
    let server = wiremock::MockServer::start().await;
    let client = transfer_test_client(server.address().port());
    let missing = Path::new("/nonexistent/winrm-rs-zero");
    let err = client
        .upload_file_with_timeout("127.0.0.1", missing, r"C:\temp\a.bin", Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Timeout(1)), "{err:?}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn upload_file_with_timeout_succeeds_and_closes_shell() {
    use crate::soap::namespaces::ACTION_DELETE;

    let server = wiremock::MockServer::start().await;
    mount_transfer_mocks(&server, "", None).await;

    let dir = test_dir("upload-timeout-ok");
    let local = dir.join("payload.txt");
    std::fs::write(&local, b"timed upload payload").unwrap();

    let client = transfer_test_client(server.address().port());
    let n = client
        .upload_file_with_timeout(
            "127.0.0.1",
            &local,
            r"C:\temp\payload.txt",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(n, 20);
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(ACTION_DELETE)),
        "upload shell was not deleted"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn upload_file_with_timeout_expires_and_deletes_shell() {
    use crate::soap::namespaces::ACTION_DELETE;

    let server = wiremock::MockServer::start().await;
    mount_transfer_mocks(&server, "", Some(Duration::from_secs(5))).await;

    let dir = test_dir("upload-timeout-exp");
    let local = dir.join("payload.txt");
    std::fs::write(&local, b"slow upload").unwrap();

    let client = transfer_test_client(server.address().port());
    let err = client
        .upload_file_with_timeout(
            "127.0.0.1",
            &local,
            r"C:\temp\payload.txt",
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Timeout(1)), "{err:?}");
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(ACTION_DELETE)),
        "upload shell was not deleted on timeout"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn upload_file_with_cancel_succeeds_and_cancels_in_flight() {
    use crate::soap::namespaces::ACTION_DELETE;

    // Happy path.
    let ok_server = wiremock::MockServer::start().await;
    mount_transfer_mocks(&ok_server, "", None).await;
    let dir = test_dir("upload-cancel");
    let local = dir.join("payload.txt");
    std::fs::write(&local, b"cancelable").unwrap();

    let ok_client = transfer_test_client(ok_server.address().port());
    let n = ok_client
        .upload_file_with_cancel(
            "127.0.0.1",
            &local,
            r"C:\temp\payload.txt",
            crate::CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(n, 10);

    // Mid-upload cancellation deletes the shell.
    let slow_server = wiremock::MockServer::start().await;
    mount_transfer_mocks(&slow_server, "", Some(Duration::from_secs(5))).await;
    let slow_client = transfer_test_client(slow_server.address().port());
    let token = crate::CancellationToken::new();
    let trigger = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        trigger.cancel();
    });

    let err = slow_client
        .upload_file_with_cancel("127.0.0.1", &local, r"C:\temp\payload.txt", token)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "{err:?}");
    let requests = slow_server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(ACTION_DELETE)),
        "upload shell was not deleted on cancel"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn download_file_with_cancel_succeeds_and_cancels_in_flight() {
    use crate::soap::namespaces::ACTION_DELETE;

    let dir = test_dir("download-cancel");
    let payload = b"downloaded via cancelable call";
    // Happy path.
    let ok_server = wiremock::MockServer::start().await;
    let encoded_stdout = B64.encode(B64.encode(payload));
    mount_transfer_mocks(&ok_server, &encoded_stdout, None).await;

    let ok_dest = dir.join("ok.bin");
    let ok_client = transfer_test_client(ok_server.address().port());
    let n = ok_client
        .download_file_with_cancel(
            "127.0.0.1",
            r"C:\temp\ok.bin",
            &ok_dest,
            crate::CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(n, u64::try_from(payload.len()).unwrap());
    assert_eq!(std::fs::read(&ok_dest).unwrap(), payload);

    // Mid-download cancellation deletes the shell and writes no local file.
    let slow_server = wiremock::MockServer::start().await;
    mount_transfer_mocks(&slow_server, &encoded_stdout, Some(Duration::from_secs(5))).await;
    let slow_dest = dir.join("cancelled.bin");
    let slow_client = transfer_test_client(slow_server.address().port());
    let token = crate::CancellationToken::new();
    let trigger = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        trigger.cancel();
    });

    let err = slow_client
        .download_file_with_cancel("127.0.0.1", r"C:\temp\ok.bin", &slow_dest, token)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "{err:?}");
    assert!(!slow_dest.exists());
    let requests = slow_server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(ACTION_DELETE)),
        "download shell was not deleted on cancel"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tracing_test::traced_test]
#[tokio::test]
async fn upload_and_download_emit_debug_tracing_spans() {
    let server = wiremock::MockServer::start().await;
    let payload = b"traced";
    let encoded_stdout = B64.encode(B64.encode(payload));
    mount_transfer_mocks(&server, &encoded_stdout, None).await;

    let dir = test_dir("transfer-tracing");
    let src = dir.join("in.bin");
    let dst = dir.join("out.bin");
    std::fs::write(&src, payload).unwrap();

    let client = transfer_test_client(server.address().port());
    client
        .upload_file("127.0.0.1", &src, r"C:\temp\traced-up.bin")
        .await
        .unwrap();
    client
        .download_file("127.0.0.1", r"C:\temp\traced-down.bin", &dst)
        .await
        .unwrap();

    assert!(logs_contain("upload_file"));
    assert!(logs_contain("traced-up.bin"));
    assert!(logs_contain("download_file"));
    assert!(logs_contain("traced-down.bin"));
    std::fs::remove_dir_all(&dir).ok();
}

/// If `stop` becomes ready just as `read_local` wins its biased select (or
/// before `open_shell` has ever been polled), no `Create` request is sent.
#[tokio::test]
async fn upload_file_until_does_not_create_shell_if_stopped_after_local_read() {
    let server = wiremock::MockServer::start().await;
    mount_transfer_mocks(&server, "", None).await;

    let dir = test_dir("upload-stop-after-read");
    let local = dir.join("payload.txt");
    std::fs::write(&local, b"never send after stop").unwrap();
    let client = transfer_test_client(server.address().port());

    // Poll 1: pre-read_local check; poll 2: while read_local is pending (or
    // post-read_local if read_local finished synchronously); poll 3:
    // post-read_local check (or open_shell select before open is polled).
    // None of them may send a Create request.
    for trigger_at in 1..=3_u8 {
        let mut polls = 0_u8;
        let stop = std::future::poll_fn(move |_cx| {
            polls += 1;
            if polls >= trigger_at {
                Poll::Ready(WinrmError::Cancelled)
            } else {
                Poll::Pending
            }
        });
        let err = client
            .upload_file_until("127.0.0.1", &local, r"C:\temp\payload.txt", stop, true)
            .await
            .unwrap_err();
        assert!(
            matches!(err, WinrmError::Cancelled),
            "trigger_at={trigger_at}: {err:?}"
        );
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "Create must not be sent after stop became ready"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The transfer scripts, run by the PowerShell they are written for. Windows
/// only: the Windows test job of CI is where these run.
#[cfg(windows)]
mod on_windows {
    use super::*;

    /// What `powershell.exe` gave for a script.
    struct Ran {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    }

    /// Run `script` as a transfer launches it: the same executable, with the
    /// arguments of [`transfer_args`] and optional `stdin_data`.
    fn run_with_stdin(script: &str, stdin_data: Option<&[u8]>) -> Ran {
        use std::io::Write as _;
        use std::process::Stdio;

        let root = std::env::var("SystemRoot").expect("SystemRoot is set on Windows");
        let exe = POWERSHELL_EXE.replace("%SystemRoot%", &root);
        let encoded = encode_powershell_command(script);
        #[expect(clippy::disallowed_methods, reason = "test-only subprocess")]
        let mut child = std::process::Command::new(exe)
            .args(transfer_args(&encoded))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("powershell.exe spawns");
        if let Some(data) = stdin_data {
            let mut stdin = child.stdin.take().expect("piped stdin");
            let _ = stdin.write_all(data);
        } else {
            drop(child.stdin.take());
        }
        let out = child.wait_with_output().expect("powershell.exe finishes");
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn run(script: &str) -> Ran {
        run_with_stdin(script, None)
    }

    /// A drive letter this machine does not use, from `Z` down.
    fn unused_drive() -> Option<char> {
        ('D'..='Z')
            .rev()
            .find(|letter| !Path::new(&format!(r"{letter}:\")).exists())
    }

    #[test]
    fn the_scripts_write_and_read_a_file_under_each_policy() {
        let dir = test_dir("scripts-on-windows");
        for policy in POLICIES {
            let file = dir.join(format!("{policy:?}.bin"));
            let path = file.to_str().expect("a UTF-8 temporary path");
            let tmp = format!(".winrm-rs-{policy:?}.tmp");

            let stdin = format!("{}\n{}\n:END\n", B64.encode(b"abc"), B64.encode(b"def"));
            let up = run_with_stdin(
                &streaming_upload_script(path, policy, &tmp, false),
                Some(stdin.as_bytes()),
            );
            assert_eq!(up.code, Some(0), "{policy:?}: {}", up.stderr);
            assert_eq!(std::fs::read(&file).unwrap(), b"abcdef", "{policy:?}");
            assert_eq!(leftover_temp_files(&dir), 0);

            // Verified upload overwrite + empty file + mismatch refusal.
            let expected = hex_lower(&Sha256::digest(b"verified-new"));
            let sha_stdin = format!("{}\n:SHA256:{expected}\n", B64.encode(b"verified-new"));
            let up_sha = run_with_stdin(
                &streaming_upload_script(path, policy, &tmp, true),
                Some(sha_stdin.as_bytes()),
            );
            assert_eq!(up_sha.code, Some(0), "{policy:?}: {}", up_sha.stderr);
            assert_eq!(
                parse_upload_sha256(up_sha.stdout.as_bytes()).unwrap(),
                Some(expected)
            );
            assert_eq!(std::fs::read(&file).unwrap(), b"verified-new", "{policy:?}");

            // Mismatch emits actual :SHA256: and leaves file untouched.
            let bad_stdin = format!("{}\n:SHA256:{}\n", B64.encode(b"tampered"), "0".repeat(64));
            let up_bad = run_with_stdin(
                &streaming_upload_script(path, policy, &tmp, true),
                Some(bad_stdin.as_bytes()),
            );
            assert_ne!(up_bad.code, Some(0), "{policy:?}");
            assert!(
                parse_upload_sha256(up_bad.stdout.as_bytes())
                    .unwrap()
                    .is_some(),
                "host must emit actual digest on mismatch: {}",
                up_bad.stdout
            );
            assert_eq!(std::fs::read(&file).unwrap(), b"verified-new", "{policy:?}");
            assert_eq!(leftover_temp_files(&dir), 0);

            let read = run(&streaming_download_script(path, policy, true));
            assert_eq!(read.code, Some(0), "{policy:?}: {}", read.stderr);
            let mut decoder = DownloadStreamDecoder::new(Some(1024), true);
            let mut decoded = Vec::new();
            decoder.push(read.stdout.as_bytes(), &mut decoded).unwrap();
            decoder.finish(&mut decoded).unwrap();
            decoder.verify_digest().unwrap();
            assert_eq!(decoded, b"verified-new", "{policy:?}");
            assert_eq!(decoder.total_bytes(), Some(12));
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `NUL` is the one device name every Windows version resolves to a
    /// device path, in any directory.
    #[test]
    fn the_host_refuses_a_device_name_under_local_drive() {
        let device = std::env::temp_dir().join("nul");
        let path = device.to_str().expect("a UTF-8 temporary path");
        let ran = run(&streaming_download_script(
            path,
            RemotePathPolicy::LocalDrive,
            false,
        ));
        assert_eq!(ran.code, Some(1), "{}", ran.stderr);
        assert!(ran.stdout.is_empty(), "{}", ran.stdout);
        let refusal = r"RemotePathPolicy::LocalDrive refuses '\\.\nul' (drive type '";
        assert!(ran.stderr.contains(refusal), "{}", ran.stderr);
    }

    /// The script does not lean on the client's check of the text: what does
    /// not start with a letter, `:` and a separator has no drive type, and is
    /// refused without being resolved.
    #[test]
    fn the_host_refuses_what_does_not_start_with_a_drive_under_local_drive() {
        for path in [
            "winrm-rs-relative.bin",
            "C:winrm-rs-relative.bin",
            r"\\localhost\C$\Windows\win.ini",
            r"\\.\C:\Windows\win.ini",
            r"\\?\C:\Windows\win.ini",
        ] {
            let ran = run(&streaming_download_script(
                path,
                RemotePathPolicy::LocalDrive,
                false,
            ));
            assert_eq!(ran.code, Some(1), "{path}: {}", ran.stderr);
            assert!(ran.stdout.is_empty(), "{path}: {}", ran.stdout);
            let refusal = format!("RemotePathPolicy::LocalDrive refuses '{path}' (drive type '')");
            assert!(ran.stderr.contains(&refusal), "{path}: {}", ran.stderr);
        }
    }

    /// A file whose long name is a device name with a blank after it, named
    /// by its short name: the path resolves to that long name, which in turn
    /// resolves to the device. The script refuses a path that does not
    /// resolve to itself. Skipped where the volume gives no short names.
    #[test]
    fn the_host_refuses_a_short_name_that_stands_for_a_device() {
        let dir = test_dir("short-name-on-windows");
        // Only a verbatim path can name `nul ` as a file.
        let verbatim = format!(r"\\?\{}", dir.display());
        std::fs::write(format!(r"{verbatim}\nul "), b"planted").expect("a file named `nul `");
        let alias = dir.join("NUL~1");
        if alias.exists() {
            let path = alias.to_str().expect("a UTF-8 temporary path");
            let ran = run(&streaming_download_script(
                path,
                RemotePathPolicy::LocalDrive,
                false,
            ));
            assert_eq!(ran.code, Some(1), "{}", ran.stderr);
            assert!(ran.stdout.is_empty(), "{}", ran.stdout);
            let refusal = "RemotePathPolicy::LocalDrive refuses '";
            assert!(ran.stderr.contains(refusal), "{}", ran.stderr);
            // The long name on .NET's current path handling; the device, at
            // once, on the one Windows PowerShell 4 still uses.
            let named = [r"\nul ' (drive type '", r"'\\.\nul' (drive type '"]
                .into_iter()
                .any(|end| ran.stderr.contains(end));
            assert!(named, "{}", ran.stderr);
        } else {
            eprintln!("no short name on this volume: test skipped");
        }
        std::fs::remove_dir_all(&verbatim).ok();
    }

    /// A quote, a typographic quote, a dollar and a subexpression in a file
    /// name: the scripts write and read that very file.
    #[test]
    fn the_scripts_take_a_name_with_quotes_and_dollars_as_text() {
        let dir = test_dir("quotes-on-windows");
        for policy in POLICIES {
            let file = dir.join(format!("{policy:?} it's \u{2019} $(Get-Date) $HOME.bin"));
            let path = file.to_str().expect("a UTF-8 temporary path");
            let tmp = format!(".winrm-rs-q-{policy:?}.tmp");
            let stdin = format!("{}\n:END\n", B64.encode(b"abc"));

            let written = run_with_stdin(
                &streaming_upload_script(path, policy, &tmp, false),
                Some(stdin.as_bytes()),
            );
            assert_eq!(written.code, Some(0), "{policy:?}: {}", written.stderr);
            assert_eq!(std::fs::read(&file).unwrap(), b"abc", "{policy:?}");

            let read = run(&streaming_download_script(path, policy, false));
            assert_eq!(read.code, Some(0), "{policy:?}: {}", read.stderr);
            let mut decoder = DownloadStreamDecoder::new(None, false);
            let mut decoded = Vec::new();
            decoder.push(read.stdout.as_bytes(), &mut decoded).unwrap();
            decoder.finish(&mut decoded).unwrap();
            assert_eq!(decoded, b"abc", "{policy:?}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The refusal quotes the path as text too, and as the caller gave it:
    /// on a drive that is not local nothing is resolved.
    #[test]
    fn the_refusal_quotes_a_path_with_quotes_and_dollars_as_text() {
        let Some(letter) = unused_drive() else {
            eprintln!("every drive letter is in use: test skipped");
            return;
        };
        let path = format!(r"{letter}:\it's $(Get-Date) $HOME~1.bin");
        let refused = run(&streaming_download_script(
            &path,
            RemotePathPolicy::LocalDrive,
            false,
        ));
        assert_eq!(refused.code, Some(1), "{}", refused.stderr);
        let refusal =
            format!("RemotePathPolicy::LocalDrive refuses '{path}' (drive type 'NoRootDirectory')");
        assert!(refused.stderr.contains(&refusal), "{}", refused.stderr);
    }

    /// A drive that does not exist is not a local drive. Under `Any` the
    /// same path fails when it is opened, without a word of the policy.
    #[test]
    fn the_host_refuses_a_missing_drive_under_local_drive_only() {
        let Some(letter) = unused_drive() else {
            eprintln!("every drive letter is in use: test skipped");
            return;
        };
        let path = format!(r"{letter}:\winrm-rs\missing.bin");

        let refused = run(&streaming_download_script(
            &path,
            RemotePathPolicy::LocalDrive,
            false,
        ));
        assert_eq!(refused.code, Some(1), "{}", refused.stderr);
        let refusal =
            format!("RemotePathPolicy::LocalDrive refuses '{path}' (drive type 'NoRootDirectory')");
        assert!(refused.stderr.contains(&refusal), "{}", refused.stderr);

        let unchecked = run(&streaming_download_script(
            &path,
            RemotePathPolicy::Any,
            false,
        ));
        assert_eq!(unchecked.code, Some(1), "{}", unchecked.stderr);
        assert!(
            !unchecked.stderr.contains("RemotePathPolicy"),
            "{}",
            unchecked.stderr
        );
    }
}

// === Streaming transfer & DownloadStreamDecoder unit / wiremock tests ===

#[test]
fn transfer_options_debug_redacts_callback_and_token() {
    let opts = TransferOptions::new()
        .timeout(Duration::from_secs(10))
        .cancel(CancellationToken::new())
        .verify_sha256(true)
        .max_download_bytes(Some(1024))
        .on_progress(|_| {});
    let dbg = format!("{opts:?}");
    assert!(dbg.contains("TransferOptions"), "{dbg}");
    assert!(dbg.contains("verify_sha256: true"), "{dbg}");
    assert!(dbg.contains("<token>"), "{dbg}");
    assert!(dbg.contains("<callback>"), "{dbg}");
}

#[test]
fn download_stream_decoder_handles_split_chunks_metadata_and_sha256() {
    let payload = b"streaming download payload with \x00 binary bytes!";
    let digest = hex_lower(&Sha256::digest(payload));
    let stream = format!(
        ":SIZE:{}\r\n{}\r\n{}\r\n:SHA256:{}\r\n",
        payload.len(),
        B64.encode(&payload[..17]),
        B64.encode(&payload[17..]),
        digest,
    );
    // Feed 3 bytes at a time to exercise arbitrary split boundaries.
    let mut dec = DownloadStreamDecoder::new(Some(1024), true);
    let mut out = Vec::new();
    for slice in stream.as_bytes().chunks(3) {
        dec.push(slice, &mut out).unwrap();
    }
    dec.finish(&mut out).unwrap();
    dec.verify_digest().unwrap();
    assert_eq!(out, payload);
    assert_eq!(dec.total_bytes(), Some(payload.len() as u64));
    assert_eq!(dec.bytes_decoded(), payload.len() as u64);
}

#[test]
fn download_stream_decoder_flushes_huge_single_line_in_bounded_memory() {
    // 200 KiB raw -> ~273 KiB single-line base64 with no newlines (> 128 KiB flush threshold).
    let payload: Vec<u8> = (0u32..200_000).map(|i| (i % 251) as u8).collect();
    let b64 = B64.encode(&payload);
    let mut dec = DownloadStreamDecoder::new(Some(300_000), false);
    let mut out = Vec::new();
    dec.push(b64.as_bytes(), &mut out).unwrap();
    assert!(!out.is_empty(), "must flush before EOF to keep RAM O(1)");
    dec.finish(&mut out).unwrap();
    assert_eq!(out, payload);
}

#[test]
fn download_stream_decoder_rejects_limits_bad_control_lines_and_mismatches() {
    // :SIZE: over limit fails immediately.
    let mut dec = DownloadStreamDecoder::new(Some(100), false);
    let mut out = Vec::new();
    let err = dec.push(b":SIZE:101\n", &mut out).unwrap_err();
    assert!(matches!(
        err,
        WinrmError::Transfer(TransferError::SizeLimit { limit: 100 })
    ));

    // Lying :SIZE:10 followed by 20 raw bytes fails incrementally.
    let mut dec = DownloadStreamDecoder::new(Some(10), false);
    let data = format!(":SIZE:10\n{}\n", B64.encode([0x41u8; 20]));
    let err = dec.push(data.as_bytes(), &mut out).unwrap_err();
    assert!(matches!(
        err,
        WinrmError::Transfer(TransferError::SizeLimit { limit: 10 })
    ));

    // Over-long control line (> 256 bytes) is rejected without OOM.
    let mut dec = DownloadStreamDecoder::new(None, false);
    let huge_ctrl = format!(":{}", "A".repeat(300));
    let err = dec.push(huge_ctrl.as_bytes(), &mut out).unwrap_err();
    assert!(matches!(
        err,
        WinrmError::Transfer(TransferError::Decode(_))
    ));

    // Unknown control line and duplicate :SIZE: are rejected.
    let mut dec = DownloadStreamDecoder::new(None, false);
    assert!(matches!(
        dec.push(b":UNKNOWN:1\n", &mut out),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));
    let mut dec = DownloadStreamDecoder::new(None, false);
    dec.push(b":SIZE:1\n", &mut out).unwrap();
    assert!(matches!(
        dec.push(b":SIZE:2\n", &mut out),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));

    // SHA-256 mismatch and missing digest.
    let mut dec = DownloadStreamDecoder::new(None, true);
    let wrong = "0".repeat(64);
    let s = format!("{}\n:SHA256:{wrong}\n", B64.encode(b"abc"));
    dec.push(s.as_bytes(), &mut out).unwrap();
    dec.finish(&mut out).unwrap();
    assert!(matches!(
        dec.verify_digest(),
        Err(WinrmError::Transfer(TransferError::ChecksumMismatch { .. }))
    ));

    let mut dec = DownloadStreamDecoder::new(None, true);
    dec.push(B64.encode(b"abc").as_bytes(), &mut out).unwrap();
    dec.finish(&mut out).unwrap();
    assert!(matches!(
        dec.verify_digest(),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));
}

/// Extract every `<rsp:Stream Name="stdin">` payload and `End="true"` flag from
/// recorded wiremock requests.
fn recorded_sends(requests: &[wiremock::Request]) -> Vec<(Vec<u8>, bool)> {
    use crate::soap::namespaces::ACTION_SEND;
    requests
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|b| b.contains(ACTION_SEND))
        .map(|b| {
            let after = b.split_once(r#"<rsp:Stream Name="stdin""#).unwrap().1;
            let (attrs, rest) = after.split_once('>').unwrap();
            let b64 = rest.split_once("</rsp:Stream>").unwrap().0;
            (B64.decode(b64).unwrap(), attrs.contains(r#"End="true""#))
        })
        .collect()
}

/// Decode all PowerShell `-EncodedCommand` scripts sent in `requests`.
fn recorded_ps_scripts(requests: &[wiremock::Request]) -> Vec<String> {
    let (open, close) = ("<rsp:Arguments>", "</rsp:Arguments>");
    let mut scripts = Vec::new();
    for req in requests {
        let body = String::from_utf8_lossy(&req.body);
        let mut after_flag = false;
        let mut rest = body.as_ref();
        while let Some(start) = rest.find(open) {
            let tail = &rest[start + open.len()..];
            let Some(end) = tail.find(close) else { break };
            let val = tail[..end].trim();
            rest = &tail[end + close.len()..];
            if after_flag && let Ok(bytes) = B64.decode(val) {
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                if let Ok(s) = String::from_utf16(&u16s) {
                    scripts.push(s);
                }
            }
            after_flag = val == "-EncodedCommand";
        }
    }
    scripts
}

#[tokio::test]
async fn streaming_upload_10mib_with_progress_and_sha256() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    const SIZE: usize = 10 * 1024 * 1024; // 10 MiB
    let payload: Vec<u8> = (0u32..SIZE as u32)
        .map(|i| ((i.wrapping_mul(31)) & 0xFF) as u8)
        .collect();
    let expected_sha = hex_lower(&Sha256::digest(&payload));

    let dir = test_dir("upload-10mib");
    let local = dir.join("big.bin");
    std::fs::write(&local, &payload).unwrap();

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S10</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C10</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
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
    let host_stdout = B64.encode(format!(":SHA256:{expected_sha}\r\n").as_bytes());
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="C10">{host_stdout}</rsp:Stream>
                <rsp:CommandState CommandId="C10" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>0</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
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

    let mut progress_events = Vec::new();
    let client = transfer_test_client(server.address().port());
    let uploaded = client
        .upload_file_with_options(
            "127.0.0.1",
            &local,
            r"C:\temp\big.bin",
            TransferOptions::new()
                .verify_sha256(true)
                .on_progress(|p| progress_events.push(p)),
        )
        .await
        .unwrap();
    assert_eq!(uploaded, SIZE as u64);
    assert!(
        progress_events.len() >= 160,
        "expected >=160 progress ticks"
    );
    assert_eq!(
        progress_events.last().copied(),
        Some(TransferProgress {
            bytes_transferred: SIZE as u64,
            total_bytes: Some(SIZE as u64),
        })
    );
    for w in progress_events.windows(2) {
        assert!(w[0].bytes_transferred <= w[1].bytes_transferred);
    }

    let requests = server.received_requests().await.unwrap();
    // Exactly ONE PowerShell command for the entire 10 MiB file.
    assert_eq!(recorded_ps_scripts(&requests).len(), 1);
    let sends = recorded_sends(&requests);
    assert!(sends.len() >= 160);
    // Every Send envelope stays within max_envelope_size (153,600).
    for req in &requests {
        if String::from_utf8_lossy(&req.body).contains(ACTION_SEND) {
            assert!(
                req.body.len() <= 153_600,
                "Send envelope {} exceeded 153600",
                req.body.len()
            );
        }
    }
    // Reassemble every base64 line from stdin and verify bit-for-bit equality + SHA256 sentinel.
    let mut stdin_text = String::new();
    for (i, (chunk, end)) in sends.iter().enumerate() {
        assert_eq!(*end, i + 1 == sends.len());
        stdin_text.push_str(std::str::from_utf8(chunk).unwrap());
    }
    let mut reconstructed = Vec::with_capacity(SIZE);
    let mut saw_sha = None;
    for line in stdin_text.lines() {
        if let Some(hex) = line.strip_prefix(":SHA256:") {
            saw_sha = Some(hex.to_string());
        } else if !line.is_empty() {
            reconstructed.extend_from_slice(&B64.decode(line).unwrap());
        }
    }
    assert_eq!(saw_sha.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(reconstructed, payload);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_upload_mid_transfer_error_runs_remote_temp_cleanup_and_closes_shell() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S-ERR</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C-ERR</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    // First Send succeeds, second Send fails with HTTP 503.
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_SEND))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_SEND))
        .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
        .mount(&server)
        .await;
    // Cleanup command's Receive returns Done(0).
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:CommandState CommandId="C-ERR" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>0</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
        ))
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

    let dir = test_dir("upload-mid-err");
    let local = dir.join("multi.bin");
    // 100 KiB -> 2 Send chunks (64 KiB + 36 KiB).
    std::fs::write(&local, vec![0xABu8; 100 * 1024]).unwrap();

    let client = transfer_test_client(server.address().port());
    let err = client
        .upload_file("127.0.0.1", &local, r"C:\temp\multi.bin")
        .await
        .unwrap_err();
    assert!(
        matches!(err, WinrmError::HttpStatus { status: 503, .. }),
        "{err:?}"
    );

    let requests = server.received_requests().await.unwrap();
    let scripts = recorded_ps_scripts(&requests);
    assert_eq!(
        scripts.len(),
        2,
        "expected upload + temp cleanup: {scripts:?}"
    );
    assert!(
        scripts[1].contains("[IO.File]::Delete($tmp)"),
        "second command must clean up remote temp file: {}",
        scripts[1]
    );
    // Both scripts must reference the exact same generated `.winrm-rs-*.tmp` name.
    let extract_tmp = |s: &str| {
        let start = s.find(".winrm-rs-").expect("temp name");
        let end = s[start..].find('\'').expect("end quote");
        s[start..start + end].to_string()
    };
    assert_eq!(extract_tmp(&scripts[0]), extract_tmp(&scripts[1]));
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(ACTION_DELETE)),
        "shell must be deleted"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_upload_surfaces_host_local_drive_refusal_when_send_gets_pipe_fault() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S-REF</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C-REF</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    // Host exited immediately on drive check, so Send receives a SOAP fault.
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_SEND))
        .respond_with(ResponseTemplate::new(500).set_body_string(
            r#"<s:Envelope><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">The pipe has been ended.</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
        ))
        .mount(&server)
        .await;
    let refusal =
        B64.encode(b"RemotePathPolicy::LocalDrive refuses 'T:\\f.bin' (drive type 'Network')\r\n");
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stderr" CommandId="C-REF">{refusal}</rsp:Stream>
                <rsp:CommandState CommandId="C-REF" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>1</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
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

    let dir = test_dir("upload-refusal");
    let local = dir.join("f.bin");
    std::fs::write(&local, b"data").unwrap();

    let client = transfer_test_client(server.address().port());
    let err = client
        .upload_file("127.0.0.1", &local, r"T:\f.bin")
        .await
        .unwrap_err();
    match err {
        WinrmError::Transfer(TransferError::Host(msg)) => {
            assert!(
                msg.contains(
                    "RemotePathPolicy::LocalDrive refuses 'T:\\f.bin' (drive type 'Network')"
                ),
                "{msg}"
            );
        }
        other => panic!("expected TransferError::Host, got {other:?}"),
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_upload_detects_sha256_mismatch_and_refuses_directory_locally() {
    let dir = test_dir("upload-sha-mismatch");
    let local = dir.join("f.bin");
    std::fs::write(&local, b"hello").unwrap();

    // Passing a directory fails locally with zero HTTP traffic.
    let unused = wiremock::MockServer::start().await;
    let unused_client = transfer_test_client(unused.address().port());
    let err = unused_client
        .upload_file("127.0.0.1", &dir, r"C:\temp\dir.bin")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        WinrmError::Transfer(TransferError::LocalRead { .. })
    ));
    assert!(unused.received_requests().await.unwrap().is_empty());

    // Host reporting a wrong SHA-256 fails with ChecksumMismatch.
    let server = wiremock::MockServer::start().await;
    let wrong_stdout = B64.encode(format!(":SHA256:{}\r\n", "0".repeat(64)).as_bytes());
    mount_transfer_mocks(&server, &wrong_stdout, None).await;
    let client = transfer_test_client(server.address().port());
    let err = client
        .upload_file_with_options(
            "127.0.0.1",
            &local,
            r"C:\temp\f.bin",
            TransferOptions::new().verify_sha256(true),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            WinrmError::Transfer(TransferError::ChecksumMismatch { .. })
        ),
        "{err:?}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_download_10mib_with_progress_and_sha256() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    const SIZE: usize = 10 * 1024 * 1024; // 10 MiB
    let payload: Vec<u8> = (0u32..SIZE as u32)
        .map(|i| ((i.wrapping_mul(17)) & 0xFF) as u8)
        .collect();
    let expected_sha = hex_lower(&Sha256::digest(&payload));

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>DL10</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>DLC10</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;

    // Split the 10 MiB download across 5 Receive polls (2 MiB raw each),
    // each carrying 64 KiB base64 lines plus :SIZE: on the first and :SHA256: on the last.
    // Use a client with max_output_bytes = Some(1024) to PROVE streaming
    // downloads are no longer constrained by max_output_bytes!
    let polls: Vec<&[u8]> = payload.chunks(2 * 1024 * 1024).collect();
    for (idx, chunk) in polls.iter().enumerate() {
        use std::fmt::Write as _;

        let mut text = String::new();
        if idx == 0 {
            let _ = write!(text, ":SIZE:{SIZE}\r\n");
        }
        for block in chunk.chunks(65_536) {
            text.push_str(&B64.encode(block));
            text.push_str("\r\n");
        }
        let is_last = idx + 1 == polls.len();
        if is_last {
            let _ = write!(text, ":SHA256:{expected_sha}\r\n");
        }
        let state = if is_last {
            r#"<rsp:CommandState CommandId="DLC10" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>"#
        } else {
            r#"<rsp:CommandState CommandId="DLC10" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>"#
        };
        let body = format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="DLC10">{}</rsp:Stream>
                {state}
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            B64.encode(text.as_bytes()),
        );
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .up_to_n_times(1)
            .mount(&server)
            .await;
    }
    for action in [ACTION_SIGNAL, ACTION_DELETE] {
        Mock::given(method("POST"))
            .and(body_string_contains(action))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
            )
            .mount(&server)
            .await;
    }

    // Set max_output_bytes to just 1 KiB — download must STILL succeed because
    // it streams to disk under max_download_bytes (1 GiB default), AND allow a
    // generous max_envelope_size for the 2 MiB mock Receive responses.
    let config = crate::config::WinrmConfig {
        port: Some(server.address().port()),
        auth_method: crate::config::AuthMethod::Basic,
        encryption: crate::config::EncryptionMode::Never,
        max_envelope_size: 4 * 1024 * 1024,
        max_output_bytes: Some(1024),
        ..crate::config::WinrmConfig::http()
    };
    let client =
        WinrmClient::new(config, crate::config::WinrmCredentials::new("u", "p", "")).unwrap();

    let dir = test_dir("download-10mib");
    let dest = dir.join("big.bin");
    let mut progress_events = Vec::new();
    let downloaded = client
        .download_file_with_options(
            "127.0.0.1",
            r"C:\temp\big.bin",
            &dest,
            TransferOptions::new()
                .verify_sha256(true)
                .on_progress(|p| progress_events.push(p)),
        )
        .await
        .unwrap();

    assert_eq!(downloaded, SIZE as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert_eq!(leftover_temp_files(&dir), 0);
    assert_eq!(progress_events.len(), 5);
    assert_eq!(
        progress_events.last().copied(),
        Some(TransferProgress {
            bytes_transferred: SIZE as u64,
            total_bytes: Some(SIZE as u64),
        })
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_download_prevalidates_local_path_before_sending() {
    let server = wiremock::MockServer::start().await;
    let client = transfer_test_client(server.address().port());
    let dir = test_dir("dl-prevalidate");

    // 1. Existing directory as destination.
    let err = client
        .download_file("127.0.0.1", r"C:\temp\f.bin", &dir)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        WinrmError::Transfer(TransferError::LocalWrite { .. })
    ));

    // 2. Non-existent parent directory.
    let missing_parent = dir.join("no-such-dir").join("f.bin");
    let err = client
        .download_file("127.0.0.1", r"C:\temp\f.bin", &missing_parent)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        WinrmError::Transfer(TransferError::LocalWrite { .. })
    ));

    // 3. Symlink destination (Unix).
    #[cfg(unix)]
    {
        let target = dir.join("target.bin");
        let link = dir.join("link.bin");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = client
            .download_file("127.0.0.1", r"C:\temp\f.bin", &link)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            WinrmError::Transfer(TransferError::LocalWrite { .. })
        ));
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }

    // Zero HTTP requests must have been sent for any of the above.
    assert!(server.received_requests().await.unwrap().is_empty());
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_download_enforces_max_download_bytes_and_preserves_existing_file() {
    let server = wiremock::MockServer::start().await;
    let payload = b"0123456789abcdef"; // 16 bytes
    let stdout = format!(":SIZE:16\r\n{}\r\n", B64.encode(payload));
    mount_transfer_mocks(&server, &B64.encode(stdout.as_bytes()), None).await;

    let dir = test_dir("dl-max-bytes");
    let dest = dir.join("existing.bin");
    std::fs::write(&dest, b"original").unwrap();

    // Builder-level cap rejects 16-byte download when capped at 8 bytes.
    let capped_client = WinrmClient::builder(crate::config::WinrmConfig {
        port: Some(server.address().port()),
        auth_method: crate::config::AuthMethod::Basic,
        encryption: crate::config::EncryptionMode::Never,
        ..crate::config::WinrmConfig::http()
    })
    .credentials(crate::config::WinrmCredentials::new("u", "p", ""))
    .max_download_bytes(Some(8))
    .build()
    .unwrap();

    let err = capped_client
        .download_file("127.0.0.1", r"C:\temp\f.bin", &dest)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            WinrmError::Transfer(TransferError::SizeLimit { limit: 8 })
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"original");
    assert_eq!(leftover_temp_files(&dir), 0);

    // Per-transfer override `max_download_bytes(None)` lifts the cap.
    let n = capped_client
        .download_file_with_options(
            "127.0.0.1",
            r"C:\temp\f.bin",
            &dest,
            TransferOptions::new().max_download_bytes(None),
        )
        .await
        .unwrap();
    assert_eq!(n, 16);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_download_sha256_mismatch_leaves_existing_file_untouched() {
    let server = wiremock::MockServer::start().await;
    let payload = b"corrupted payload";
    let stdout = format!(
        ":SIZE:{}\r\n{}\r\n:SHA256:{}\r\n",
        payload.len(),
        B64.encode(payload),
        "f".repeat(64)
    );
    mount_transfer_mocks(&server, &B64.encode(stdout.as_bytes()), None).await;

    let dir = test_dir("dl-sha-mismatch");
    let dest = dir.join("dest.bin");
    std::fs::write(&dest, b"safe-original").unwrap();

    let client = transfer_test_client(server.address().port());
    let err = client
        .download_file_with_options(
            "127.0.0.1",
            r"C:\temp\f.bin",
            &dest,
            TransferOptions::new().verify_sha256(true),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            WinrmError::Transfer(TransferError::ChecksumMismatch { .. })
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"safe-original");
    assert_eq!(leftover_temp_files(&dir), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_upload_and_download_with_progress_wrappers_handle_empty_files() {
    let server = wiremock::MockServer::start().await;
    let empty_dl = B64.encode(b":SIZE:0\r\n");
    mount_transfer_mocks(&server, &empty_dl, None).await;

    let dir = test_dir("empty-progress");
    let src = dir.join("empty_in.bin");
    let dst = dir.join("empty_out.bin");
    std::fs::write(&src, b"").unwrap();

    let client = transfer_test_client(server.address().port());
    let mut up_ticks = Vec::new();
    let up = client
        .upload_file_with_progress("127.0.0.1", &src, r"C:\temp\empty.bin", |p| {
            up_ticks.push(p);
        })
        .await
        .unwrap();
    assert_eq!(up, 0);
    assert_eq!(
        up_ticks,
        vec![TransferProgress {
            bytes_transferred: 0,
            total_bytes: Some(0),
        }]
    );

    let mut down_ticks = Vec::new();
    let down = client
        .download_file_with_progress("127.0.0.1", r"C:\temp\empty.bin", &dst, |p| {
            down_ticks.push(p);
        })
        .await
        .unwrap();
    assert_eq!(down, 0);
    assert_eq!(std::fs::read(&dst).unwrap(), b"");
    assert_eq!(
        down_ticks,
        vec![TransferProgress {
            bytes_transferred: 0,
            total_bytes: Some(0),
        }]
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn download_stream_decoder_rejects_padding_flood_and_whitespace_flood() {
    let mut out = Vec::new();
    // Leading '=' at start of base64 line is rejected.
    let mut dec = DownloadStreamDecoder::new(Some(1024), false);
    assert!(matches!(
        dec.push(b"====\n", &mut out),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));

    // More than 2 '=' padding characters in a line is rejected immediately.
    let mut dec = DownloadStreamDecoder::new(Some(1024), false);
    assert!(matches!(
        dec.push(b"QQ===\n", &mut out),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));

    // Whitespace between '=' padding characters is rejected.
    let mut dec = DownloadStreamDecoder::new(Some(1024), false);
    assert!(matches!(
        dec.push(b"QQ= =\n", &mut out),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));

    // Huge '=' flood without newlines fails immediately (no OOM).
    let mut dec = DownloadStreamDecoder::new(None, false);
    let mut flood = b"QQ".to_vec();
    flood.extend(std::iter::repeat_n(b'=', 200_000));
    assert!(matches!(
        dec.push(&flood, &mut out),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));

    // Whitespace-only flood trips max_wire_bytes -> SizeLimit.
    let mut dec = DownloadStreamDecoder::new(Some(16), false);
    let spaces = vec![b' '; 100_000];
    assert!(matches!(
        dec.push(&spaces, &mut out),
        Err(WinrmError::Transfer(TransferError::SizeLimit { limit: 16 }))
    ));
}

#[test]
fn parse_upload_sha256_strict_validation() {
    let valid_upper = format!(":SHA256:{}\r\n", "AB".repeat(32));
    assert_eq!(
        parse_upload_sha256(valid_upper.as_bytes()).unwrap(),
        Some("ab".repeat(32))
    );
    assert_eq!(parse_upload_sha256(b"").unwrap(), None);
    assert!(matches!(
        parse_upload_sha256(&[0xff, 0xfe]),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));
    assert!(matches!(
        parse_upload_sha256(b":SHA256:not-a-hex-digest\r\n"),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));
    let dup = format!(
        ":SHA256:{}\r\n:SHA256:{}\r\n",
        "a".repeat(64),
        "b".repeat(64)
    );
    assert!(matches!(
        parse_upload_sha256(dup.as_bytes()),
        Err(WinrmError::Transfer(TransferError::Decode(_)))
    ));
}

#[tokio::test]
async fn streaming_upload_host_sha256_mismatch_with_nonzero_exit_reports_checksum_mismatch() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_CREATE))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S-MM</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_COMMAND))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C-MM</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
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
    let wrong_hex = "0".repeat(64);
    let stdout = B64.encode(format!(":SHA256:{wrong_hex}\r\n").as_bytes());
    let stderr = B64.encode(b"SHA-256 mismatch");
    Mock::given(method("POST"))
        .and(body_string_contains(ACTION_RECEIVE))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                <rsp:Stream Name="stdout" CommandId="C-MM">{stdout}</rsp:Stream>
                <rsp:Stream Name="stderr" CommandId="C-MM">{stderr}</rsp:Stream>
                <rsp:CommandState CommandId="C-MM" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                    <rsp:ExitCode>1</rsp:ExitCode>
                </rsp:CommandState>
            </rsp:ReceiveResponse></s:Body></s:Envelope>"#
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

    let dir = test_dir("upload-host-sha-nonzero");
    let local = dir.join("f.bin");
    std::fs::write(&local, b"payload").unwrap();

    let client = transfer_test_client(server.address().port());
    let err = client
        .upload_file_with_options(
            "127.0.0.1",
            &local,
            r"C:\temp\f.bin",
            TransferOptions::new().verify_sha256(true),
        )
        .await
        .unwrap_err();
    match err {
        WinrmError::Transfer(TransferError::ChecksumMismatch { expected, actual }) => {
            assert_eq!(expected, hex_lower(&Sha256::digest(b"payload")));
            assert_eq!(actual, wrong_hex);
        }
        other => panic!("expected ChecksumMismatch, got {other:?}"),
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn streaming_upload_early_exit_handles_exit_zero_running_fault_and_split_clixml() {
    use crate::soap::namespaces::{
        ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_RECEIVE, ACTION_SEND, ACTION_SIGNAL,
    };
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let dir = test_dir("upload-early-edge");
    let local = dir.join("f.bin");
    std::fs::write(&local, b"data").unwrap();

    let soap_fault = r#"<s:Envelope><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">The pipe has been ended.</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#;

    // 1. Send gets SOAP fault, Receive says Done with ExitCode 0 -> must NOT
    // return Ok; returns the original Send SOAP fault.
    {
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(ResponseTemplate::new(500).set_body_string(soap_fault))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>0</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .mount(&server)
            .await;
        for action in [ACTION_SIGNAL, ACTION_DELETE] {
            Mock::given(method("POST"))
                .and(body_string_contains(action))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
                )
                .mount(&server)
                .await;
        }
        let client = transfer_test_client(server.address().port());
        let err = client
            .upload_file("127.0.0.1", &local, r"C:\temp\f.bin")
            .await
            .unwrap_err();
        assert!(
            matches!(err, WinrmError::Soap(SoapError::Fault { .. })),
            "expected Send fault, got {err:?}"
        );
    }

    // 2. Send gets SOAP fault, Receive stays Running (never Done) -> bounded
    // drain returns Send SOAP fault without hanging.
    {
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S2</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C2</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(ResponseTemplate::new(500).set_body_string(soap_fault))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:CommandState CommandId="C2" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#,
            ))
            .mount(&server)
            .await;
        for action in [ACTION_SIGNAL, ACTION_DELETE] {
            Mock::given(method("POST"))
                .and(body_string_contains(action))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
                )
                .mount(&server)
                .await;
        }
        let cfg = crate::config::WinrmConfig {
            port: Some(server.address().port()),
            auth_method: crate::config::AuthMethod::Basic,
            encryption: crate::config::EncryptionMode::Never,
            operation_timeout_secs: 1,
            ..crate::config::WinrmConfig::http()
        };
        let client =
            WinrmClient::new(cfg, crate::config::WinrmCredentials::new("u", "p", "")).unwrap();
        let err = client
            .upload_file("127.0.0.1", &local, r"C:\temp\f.bin")
            .await
            .unwrap_err();
        assert!(
            matches!(err, WinrmError::Soap(SoapError::Fault { .. })),
            "expected Send fault, got {err:?}"
        );
    }

    // 3. Split Server 2025 CLIXML across two Receive polls during early exit.
    {
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_CREATE))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>S3</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_COMMAND))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>C3</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_SEND))
            .respond_with(ResponseTemplate::new(500).set_body_string(soap_fault))
            .mount(&server)
            .await;
        let part1 = B64.encode(b"#< CLIXML\r\n");
        let part2 =
            B64.encode(b"<Objs><S S=\"Error\">remote path is a directory_x000D__x000A_</S></Objs>");
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stderr" CommandId="C3">{part1}</rsp:Stream>
                    <rsp:CommandState CommandId="C3" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#
            )))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains(ACTION_RECEIVE))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<s:Envelope><s:Body><rsp:ReceiveResponse>
                    <rsp:Stream Name="stderr" CommandId="C3">{part2}</rsp:Stream>
                    <rsp:CommandState CommandId="C3" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
                        <rsp:ExitCode>1</rsp:ExitCode>
                    </rsp:CommandState>
                </rsp:ReceiveResponse></s:Body></s:Envelope>"#
            )))
            .mount(&server)
            .await;
        for action in [ACTION_SIGNAL, ACTION_DELETE] {
            Mock::given(method("POST"))
                .and(body_string_contains(action))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string("<s:Envelope><s:Body/></s:Envelope>"),
                )
                .mount(&server)
                .await;
        }
        let client = transfer_test_client(server.address().port());
        let err = client
            .upload_file("127.0.0.1", &local, r"C:\temp\dir")
            .await
            .unwrap_err();
        match err {
            WinrmError::Transfer(TransferError::Host(msg)) => {
                assert!(msg.contains("remote path is a directory"), "{msg}");
                assert!(!msg.contains("<Objs>"), "raw CLIXML leaked: {msg}");
            }
            other => panic!("expected decoded TransferError::Host, got {other:?}"),
        }
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[tokio::test]
async fn local_download_sink_staged_in_place_direct_in_place_and_drop_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("sink-paths");

    // 1. AtomicTemp Drop without commit/abort cleans up staging file.
    {
        let dest = dir.join("dropped-atomic.bin");
        let mut sink = LocalDownloadSink::prepare(&dest, true).await.unwrap();
        sink.write_chunk(b"").await.unwrap();
        sink.write_chunk(b"partial").await.unwrap();
        assert_eq!(leftover_temp_files(&dir), 1);
        drop(sink);
        assert_eq!(leftover_temp_files(&dir), 0);
        assert!(!dest.exists());
    }

    // 2. Hard-linked destination uses StagedInPlace: original stays intact
    // until commit (even after write_chunk!), abort/drop leave it untouched,
    // and commit copies staged bytes into both links while stripping set-id.
    {
        let dest = dir.join("linked.bin");
        let other = dir.join("linked-other.bin");
        std::fs::write(&dest, b"original-linked").unwrap();
        std::fs::hard_link(&dest, &other).unwrap();

        // Abort after writing chunks leaves original untouched.
        let mut sink = LocalDownloadSink::prepare(&dest, true).await.unwrap();
        sink.write_chunk(b"staged-abort").await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"original-linked");
        sink.abort().await;
        assert_eq!(std::fs::read(&dest).unwrap(), b"original-linked");
        assert_eq!(leftover_temp_files(&dir), 0);

        // Drop without commit/abort cleans up staging file.
        let mut sink = LocalDownloadSink::prepare(&dest, true).await.unwrap();
        sink.write_chunk(b"staged-drop").await.unwrap();
        drop(sink);
        assert_eq!(std::fs::read(&dest).unwrap(), b"original-linked");
        assert_eq!(leftover_temp_files(&dir), 0);

        // Commit replaces both links cleanly and clears set-id bits.
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o2644)).unwrap();
        let mut sink = LocalDownloadSink::prepare(&dest, true).await.unwrap();
        sink.write_chunk(b"part1-").await.unwrap();
        sink.write_chunk(b"part2").await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"original-linked");
        sink.commit().await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"part1-part2");
        assert_eq!(std::fs::read(&other).unwrap(), b"part1-part2");
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o6000,
            0
        );
        assert_eq!(leftover_temp_files(&dir), 0);

        // Empty commit truncates both links to 0 bytes.
        let sink = LocalDownloadSink::prepare(&dest, true).await.unwrap();
        sink.commit().await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"");
        assert_eq!(std::fs::read(&other).unwrap(), b"");
        assert_eq!(leftover_temp_files(&dir), 0);
    }

    // 3. Read-only parent dir uses DirectInPlace: refused when require_staging
    // is true, allowed when false (both non-empty and 0-byte commits + abort).
    {
        let ro_dir = dir.join("ro");
        std::fs::create_dir(&ro_dir).unwrap();
        let dest = ro_dir.join("file.bin");
        std::fs::write(&dest, b"before").unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        if std::fs::write(ro_dir.join("probe"), b"").is_ok() {
            let _ = std::fs::remove_file(ro_dir.join("probe"));
            eprintln!("read-only dir is writable here (root): DirectInPlace check skipped");
        } else {
            let refused = LocalDownloadSink::prepare(&dest, true).await;
            assert!(
                matches!(
                    refused,
                    Err(WinrmError::Transfer(TransferError::LocalWrite { .. }))
                ),
                "expected refusal when staging is required"
            );
            assert_eq!(std::fs::read(&dest).unwrap(), b"before");

            // Abort before any write leaves file untouched.
            let sink = LocalDownloadSink::prepare(&dest, false).await.unwrap();
            sink.abort().await;
            assert_eq!(std::fs::read(&dest).unwrap(), b"before");

            // Write + commit replaces in place.
            let mut sink = LocalDownloadSink::prepare(&dest, false).await.unwrap();
            sink.write_chunk(b"direct-1").await.unwrap();
            sink.write_chunk(b"-direct-2").await.unwrap();
            sink.commit().await.unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"direct-1-direct-2");

            // 0-byte commit truncates in place.
            let sink = LocalDownloadSink::prepare(&dest, false).await.unwrap();
            sink.commit().await.unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"");
        }
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::fs::remove_dir_all(&dir).ok();
}
