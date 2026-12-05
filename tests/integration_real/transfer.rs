//! Streaming file upload/download, SHA-256, path-policy, and cancel/timeout live tests.

use crate::common::*;
use std::time::{Duration, Instant};

use winrm_rs::{
    AuthMethod, CancellationToken, EncryptionMode, RemotePathPolicy, RequestKind, TransferError,
    TransferOptions, TransferProgress, WinrmClient, WinrmConfig, WinrmCredentials, WinrmError,
};

// === File transfer ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn upload_and_download_file() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // Create a temp file to upload
    let local_upload = std::env::temp_dir().join("winrm_rs_test_upload.txt");
    let test_content = b"Hello from winrm-rs file transfer test!\n";
    std::fs::write(&local_upload, test_content).expect("write local file");

    let remote_path = "C:\\Windows\\Temp\\winrm_rs_test.txt";

    // Upload
    let bytes_up = client
        .upload_file(&host, &local_upload, remote_path)
        .await
        .expect("upload file");
    assert_eq!(bytes_up, test_content.len() as u64);

    // Download
    let local_download = std::env::temp_dir().join("winrm_rs_test_download.txt");
    let bytes_down = client
        .download_file(&host, remote_path, &local_download)
        .await
        .expect("download file");
    assert_eq!(bytes_down, test_content.len() as u64);

    let downloaded = std::fs::read(&local_download).expect("read downloaded file");
    assert_eq!(downloaded, test_content);

    // Cleanup
    let _ = client
        .run_powershell(&host, &format!("Remove-Item '{remote_path}' -Force"))
        .await;
    let _ = std::fs::remove_file(&local_upload);
    let _ = std::fs::remove_file(&local_download);
}

/// An empty local file truncates an existing remote file, and creates the
/// remote file when it is missing.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn upload_empty_file_truncates_the_remote_file() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // Unique per run, so that concurrent runs do not share files.
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let remote_path = format!("C:\\Users\\Public\\winrm-rs-empty-{run_id}.txt");
    let remote_path = remote_path.as_str();
    let length_query = format!("(Get-Item -LiteralPath '{remote_path}').Length");
    let local_full = std::env::temp_dir().join(format!("winrm_rs_test_full_{run_id}.txt"));
    let local_empty = std::env::temp_dir().join(format!("winrm_rs_test_empty_{run_id}.txt"));
    std::fs::write(&local_full, b"abc").expect("write local file");
    std::fs::write(&local_empty, b"").expect("write empty local file");

    // A remote file with content, then truncated by the empty upload.
    let bytes_up = client
        .upload_file(&host, &local_full, remote_path)
        .await
        .expect("upload file");
    assert_eq!(bytes_up, 3);
    let bytes_up = client
        .upload_file(&host, &local_empty, remote_path)
        .await
        .expect("upload empty file");
    assert_eq!(bytes_up, 0);
    let output = client
        .run_powershell(&host, &length_query)
        .await
        .expect("query length");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "0");

    // A missing remote file, created by the empty upload.
    client
        .run_powershell(
            &host,
            &format!("Remove-Item -LiteralPath '{remote_path}' -Force"),
        )
        .await
        .expect("remove remote file");
    let bytes_up = client
        .upload_file(&host, &local_empty, remote_path)
        .await
        .expect("upload empty file");
    assert_eq!(bytes_up, 0);
    let output = client
        .run_powershell(&host, &length_query)
        .await
        .expect("query length");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "0");

    // Cleanup
    let _ = client
        .run_powershell(
            &host,
            &format!("Remove-Item -LiteralPath '{remote_path}' -Force"),
        )
        .await;
    let _ = std::fs::remove_file(&local_full);
    let _ = std::fs::remove_file(&local_empty);
}

/// One-off check that the chunk size shrinks with a long, quote-heavy path:
/// a 10 000-byte file goes to a 200-character path holding four U+2019 and
/// comes back identical.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn upload_to_a_long_quoted_path() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // 200 characters: the temp directory, four U+2019, filler, ".bin".
    // Unique per run, so that concurrent runs do not share files.
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let mut remote_path = format!("C:\\Windows\\Temp\\winrm_rs_long_{run_id}_");
    for _ in 0..4 {
        remote_path.push('\u{2019}');
        remote_path.push('q');
    }
    while remote_path.chars().count() < 196 {
        remote_path.push('x');
    }
    remote_path.push_str(".bin");
    assert_eq!(remote_path.chars().count(), 200);

    let content: Vec<u8> = (0..10_000_u32)
        .map(|i| u8::try_from(i % 251).expect("below 251"))
        .collect();
    let local_upload = std::env::temp_dir().join(format!("winrm_rs_test_long_upload_{run_id}.bin"));
    let local_download =
        std::env::temp_dir().join(format!("winrm_rs_test_long_download_{run_id}.bin"));
    std::fs::write(&local_upload, &content).expect("write local file");

    let bytes_up = client
        .upload_file(&host, &local_upload, &remote_path)
        .await
        .expect("upload file");
    assert_eq!(bytes_up, content.len() as u64);

    let bytes_down = client
        .download_file(&host, &remote_path, &local_download)
        .await
        .expect("download file");
    assert_eq!(bytes_down, content.len() as u64);
    let downloaded = std::fs::read(&local_download).expect("read downloaded file");
    assert_eq!(downloaded, content);

    // Cleanup: double every single-quote character for the PowerShell literal.
    let quoted = remote_path
        .replace('\'', "''")
        .replace('\u{2019}', "\u{2019}\u{2019}");
    let _ = client
        .run_powershell(
            &host,
            &format!("Remove-Item -LiteralPath '{quoted}' -Force"),
        )
        .await;
    let _ = std::fs::remove_file(&local_upload);
    let _ = std::fs::remove_file(&local_download);
}

/// [`test_client`] with `RemotePathPolicy::Any`, which only the builder sets.
fn test_client_any_remote_path() -> Option<(WinrmClient, String)> {
    let (host, config, credentials) = test_settings()?;
    let client = WinrmClient::builder(config)
        .credentials(credentials)
        .remote_path_policy(RemotePathPolicy::Any)
        .build()
        .ok()?;
    Some((client, host))
}

/// Gives drive `T:` to every logon session of the host, as a `subst` drive
/// on the share `\\localhost\C$\Windows\Temp`. Prints the type of the drive,
/// then the short name of a file it puts in that directory.
///
/// A host that already has a drive `T:` is left as it is: the script prints
/// `InUse` and stops. What an earlier run may have left is removed first.
///
/// A `subst` run by the test's own command is seen by that command's logon
/// session alone; run by SYSTEM, here through a scheduled task, it goes to
/// the namespace all sessions share.
const NETWORK_DRIVE_UP: &str = r"if (([Environment]::GetLogicalDrives() -contains 'T:\') -or (([IO.DriveInfo]'T').DriveType -ne 'NoRootDirectory')) { 'InUse'; return }
Remove-Item -LiteralPath 'C:\Windows\Temp\winrm-rs-t.bin' -ErrorAction SilentlyContinue
'short names' | Set-Content -LiteralPath 'C:\Windows\Temp\winrm-rs-t-long-name.bin'
& schtasks.exe /create /tn winrm-rs-netdrive /tr 'subst.exe T: \\localhost\C$\Windows\Temp' /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
& schtasks.exe /run /tn winrm-rs-netdrive 2>&1 | Out-Null
foreach ($i in 1..40) { if (([IO.DriveInfo]'T').DriveType -ne 'NoRootDirectory') { break }; Start-Sleep -Milliseconds 250 }
([IO.DriveInfo]'T').DriveType
(New-Object -ComObject Scripting.FileSystemObject).GetFile('C:\Windows\Temp\winrm-rs-t-long-name.bin').ShortName";

/// Removes drive `T:`, the scheduled task and the files of the test, and
/// prints the type of the drive, which is `NoRootDirectory` once it is gone.
const NETWORK_DRIVE_DOWN: &str = r"& schtasks.exe /create /tn winrm-rs-netdrive /tr 'subst.exe T: /D' /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null
& schtasks.exe /run /tn winrm-rs-netdrive 2>&1 | Out-Null
foreach ($i in 1..40) { if (([IO.DriveInfo]'T').DriveType -eq 'NoRootDirectory') { break }; Start-Sleep -Milliseconds 250 }
& schtasks.exe /delete /tn winrm-rs-netdrive /f 2>&1 | Out-Null
Remove-Item -LiteralPath 'C:\Windows\Temp\winrm-rs-t.bin', 'C:\Windows\Temp\winrm-rs-t-long-name.bin' -ErrorAction SilentlyContinue
([IO.DriveInfo]'T').DriveType";

/// A drive letter of the host that leads to a share is refused by the host
/// under `RemotePathPolicy::LocalDrive`, and opened under `Any`.
///
/// `T:\winrm-rs-t.bin` reads as a path on a local drive: only the host
/// knows that the letter leads to `\\localhost\C$\Windows\Temp`.
///
/// The refusal comes before the host asks anything of the drive: a path
/// given by the short name of a file of the share is refused under that
/// name, where resolving it first would put the long name in the answer.
///
/// The transfers are made first and judged after the drive is removed, so
/// that a failed assertion does not leave the drive behind. A set-up call
/// that fails on the way can: `NETWORK_DRIVE_DOWN` is the script that
/// removes what it made.
#[tokio::test]
#[ignore = "BENCH ONLY: gives the host a drive letter and a scheduled task for the time of the test"]
async fn network_drive_is_refused_by_the_host_under_local_drive() {
    const ON_DRIVE: &str = r"T:\winrm-rs-t.bin";
    const ON_DISK: &str = r"C:\Windows\Temp\winrm-rs-t.bin";
    const LONG_NAME: &str = "winrm-rs-t-long-name.bin";
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let (any, _) = test_client_any_remote_path().expect("a client with RemotePathPolicy::Any");
    let content = b"through a drive letter that leads to a share\n";
    let local = std::env::temp_dir().join("winrm_rs_test_netdrive_up.bin");
    let back = std::env::temp_dir().join("winrm_rs_test_netdrive_down.bin");
    std::fs::write(&local, content).expect("write local file");
    let _ = std::fs::remove_file(&back);

    let up = client
        .run_powershell(&host, NETWORK_DRIVE_UP)
        .await
        .expect("give the host drive T:");
    let up_stdout = String::from_utf8_lossy(&up.stdout).into_owned();
    let mut up_lines = up_stdout.lines().map(str::trim);
    let drive_type = up_lines.next().unwrap_or_default();
    let short_name = up_lines.next().unwrap_or_default();
    assert_ne!(
        drive_type, "InUse",
        "the host already has a drive T:, nothing was changed"
    );
    let by_short_name = format!(r"T:\{short_name}");

    let refused_upload = client.upload_file(&host, &local, ON_DRIVE).await;
    let created = client
        .run_powershell(&host, &format!("Test-Path -LiteralPath '{ON_DISK}'"))
        .await;
    let refused_download = client.download_file(&host, ON_DRIVE, &back).await;
    let refused_timed = client
        .download_file_with_timeout(&host, ON_DRIVE, &back, Duration::from_secs(60))
        .await;
    let refused_short = client.download_file(&host, &by_short_name, &back).await;
    let written_before = back.exists();

    let any_upload = any.upload_file(&host, &local, ON_DRIVE).await;
    let any_download = any.download_file(&host, ON_DRIVE, &back).await;
    let through_drive = std::fs::read(&back);
    let _ = std::fs::remove_file(&back);
    let disk_download = client.download_file(&host, ON_DISK, &back).await;
    let on_disk = std::fs::read(&back);

    let down = client
        .run_powershell(&host, NETWORK_DRIVE_DOWN)
        .await
        .expect("remove drive T:");
    let _ = std::fs::remove_file(&local);
    let _ = std::fs::remove_file(&back);

    assert_eq!(
        drive_type,
        "Network",
        "drive T: is not a network drive: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    if short_name.contains('~') {
        println!("by short name: {refused_short:?}");
        match refused_short {
            Err(WinrmError::Transfer(TransferError::Host(m))) => {
                let refusal = format!(
                    "RemotePathPolicy::LocalDrive refuses '{by_short_name}' (drive type 'Network')"
                );
                assert!(m.contains(&refusal), "{m}");
                assert!(
                    !m.contains(LONG_NAME),
                    "the refusal names a file of the share: {m}"
                );
            }
            other => panic!("short name: expected the host's refusal, got {other:?}"),
        }
    } else {
        println!("the host's C: gives no short names ({short_name:?}): that part is skipped");
    }
    for (what, result) in [
        ("upload_file", refused_upload),
        ("download_file", refused_download),
        ("download_file_with_timeout", refused_timed),
    ] {
        println!("{what}: {result:?}");
        match result {
            Err(WinrmError::Transfer(TransferError::Host(m))) => assert!(
                m.contains(
                    r"RemotePathPolicy::LocalDrive refuses 'T:\winrm-rs-t.bin' (drive type 'Network')"
                ),
                "{what}: {m}"
            ),
            other => panic!("{what}: expected the host's refusal, got {other:?}"),
        }
    }
    let created = created.expect("look for the file a refused upload must not create");
    assert_eq!(
        String::from_utf8_lossy(&created.stdout).trim(),
        "False",
        "a refused upload created the file"
    );
    assert!(!written_before, "a refused download wrote the local file");

    assert_eq!(any_upload.expect("upload under Any"), content.len() as u64);
    assert_eq!(
        any_download.expect("download under Any"),
        content.len() as u64
    );
    assert_eq!(through_drive.expect("read what came through T:"), content);
    disk_download.expect("download the same file by its path on C:");
    assert_eq!(on_disk.expect("read what came from C:"), content);
    assert_eq!(
        String::from_utf8_lossy(&down.stdout).trim(),
        "NoRootDirectory",
        "drive T: is still there: {}",
        String::from_utf8_lossy(&down.stderr)
    );
}

/// A failed streaming upload leaves no shell and no remote temp file behind.
///
/// A 100 KiB upload sends two `Send` chunks (64 KiB + 36 KiB). A
/// `before_send_with` hook refuses the second `Send` request while allowing
/// `Signal`, cleanup `Command`/`Receive`, and `Delete`. The open shells,
/// counted by a separate client, must be back to their earlier value, and the
/// remote destination directory must hold neither the target file nor any
/// `.winrm-rs-*.tmp` staging file.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn upload_failure_leaves_no_shell_behind() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let (counter, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("set WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);
    let sends = Arc::new(AtomicU32::new(0));
    let hook_sends = Arc::clone(&sends);
    let client = WinrmClient::builder(WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        ..WinrmConfig::http()
    })
    .credentials(WinrmCredentials::new(user, pass, ""))
    .before_send_with(move |req| {
        if req.kind() == RequestKind::SendInput {
            hook_sends.fetch_add(1, Ordering::SeqCst) + 1 != 2
        } else {
            true
        }
    })
    .build()
    .expect("build client");

    let count = |script: &'static str| {
        let counter = &counter;
        let host = &host;
        async move {
            let out = counter
                .run_powershell(host, script)
                .await
                .expect("count query");
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            stdout
                .trim()
                .parse::<usize>()
                .unwrap_or_else(|_| panic!("cannot parse count from {stdout:?}"))
        }
    };
    let shells_script = "@(Get-WSManInstance -ResourceURI shell -Enumerate).Count";
    let processes_script =
        "@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\").Count";
    let shells_before = count(shells_script).await;
    let processes_before = count(processes_script).await;

    // Unique per run, so that concurrent runs do not share files.
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let local = std::env::temp_dir().join(format!("winrm_rs_test_leak_{run_id}.bin"));
    std::fs::write(&local, vec![0x5a_u8; 100 * 1024]).expect("write local file");
    let remote_dir = format!("C:\\Users\\Public\\winrm-rs-leak-{run_id}");
    let remote_path = format!("{remote_dir}\\target.bin");
    counter
        .run_powershell(
            &host,
            &format!("New-Item -ItemType Directory -Path '{remote_dir}' -Force | Out-Null"),
        )
        .await
        .expect("create remote test dir");

    let err = client
        .upload_file(&host, &local, &remote_path)
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Cancelled), "{err:?}");

    let leftover = counter
        .run_powershell(
            &host,
            &format!("@(Get-ChildItem -LiteralPath '{remote_dir}' -Force).Count"),
        )
        .await
        .expect("check leftover remote files");
    let leftover_count: usize = String::from_utf8_lossy(&leftover.stdout)
        .trim()
        .parse()
        .expect("parse leftover count");

    let shells_after = count(shells_script).await;
    let processes_after = count(processes_script).await;
    eprintln!(
        "open shells: before={shells_before} after={shells_after}; \
         powershell.exe: before={processes_before} after={processes_after}; \
         leftover remote files={leftover_count}"
    );

    let _ = counter
        .run_powershell(
            &host,
            &format!(
                "Remove-Item -LiteralPath '{remote_dir}' -Recurse -Force -ErrorAction SilentlyContinue"
            ),
        )
        .await;
    let _ = std::fs::remove_file(&local);

    assert_eq!(
        leftover_count, 0,
        "remote temp or target file left behind after failed upload"
    );
    assert_eq!(
        shells_after, shells_before,
        "shell leaked after failed upload"
    );
}

// === Multi-chunk file transfer ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn upload_and_download_large_file() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // 4001 bytes → 3 chunks (2000 + 2000 + 1), exercises the multi-chunk
    // append path with the new CHUNK_SIZE of 2000 bytes.
    let pattern = b"ABCDEFGH";
    let content: Vec<u8> = pattern.iter().copied().cycle().take(4001).collect();

    let local_upload = std::env::temp_dir().join("winrm_rs_large_upload.bin");
    std::fs::write(&local_upload, &content).expect("write large local file");

    let remote_path = r"C:\Windows\Temp\winrm_rs_large_test.bin";

    let bytes_up = client
        .upload_file(&host, &local_upload, remote_path)
        .await
        .expect("upload large file");
    assert_eq!(bytes_up, content.len() as u64);

    let local_download = std::env::temp_dir().join("winrm_rs_large_download.bin");
    let bytes_down = client
        .download_file(&host, remote_path, &local_download)
        .await
        .expect("download large file");
    assert_eq!(bytes_down, content.len() as u64);

    let downloaded = std::fs::read(&local_download).expect("read downloaded large file");
    assert_eq!(downloaded, content, "large file round-trip mismatch");

    // Cleanup
    let _ = client
        .run_powershell(&host, &format!("Remove-Item '{remote_path}' -Force"))
        .await;
    let _ = std::fs::remove_file(&local_upload);
    let _ = std::fs::remove_file(&local_download);
}

// === Binary file transfer (all byte values) ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn upload_and_download_binary_file() {
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    // All 256 byte values including null, CR, LF
    let content: Vec<u8> = (0u8..=255).collect();

    let local_upload = std::env::temp_dir().join("winrm_rs_binary_upload.bin");
    std::fs::write(&local_upload, &content).expect("write binary local file");

    let remote_path = r"C:\Windows\Temp\winrm_rs_binary_test.bin";

    let bytes_up = client
        .upload_file(&host, &local_upload, remote_path)
        .await
        .expect("upload binary file");
    assert_eq!(bytes_up, 256);

    let local_download = std::env::temp_dir().join("winrm_rs_binary_download.bin");
    let bytes_down = client
        .download_file(&host, remote_path, &local_download)
        .await
        .expect("download binary file");
    assert_eq!(bytes_down, 256);

    let downloaded = std::fs::read(&local_download).expect("read downloaded binary file");
    assert_eq!(downloaded, content, "binary file round-trip mismatch");

    // Cleanup
    let _ = client
        .run_powershell(&host, &format!("Remove-Item '{remote_path}' -Force"))
        .await;
    let _ = std::fs::remove_file(&local_upload);
    let _ = std::fs::remove_file(&local_download);
}

// === Lot 1: Streaming transfers & large PowerShell scripts via stdin ===

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn streaming_upload_and_download_5mib_with_progress_and_sha256() {
    const SIZE: usize = 5 * 1024 * 1024;
    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");

    let payload: Vec<u8> = (0u32..SIZE as u32)
        .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 24) & 0xFF).unwrap_or(0))
        .collect();
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let local_dir = std::env::temp_dir().join(format!("winrm_rs_stream5m_{run_id}"));
    std::fs::create_dir_all(&local_dir).expect("create local dir");
    let local_in = local_dir.join("in.bin");
    let local_out = local_dir.join("out.bin");
    std::fs::write(&local_in, &payload).expect("write 5 MiB input");

    let remote_dir = format!("C:\\Windows\\Temp\\winrm-rs-5m-{run_id}");
    let remote_path = format!("{remote_dir}\\payload.bin");
    client
        .run_powershell(
            &host,
            &format!("New-Item -ItemType Directory -Path '{remote_dir}' -Force | Out-Null"),
        )
        .await
        .expect("create remote dir");

    let mut up_events: Vec<TransferProgress> = Vec::new();
    let up_start = Instant::now();
    let bytes_up = client
        .upload_file_with_options(
            &host,
            &local_in,
            &remote_path,
            TransferOptions::new()
                .verify_sha256(true)
                .on_progress(|p| up_events.push(p)),
        )
        .await
        .expect("5 MiB streaming upload with SHA-256");
    let up_elapsed = up_start.elapsed();
    assert_eq!(bytes_up, SIZE as u64);
    assert!(
        up_events.len() >= 80,
        "expected >= 80 upload ticks, got {}",
        up_events.len()
    );
    assert_eq!(
        up_events
            .last()
            .map(|p| (p.bytes_transferred, p.total_bytes)),
        Some((SIZE as u64, Some(SIZE as u64)))
    );
    for w in up_events.windows(2) {
        assert!(w[0].bytes_transferred <= w[1].bytes_transferred);
    }

    let mut down_events: Vec<TransferProgress> = Vec::new();
    let down_start = Instant::now();
    let bytes_down = client
        .download_file_with_options(
            &host,
            &remote_path,
            &local_out,
            TransferOptions::new()
                .verify_sha256(true)
                .on_progress(|p| down_events.push(p)),
        )
        .await
        .expect("5 MiB streaming download with SHA-256");
    let down_elapsed = down_start.elapsed();
    assert_eq!(bytes_down, SIZE as u64);
    assert!(!down_events.is_empty());
    assert_eq!(
        down_events
            .last()
            .map(|p| (p.bytes_transferred, p.total_bytes)),
        Some((SIZE as u64, Some(SIZE as u64)))
    );
    for w in down_events.windows(2) {
        assert!(w[0].bytes_transferred <= w[1].bytes_transferred);
    }
    assert_eq!(
        std::fs::read(&local_out).expect("read downloaded 5 MiB"),
        payload,
        "5 MiB round-trip content mismatch"
    );

    // Atomic overwrite via [IO.File]::Replace($tmp, $p, $null, $true) + empty file.
    let small = local_dir.join("overwrite.bin");
    std::fs::write(&small, b"replaced-atomically").expect("write small file");
    let replaced = client
        .upload_file_with_options(
            &host,
            &small,
            &remote_path,
            TransferOptions::new().verify_sha256(true),
        )
        .await
        .expect("verified atomic overwrite");
    assert_eq!(replaced, 19);
    client
        .download_file_with_options(
            &host,
            &remote_path,
            &local_out,
            TransferOptions::new().verify_sha256(true),
        )
        .await
        .expect("download overwritten file");
    assert_eq!(std::fs::read(&local_out).unwrap(), b"replaced-atomically");

    let empty = local_dir.join("empty.bin");
    std::fs::write(&empty, b"").expect("write empty file");
    assert_eq!(
        client
            .upload_file_with_options(
                &host,
                &empty,
                &remote_path,
                TransferOptions::new().verify_sha256(true),
            )
            .await
            .expect("empty verified upload"),
        0
    );
    assert_eq!(
        client
            .download_file_with_options(
                &host,
                &remote_path,
                &local_out,
                TransferOptions::new().verify_sha256(true),
            )
            .await
            .expect("empty verified download"),
        0
    );
    assert_eq!(std::fs::read(&local_out).unwrap(), b"");

    // Verify no leftover `.winrm-rs-*.tmp` on host.
    let tmp_check = client
        .run_powershell(
            &host,
            &format!(
                "@(Get-ChildItem -LiteralPath '{remote_dir}' -Filter '.winrm-rs-*.tmp' -Force).Count"
            ),
        )
        .await
        .expect("check remote temps");
    assert_eq!(
        String::from_utf8_lossy(&tmp_check.stdout).trim(),
        "0",
        "remote temp file leaked"
    );

    eprintln!("5 MiB streaming + SHA-256: upload {up_elapsed:?}, download {down_elapsed:?}");
    let _ = client
        .run_powershell(
            &host,
            &format!(
                "Remove-Item -LiteralPath '{remote_dir}' -Recurse -Force -ErrorAction SilentlyContinue"
            ),
        )
        .await;
    let _ = std::fs::remove_dir_all(&local_dir);
}

#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn streaming_download_over_50mib() {
    const MIB: u64 = 1024 * 1024;
    const SIZE_MIB: u64 = 52;
    const EXPECTED_SIZE: u64 = SIZE_MIB * MIB;

    let (client, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let remote_path = format!("C:\\Windows\\Temp\\winrm-rs-52m-{run_id}.bin");
    let local_out = std::env::temp_dir().join(format!("winrm_rs_52m_{run_id}.bin"));

    // Create a 52 MiB file directly on the host in ~0.2 s (exceeds old 48 MiB
    // max_output_bytes ceiling).
    let gen_script = format!(
        "$p = '{remote_path}'; \
         $blk = New-Object byte[] 1048576; \
         for ($i = 0; $i -lt $blk.Length; $i++) {{ $blk[$i] = ($i * 7 + 13) -band 255 }}; \
         $fs = [IO.File]::Create($p); \
         try {{ for ($m = 0; $m -lt {SIZE_MIB}; $m++) {{ $blk[0] = $m; $fs.Write($blk, 0, $blk.Length) }} }} finally {{ $fs.Dispose() }}; \
         (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()"
    );
    let generated = client
        .run_powershell(&host, &gen_script)
        .await
        .expect("generate 52 MiB file on host");
    assert_eq!(
        generated.exit_code,
        0,
        "gen stderr: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let host_sha = String::from_utf8_lossy(&generated.stdout)
        .trim()
        .to_string();
    assert_eq!(host_sha.len(), 64, "unexpected host SHA-256: {host_sha:?}");

    let start = Instant::now();
    let mut ticks = 0usize;
    let downloaded = client
        .download_file_with_options(
            &host,
            &remote_path,
            &local_out,
            TransferOptions::new()
                .verify_sha256(true)
                .on_progress(|_| ticks += 1),
        )
        .await
        .expect("52 MiB streaming download must exceed old 48 MiB ceiling");
    let elapsed = start.elapsed();

    assert_eq!(downloaded, EXPECTED_SIZE);
    assert_eq!(
        std::fs::metadata(&local_out)
            .expect("stat 52 MiB file")
            .len(),
        EXPECTED_SIZE
    );
    assert!(
        ticks >= 10,
        "expected streaming progress ticks, got {ticks}"
    );
    eprintln!("52 MiB streaming download + SHA-256 (host={host_sha}): {elapsed:?} ({ticks} ticks)");

    let _ = client
        .run_powershell(
            &host,
            &format!(
                "Remove-Item -LiteralPath '{remote_path}' -Force -ErrorAction SilentlyContinue"
            ),
        )
        .await;
    let _ = std::fs::remove_file(&local_out);
}

/// Live tests for `upload_file_with_timeout`, `upload_file_with_cancel`, and
/// `download_file_with_cancel`, verifying clean termination and no partial
/// files left behind.
#[tokio::test]
#[ignore = "needs the Windows bench: see tests/integration_real/main.rs"]
async fn transfer_timeout_and_cancel_live() {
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
    let client = WinrmClient::new(
        WinrmConfig {
            auth_method: AuthMethod::Ntlm,
            port: Some(port),
            ..WinrmConfig::http()
        },
        WinrmCredentials::new(user, pass, domain),
    )
    .expect("build transfer client");

    let tmp_dir = std::env::temp_dir().join(format!("winrm-rs-lot4-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).expect("create local temp dir");
    let big_local = tmp_dir.join("upload_4mib.bin");
    let payload: Vec<u8> = (0u8..=255).cycle().take(4 * 1024 * 1024).collect();
    std::fs::write(&big_local, &payload).expect("write 4MiB local file");

    let remote_dir = r"C:\Windows\Temp\winrm-rs-lot4-cancel";
    client
        .run_powershell(
            &host,
            &format!("New-Item -ItemType Directory -Force -Path '{remote_dir}' | Out-Null"),
        )
        .await
        .expect("create remote dir");

    // 1. upload_file_with_timeout: 1 ms timeout must fail with Timeout.
    let remote_timeout = format!(r"{remote_dir}\timeout.bin");
    let err = client
        .upload_file_with_timeout(&host, &big_local, &remote_timeout, Duration::from_millis(1))
        .await
        .unwrap_err();
    assert!(
        matches!(err, WinrmError::Timeout(_)),
        "expected Timeout from upload_file_with_timeout, got {err:?}"
    );

    // 2. upload_file_with_cancel: cancel after 250 ms during a 4 MiB upload.
    let remote_cancel = format!(r"{remote_dir}\cancel.bin");
    let cancel_up = CancellationToken::new();
    let trigger_up = cancel_up.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        trigger_up.cancel();
    });
    let err = client
        .upload_file_with_cancel(&host, &big_local, &remote_cancel, cancel_up)
        .await
        .unwrap_err();
    assert!(
        matches!(err, WinrmError::Cancelled),
        "expected Cancelled from upload_file_with_cancel, got {err:?}"
    );

    // Verify neither timed-out nor cancelled upload left destination or temp files behind.
    let leftover = client
        .run_powershell(
            &host,
            &format!(
                "(Get-ChildItem -Force -ErrorAction SilentlyContinue '{remote_dir}' | Select-Object -ExpandProperty Name) -join ','"
            ),
        )
        .await
        .expect("check remote upload leftovers");
    let leftover_names = String::from_utf8_lossy(&leftover.stdout).trim().to_string();
    assert!(
        leftover_names.is_empty(),
        "timed-out / cancelled uploads left remote files behind: {leftover_names:?}"
    );

    // 3. download_file_with_cancel: generate a 12 MiB remote file and cancel mid-download.
    let remote_dl = format!(r"{remote_dir}\download_12mib.bin");
    let generated = client
        .run_powershell(
            &host,
            &format!(
                "$b = New-Object byte[] (1024*1024); (New-Object Random 42).NextBytes($b); \
                 $fs = [IO.File]::Create('{remote_dl}'); \
                 try {{ for ($i=0; $i -lt 12; $i++) {{ $fs.Write($b, 0, $b.Length) }} }} finally {{ $fs.Dispose() }}"
            ),
        )
        .await
        .expect("generate remote 12MiB file");
    assert_eq!(generated.exit_code, 0);

    let local_dl = tmp_dir.join("cancelled_download.bin");
    let cancel_dl = CancellationToken::new();
    let trigger_dl = cancel_dl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        trigger_dl.cancel();
    });
    let err = client
        .download_file_with_cancel(&host, &remote_dl, &local_dl, cancel_dl)
        .await
        .unwrap_err();
    assert!(
        matches!(err, WinrmError::Cancelled),
        "expected Cancelled from download_file_with_cancel, got {err:?}"
    );
    assert!(
        !local_dl.exists(),
        "cancelled download must not leave a partial destination file"
    );

    // Clean up local and remote test directories.
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = client
        .run_powershell(
            &host,
            &format!("Remove-Item -Recurse -Force -ErrorAction SilentlyContinue '{remote_dir}'"),
        )
        .await;
}
