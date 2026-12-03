// File transfer via WinRM.
//
// Streaming upload (via `Shell::send_input`) and streaming download (via
// `Shell::receive_next`) using a single remote PowerShell process, O(1) memory
// on both client and host, atomic staging on both sides, optional progress
// reporting, and optional end-to-end SHA-256 verification.

mod local;
mod scripts;

use std::future::Future;
use std::path::Path;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest as _, Sha256};
use tokio_util::sync::CancellationToken;

use self::local::{LocalDownloadSink, open_local_upload, read_upload_chunk};
use self::scripts::{
    DownloadStreamDecoder, SHA256_PREFIX, UPLOAD_END_SENTINEL, cleanup_temp_script,
    encoded_transfer_command_line_len, hex_lower, parse_upload_sha256, streaming_download_script,
    streaming_upload_script, transfer_args, upload_raw_chunk_size,
};
use crate::client::{PollPacer, WinrmClient};
use crate::command::{CMD_LINE_BUDGET, POWERSHELL_EXE, encode_powershell_command};
use crate::error::{SoapError, TransferError, WinrmError};
use crate::shell::Shell;
use crate::soap::ReceiveOutput;
use crate::soap::clixml::ClixmlDecoder;

/// Default raw-byte limit for streaming `download_file*` calls (1 GiB).
pub(crate) const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum stdout bytes buffered from the remote upload process (upload emits
/// either empty stdout or a single `:SHA256:<64 hex>` line).
const MAX_UPLOAD_STDOUT_BYTES: usize = 64 * 1024;

/// Fallback stderr cap (1 MiB) during streaming transfers when
/// `WinrmConfig::max_output_bytes` is `None`.
const FALLBACK_TRANSFER_STDERR_CAP: usize = 1024 * 1024;

/// Maximum allowed remote path length (Windows `MAX_PATH`).
const MAX_REMOTE_PATH_LEN: usize = 260;

/// Reject remote paths that are too long for Windows or contain control characters.
///
/// Rejects paths containing control characters (`\x00`-`\x1F` except `\t`)
/// or exceeding Windows `MAX_PATH`.
///
/// The length bound is applied to the UTF-8 **byte** length, which is at
/// least as strict as the 260-WCHAR limit Windows enforces: a non-ASCII path
/// is rejected slightly earlier than the host would reject it. Deliberate —
/// erring towards refusing a path is the safe direction here.
///
/// This is not a safety check: UNC, WebDAV and device paths pass (see the
/// `# Security` section of [`WinrmClient::upload_file`]); the client's
/// [`RemotePathPolicy`], added by [`validate_remote_path_for`], refuses them
/// by default.
pub(crate) fn validate_remote_path(path: &str) -> Result<(), WinrmError> {
    if path.len() > MAX_REMOTE_PATH_LEN {
        return Err(path_refused(format!(
            "remote path exceeds {MAX_REMOTE_PATH_LEN} characters"
        )));
    }
    if path.chars().any(|c| c.is_control() && c != '\t') {
        return Err(path_refused(
            "remote path contains control characters".into(),
        ));
    }
    Ok(())
}

/// The error for a remote path refused before anything is sent.
fn path_refused(why: String) -> WinrmError {
    WinrmError::Transfer(TransferError::RemotePath(why))
}

/// Which `remote_path` forms the transfer methods accept.
///
/// [`LocalDrive`](Self::LocalDrive), the default since 2.0, accepts only
/// drive-absolute paths (`C:\…` or `C:/…`) and refuses, before anything is
/// sent: every path that starts with two separators (`\\host\share`,
/// `//host/share`, `\\?\UNC\…`, `\\.\pipe\…`, and also `\\?\C:\…`),
/// `\??\…`, drive-relative (`C:x`), root-relative (`\x`) and relative paths.
/// [`Any`](Self::Any) accepts every path Windows can open, including UNC and
/// WebDAV shares and device paths: CredSSP double-hop users need it to reach
/// `\\fileserver\share`.
///
/// `LocalDrive` also refuses a drive-absolute path whose last component,
/// after resolving `.` and `..`, is a DOS device name (`CON`, `PRN`, `AUX`,
/// `NUL`, `CONIN$`, `CONOUT$`, `COM0`-`COM9`, `LPT0`-`LPT9`, in any case,
/// with or without an extension): Windows opens the device instead of a
/// file, and a printer port can be redirected to a network printer.
/// `C:\x\LPT1`, `C:\x\nul.txt` and `C:\x\LPT1\.` are refused;
/// `C:\con\file.txt`, `C:\x\LPT1\..\file.txt` and `C:\x\com10` are not.
///
/// It refuses as well a path with a component, other than `.` and `..`,
/// made only of dots, spaces, TABs and no-break spaces (`C:\x\LPT1\. `,
/// `C:\x\LPT1\a\...`): Windows reads such a component as nothing, as `.` or
/// as `..` depending on the code that opens the path, so what it names
/// cannot be told from the text. A TAB or a no-break space at the end of
/// the last component is dropped like a trailing dot or space before the
/// device check.
///
/// These checks read the text of the path, before anything is sent. The
/// host then checks what the text cannot show. The transfer script reads
/// the type of the drive the path starts with and refuses the path, without
/// resolving or opening it, unless that drive is local (fixed, removable,
/// CD-ROM or RAM disk): a mapped network drive and a `subst` drive made on
/// a share are refused there. On a local drive the script resolves the path
/// as .NET does and refuses it unless it is still a path on a drive letter
/// and resolves to itself. That is a second check of device names, after
/// the list above: Windows Server 2012 R2 to 2022 resolved every device
/// name tried to a device, Server 2025 `nul` alone. The error is a
/// [`WinrmError::Transfer`] that quotes the host's answer:
/// `RemotePathPolicy::LocalDrive refuses 'T:\f.bin' (drive type 'Network')`.
/// A drive letter the host does not have is refused the same way (drive
/// type `NoRootDirectory`). A path .NET cannot resolve at all (an alternate
/// data stream, a `?` or a `*` in it) fails with .NET's own error.
///
/// What the policy does not cover:
///
/// - A symbolic link or a junction on the host can still lead a
///   drive-absolute path to a share: neither check sees it.
/// - Windows PowerShell, which runs the transfer scripts, connects to the
///   network drives the session sees when it starts, as the user of the
///   session: under CredSSP or Basic, with its credentials. It does so
///   whatever the script and the path, under either policy, and for
///   [`run_powershell`](crate::WinrmClient::run_powershell) as well. The
///   policy keeps a transfer from reading or writing a file on such a
///   drive.
///
/// Only the builder chooses the policy, with
/// [`WinrmClientBuilder::remote_path_policy`](crate::WinrmClientBuilder::remote_path_policy);
/// [`WinrmClient::new`](crate::WinrmClient::new) always uses the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemotePathPolicy {
    /// Accept every remote path the base checks admit (length, no control
    /// characters): the behaviour of every release before 2.0.
    Any,
    /// Accept only drive-absolute remote paths: a letter, `:`, then `\` or
    /// `/`, whose last component, after resolving `.` and `..`, is not a DOS
    /// device name, and with no component made only of dots and blanks
    /// other than `.` and `..`; and, on the host, only a path on one of its
    /// local drives that it resolves to a path on a drive letter. The
    /// default since 2.0.
    #[default]
    LocalDrive,
}

/// Progress snapshot reported during a streaming file upload or download.
///
/// Delivered to callbacks registered via
/// [`TransferOptions::on_progress`],
/// [`WinrmClient::upload_file_with_progress`], or
/// [`WinrmClient::download_file_with_progress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TransferProgress {
    /// Cumulative raw file bytes transferred so far (before base64 encoding).
    pub bytes_transferred: u64,
    /// Total raw file size in bytes when known ahead of time (`Some` for
    /// regular local files on upload and when the host reports a seekable
    /// file's length on download; `None` otherwise).
    pub total_bytes: Option<u64>,
}

/// Whether [`TransferOptions`] overrides the client's `max_download_bytes`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum DownloadLimitOverride {
    #[default]
    ClientDefault,
    Override(Option<u64>),
}

/// Per-transfer options for [`WinrmClient::upload_file_with_options`] and
/// [`WinrmClient::download_file_with_options`].
///
/// Combines optional deadline, cooperative cancellation, end-to-end SHA-256
/// verification, download size cap override, and progress callbacks without
/// proliferating method combinations.
#[must_use = "transfer options do nothing until passed to upload_file_with_options or download_file_with_options"]
#[derive(Default)]
pub struct TransferOptions<'a> {
    timeout: Option<Duration>,
    cancel: Option<CancellationToken>,
    verify_sha256: bool,
    max_download_bytes: DownloadLimitOverride,
    on_progress: Option<Box<dyn FnMut(TransferProgress) + Send + 'a>>,
}

impl std::fmt::Debug for TransferOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            timeout,
            cancel,
            verify_sha256,
            max_download_bytes,
            on_progress,
        } = self;
        f.debug_struct("TransferOptions")
            .field("timeout", timeout)
            .field("cancel", &cancel.as_ref().map(|_| "<token>"))
            .field("verify_sha256", verify_sha256)
            .field("max_download_bytes", max_download_bytes)
            .field("on_progress", &on_progress.as_ref().map(|_| "<callback>"))
            .finish()
    }
}

impl<'a> TransferOptions<'a> {
    /// Create default transfer options (no timeout, no cancellation token,
    /// SHA-256 verification off, client default `max_download_bytes`, no
    /// progress callback).
    pub fn new() -> Self {
        Self::default()
    }

    /// Give up if the transfer does not finish within `timeout`.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Cooperatively cancel the transfer via `cancel`.
    pub fn cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Enable or disable end-to-end SHA-256 verification (default: `false`).
    ///
    /// On upload, both client and host hash the raw stream in one pass; the
    /// host refuses to replace the destination file if the digest mismatches,
    /// deletes its temporary file, and the client also verifies the digest the
    /// host reports back.
    ///
    /// On download, the host streams its computed SHA-256 trailer and the
    /// client verifies it against the decoded bytes before committing the
    /// staged temporary file into place. Destinations whose parent directory
    /// is not writable (preventing staging) are refused before any network
    /// traffic starts so unverified bytes can never overwrite `local_path`.
    pub fn verify_sha256(mut self, enabled: bool) -> Self {
        self.verify_sha256 = enabled;
        self
    }

    /// Override [`WinrmClientBuilder::max_download_bytes`](crate::WinrmClientBuilder::max_download_bytes)
    /// for this download (`None` disables the cap). Ignored for uploads.
    pub fn max_download_bytes(mut self, limit: Option<u64>) -> Self {
        self.max_download_bytes = DownloadLimitOverride::Override(limit);
        self
    }

    /// Register a progress callback invoked after each streamed chunk.
    ///
    /// Runs on the async task driving the transfer: keep it short and never
    /// perform blocking I/O inside it.
    pub fn on_progress(mut self, callback: impl FnMut(TransferProgress) + Send + 'a) -> Self {
        self.on_progress = Some(Box::new(callback));
        self
    }
}

/// [`validate_remote_path`], then the restriction `policy` adds: under
/// [`RemotePathPolicy::LocalDrive`], a drive-absolute path with no component
/// made only of dots and blanks ([`has_blank_component`]) and whose last
/// component, after resolving `.` and `..`, is not a DOS device name
/// ([`names_dos_device`]).
pub(crate) fn validate_remote_path_for(
    path: &str,
    policy: RemotePathPolicy,
) -> Result<(), WinrmError> {
    validate_remote_path(path)?;
    match policy {
        RemotePathPolicy::Any => Ok(()),
        RemotePathPolicy::LocalDrive => {
            if !matches!(path.as_bytes(), [d, b':', b'\\' | b'/', ..] if d.is_ascii_alphabetic()) {
                return Err(path_refused(format!(
                    "remote path {path:?} is not a drive-absolute path (RemotePathPolicy::LocalDrive)"
                )));
            }
            if has_blank_component(path) {
                return Err(path_refused(format!(
                    "remote path {path:?} has a component made only of dots and blanks \
                     (RemotePathPolicy::LocalDrive)"
                )));
            }
            if names_dos_device(path) {
                return Err(path_refused(format!(
                    "remote path {path:?} ends in a DOS device name (RemotePathPolicy::LocalDrive)"
                )));
            }
            Ok(())
        }
    }
}

/// Characters Windows path handling drops from the end of a path or of one
/// of its components: the space and the dot (Win32 and .NET), and the TAB
/// and the no-break space, which the .NET Framework path code under Windows
/// PowerShell trims from the end of a path. The other characters it trims
/// there are control characters, which [`validate_remote_path`] refuses.
const DROPPED_AT_END: [char; 4] = [' ', '.', '\t', '\u{A0}'];

/// Whether a component of the drive-absolute `path`, other than `.` and
/// `..`, holds nothing but [`DROPPED_AT_END`] characters: `. `, `.. `, `...`
/// or a lone space, for instance.
fn has_blank_component(path: &str) -> bool {
    // The caller checked the `C:` prefix; the components start after it.
    path.get(2..)
        .unwrap_or(path)
        .split(['\\', '/'])
        .any(|component| {
            !matches!(component, "" | "." | "..")
                && component.chars().all(|c| DROPPED_AT_END.contains(&c))
        })
}

/// Whether the last component of the drive-absolute `path`, once `.` and
/// `..` are resolved, is a name that legacy Win32 path rules map to a DOS
/// device wherever it appears.
fn names_dos_device(path: &str) -> bool {
    // The caller checked the `C:` prefix; the components start after it.
    let mut resolved: Vec<&str> = Vec::new();
    for component in path.get(2..).unwrap_or(path).split(['\\', '/']) {
        match component {
            "" | "." => {}
            ".." => {
                resolved.pop();
            }
            name => resolved.push(name),
        }
    }
    let last = resolved.last().copied().unwrap_or_default();
    let trimmed = last.trim_end_matches(DROPPED_AT_END);
    let stem = trimmed
        .split(['.', ':'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(number) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = number.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '¹' | '²' | '³'), None)
    )
}

/// Optional progress callback owned while streaming.
type ProgressCallback<'a> = Option<Box<dyn FnMut(TransferProgress) + Send + 'a>>;

/// State tracked across a streaming upload so cleanup knows whether a remote
/// process started and whether its `finally` block already ran.
struct UploadState {
    command_id: Option<String>,
    remote_done: bool,
}

impl WinrmClient {
    /// Upload a local file to a remote Windows host in streaming mode.
    ///
    /// Opens a single remote
    /// `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive`
    /// process inside a WinRM shell, reads `local_path` asynchronously in
    /// bounded chunks (never buffering the whole file in memory), and streams
    /// base64 lines over stdin (`Shell::send_input`) sized to fit
    /// [`WinrmConfig::max_envelope_size`](crate::WinrmConfig::max_envelope_size)
    /// (up to 64 KiB raw per `Send`).
    ///
    /// On the host, incoming chunks are written to a unique temporary file
    /// (`.winrm-rs-<uuid>.tmp`) in the destination directory and atomically
    /// moved over `remote_path` (`[IO.File]::Replace` / `[IO.File]::Move`)
    /// only after an explicit end-of-stream sentinel arrives. An empty local
    /// file creates or atomically truncates the remote file.
    ///
    /// This method has no overall time limit; use
    /// [`upload_file_with_timeout`](Self::upload_file_with_timeout),
    /// [`upload_file_with_cancel`](Self::upload_file_with_cancel), or
    /// [`upload_file_with_options`](Self::upload_file_with_options) (which
    /// also supports progress callbacks and end-to-end SHA-256 verification).
    ///
    /// On error, timeout, or cancellation the remote command is signalled,
    /// any remote temporary file is removed best-effort, and the remote shell
    /// is deleted (each bounded by `operation_timeout_secs`, at most 10 s),
    /// leaving `remote_path` untouched. Dropping the future directly (an outer
    /// `tokio::time::timeout` or losing `select!` branch) cannot delete the
    /// shell; the host reaps it after its idle timeout.
    ///
    /// `local_path` should be a regular file: a FIFO, a device, or a hung
    /// network mount blocks on tokio's blocking pool without blocking other
    /// async tasks.
    ///
    /// Returns the number of raw bytes uploaded.
    ///
    /// # Security
    ///
    /// - `remote_path` is opened by `[IO.File]` as the remote account and is
    ///   checked by both the client and the host under the configured
    ///   [`RemotePathPolicy`] (default [`RemotePathPolicy::LocalDrive`]). See
    ///   [`RemotePathPolicy`] for details and limits (symlinks/junctions on
    ///   the host, PowerShell network-drive startup behaviour). Never pass an
    ///   untrusted `remote_path`.
    /// - File bytes travel on the process's stdin (not on the command line),
    ///   inside sealed/TLS WinRM `Send` envelopes.
    /// - `local_path` is opened with this process's privileges and follows
    ///   symbolic links. Check an untrusted local path yourself before passing
    ///   it.
    ///
    /// # Errors
    ///
    /// [`WinrmError::Transfer`] when `remote_path` is refused before anything
    /// is sent, when `local_path` cannot be opened or read, or when the remote
    /// transfer script fails (quoting its stderr). Otherwise the errors of
    /// [`open_shell`](Self::open_shell) and of the shell's `Command`, `Send`,
    /// and `Receive` requests.
    #[tracing::instrument(
        level = "debug",
        skip(self, host),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn upload_file(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<u64, WinrmError> {
        self.upload_file_with_options(host, local_path, remote_path, TransferOptions::new())
            .await
    }

    /// Upload a local file to a remote Windows host, giving up after `timeout`.
    ///
    /// Like [`upload_file`](Self::upload_file), but the whole upload (local
    /// open, shell creation, streaming `Send` chunks, and remote commit) must
    /// finish within `timeout`. On expiry the remote process is terminated,
    /// its temporary file is cleaned up best-effort, the shell is deleted, and
    /// [`WinrmError::Timeout`] is returned with `timeout` rounded up to whole
    /// seconds (at least 1). `remote_path` is left untouched on timeout.
    ///
    /// Returns the number of raw bytes uploaded.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use std::{path::Path, time::Duration};
    /// # use winrm_rs::{WinrmClient, WinrmConfig, WinrmCredentials, WinrmError};
    /// # async fn example() -> Result<(), WinrmError> {
    /// # let client = WinrmClient::new(WinrmConfig::default(), WinrmCredentials::new("u", "p", ""))?;
    /// let bytes = client
    ///     .upload_file_with_timeout(
    ///         "server",
    ///         Path::new("script.ps1"),
    ///         r"C:\temp\script.ps1",
    ///         Duration::from_secs(60),
    ///     )
    ///     .await?;
    /// println!("{bytes} bytes");
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`upload_file`](Self::upload_file), and [`WinrmError::Timeout`]
    /// when `timeout` passes before the upload completes.
    #[tracing::instrument(
        level = "debug",
        skip(self, host),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn upload_file_with_timeout(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        timeout: Duration,
    ) -> Result<u64, WinrmError> {
        self.upload_file_with_options(
            host,
            local_path,
            remote_path,
            TransferOptions::new().timeout(timeout),
        )
        .await
    }

    /// Upload a local file to a remote Windows host, with cooperative
    /// cancellation via a [`CancellationToken`](crate::CancellationToken).
    ///
    /// Like [`upload_file`](Self::upload_file), but cancelling `cancel` stops
    /// the transfer, cleans up the remote temporary file and shell
    /// (best effort), and returns [`WinrmError::Cancelled`]. A token that is
    /// already cancelled returns at once without reading `local_path` or
    /// sending anything (after checking `remote_path`).
    ///
    /// Returns the number of raw bytes uploaded.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use std::path::Path;
    /// # use winrm_rs::{CancellationToken, WinrmClient, WinrmConfig, WinrmCredentials, WinrmError};
    /// # async fn example() -> Result<(), WinrmError> {
    /// # let client = WinrmClient::new(WinrmConfig::default(), WinrmCredentials::new("u", "p", ""))?;
    /// let cancel = CancellationToken::new();
    /// let bytes = client
    ///     .upload_file_with_cancel(
    ///         "server",
    ///         Path::new("script.ps1"),
    ///         r"C:\temp\script.ps1",
    ///         cancel,
    ///     )
    ///     .await?;
    /// println!("{bytes} bytes");
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`upload_file`](Self::upload_file), and
    /// [`WinrmError::Cancelled`] when `cancel` is cancelled before the upload
    /// completes.
    #[tracing::instrument(
        level = "debug",
        skip(self, host, cancel),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn upload_file_with_cancel(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        cancel: CancellationToken,
    ) -> Result<u64, WinrmError> {
        self.upload_file_with_options(
            host,
            local_path,
            remote_path,
            TransferOptions::new().cancel(cancel),
        )
        .await
    }

    /// Upload a local file while reporting streaming progress through
    /// `on_progress`.
    ///
    /// Convenience wrapper around
    /// [`upload_file_with_options`](Self::upload_file_with_options).
    ///
    /// # Errors
    ///
    /// Those of [`upload_file`](Self::upload_file).
    #[tracing::instrument(
        level = "debug",
        skip(self, host, on_progress),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn upload_file_with_progress(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        on_progress: impl FnMut(TransferProgress) + Send,
    ) -> Result<u64, WinrmError> {
        self.upload_file_with_options(
            host,
            local_path,
            remote_path,
            TransferOptions::new().on_progress(on_progress),
        )
        .await
    }

    /// Upload a local file with composable [`TransferOptions`] (timeout,
    /// cancellation, progress callback, and optional end-to-end SHA-256
    /// verification).
    ///
    /// # Errors
    ///
    /// Those of [`upload_file`](Self::upload_file), plus
    /// [`WinrmError::Timeout`], [`WinrmError::Cancelled`], and
    /// [`TransferError::ChecksumMismatch`] when `verify_sha256` detects a
    /// digest mismatch.
    #[tracing::instrument(
        level = "debug",
        skip(self, host, options),
        fields(host = %crate::transport::log_host(host), verify_sha256 = options.verify_sha256)
    )]
    pub async fn upload_file_with_options(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        options: TransferOptions<'_>,
    ) -> Result<u64, WinrmError> {
        validate_remote_path_for(remote_path, self.remote_path_policy)?;
        let TransferOptions {
            timeout,
            cancel,
            verify_sha256,
            max_download_bytes: _,
            on_progress,
        } = options;
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(WinrmError::Cancelled);
        }
        let stoppable = timeout.is_some() || cancel.is_some();
        let stop = transfer_stop(timeout, cancel);
        self.upload_file_core(
            host,
            local_path,
            remote_path,
            verify_sha256,
            on_progress,
            stop,
            stoppable,
        )
        .await
    }

    /// Test seam matching the earlier internal `upload_file_until` signature.
    #[cfg(test)]
    async fn upload_file_until(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        stop: impl Future<Output = WinrmError>,
        stoppable: bool,
    ) -> Result<u64, WinrmError> {
        validate_remote_path_for(remote_path, self.remote_path_policy)?;
        self.upload_file_core(host, local_path, remote_path, false, None, stop, stoppable)
            .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal transfer driver taking path, flags, progress callback, and stop future"
    )]
    async fn upload_file_core(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        verify_sha256: bool,
        progress: ProgressCallback<'_>,
        stop: impl Future<Output = WinrmError>,
        stoppable: bool,
    ) -> Result<u64, WinrmError> {
        let temp_name = format!(".winrm-rs-{}.tmp", uuid::Uuid::new_v4().simple());
        let script = streaming_upload_script(
            remote_path,
            self.remote_path_policy,
            &temp_name,
            verify_sha256,
        );
        let encoded = encode_powershell_command(&script);
        if encoded_transfer_command_line_len(&encoded) > CMD_LINE_BUDGET {
            return Err(path_refused(
                "remote path too long for a transfer command line".into(),
            ));
        }

        let mut stop = pin!(stop);
        if let Some(reason) = poll_stop(stop.as_mut()).await {
            return Err(reason);
        }

        let (mut file, total_bytes) = tokio::select! {
            biased;
            result = open_local_upload(local_path) => result?,
            reason = &mut stop => return Err(reason),
        };

        // Re-check `stop` before opening a shell: if `open_local_upload` won
        // the biased race just as `stop` became ready, nothing has been sent
        // yet and we must not put a Create on the wire just to delete it.
        if let Some(reason) = poll_stop(stop.as_mut()).await {
            return Err(reason);
        }

        let shell = self.open_transfer_shell(host, stop.as_mut()).await?;

        let mut state = UploadState {
            command_id: None,
            remote_done: false,
        };
        let uploaded = {
            let run = self.stream_upload_in_shell(
                &shell,
                &mut file,
                local_path,
                total_bytes,
                &encoded,
                verify_sha256,
                progress,
                &mut state,
            );
            tokio::select! {
                biased;
                result = run => result,
                reason = &mut stop => Err(reason),
            }
        };

        self.cleanup_upload_shell(
            shell,
            &state,
            remote_path,
            &temp_name,
            uploaded.is_ok() && !stoppable,
        )
        .await;
        uploaded
    }

    /// Drive one streaming upload command inside `shell`.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal streaming upload state machine"
    )]
    async fn stream_upload_in_shell(
        &self,
        shell: &Shell<'_>,
        file: &mut tokio::fs::File,
        local_path: &Path,
        total_bytes: Option<u64>,
        encoded: &str,
        verify_sha256: bool,
        mut progress: ProgressCallback<'_>,
        state: &mut UploadState,
    ) -> Result<u64, WinrmError> {
        let command_id = shell
            .start_command(POWERSHELL_EXE, &transfer_args(encoded))
            .await?;
        state.command_id = Some(command_id.clone());

        let chunk_size = upload_raw_chunk_size(self.config().max_envelope_size);
        let mut raw_buf = vec![0u8; chunk_size];
        let mut stdin_buf =
            String::with_capacity(crate::command::base64_len(chunk_size).saturating_add(80));
        let mut hasher = verify_sha256.then(Sha256::new);
        let mut bytes_transferred = 0u64;
        let mut early_polls = Vec::new();
        let mut early_send_err = None;

        loop {
            let (n, hit_eof) = read_upload_chunk(file, &mut raw_buf, local_path).await?;
            stdin_buf.clear();
            if n > 0
                && let Some(slice) = raw_buf.get(..n)
            {
                if let Some(h) = hasher.as_mut() {
                    h.update(slice);
                }
                B64.encode_string(slice, &mut stdin_buf);
                stdin_buf.push('\n');
            }
            if hit_eof {
                append_upload_sentinel(&mut stdin_buf, hasher.as_ref());
            }

            let sent = shell
                .send_input(&command_id, stdin_buf.as_bytes(), hit_eof)
                .await;
            if let Err(err) = sent {
                if matches!(err, WinrmError::Soap(SoapError::Fault { .. }))
                    && let Some(polls) = self
                        .drain_early_exit(
                            shell.host(),
                            shell.shell_id(),
                            &command_id,
                            shell.resource_uri(),
                        )
                        .await
                {
                    early_polls = polls;
                    early_send_err = Some(err);
                    break;
                }
                return Err(err);
            }

            bytes_transferred = bytes_transferred.saturating_add(byte_count(n));
            if (n > 0 || (hit_eof && bytes_transferred == 0))
                && let Some(cb) = progress.as_deref_mut()
            {
                cb(TransferProgress {
                    bytes_transferred,
                    total_bytes,
                });
            }
            if hit_eof {
                break;
            }
        }

        let expected_sha = if early_send_err.is_none() {
            hasher.map(|h| hex_lower(&h.finalize()))
        } else {
            None
        };
        self.finish_upload_receive(
            shell,
            &command_id,
            early_polls,
            early_send_err,
            expected_sha,
            state,
        )
        .await?;
        Ok(bytes_transferred)
    }

    /// Poll an upload command until `Done`, check its exit code, and verify
    /// the host-reported SHA-256 digest when enabled.
    async fn finish_upload_receive(
        &self,
        shell: &Shell<'_>,
        command_id: &str,
        early_polls: Vec<ReceiveOutput>,
        early_send_err: Option<WinrmError>,
        expected_sha: Option<String>,
        state: &mut UploadState,
    ) -> Result<(), WinrmError> {
        let stderr_cap = self
            .config()
            .max_output_bytes
            .unwrap_or(FALLBACK_TRANSFER_STDERR_CAP);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stderr_decoder = ClixmlDecoder::new();
        let mut raw_stderr_fed = 0usize;
        let mut exit_code: Option<i32> = None;
        let mut pacer = PollPacer::default();
        let mut prefetched = early_polls.into_iter();

        loop {
            let polled_at = tokio::time::Instant::now();
            let chunk = match prefetched.next() {
                Some(poll) => poll,
                None => {
                    self.receive_output_raw_with_uri(
                        shell.host(),
                        shell.shell_id(),
                        command_id,
                        shell.resource_uri(),
                    )
                    .await?
                }
            };
            let progressed = !chunk.stdout.is_empty() || !chunk.stderr.is_empty() || chunk.done;
            extend_capped(&mut stdout, &chunk.stdout, MAX_UPLOAD_STDOUT_BYTES);
            push_capped_stderr(
                &mut stderr_decoder,
                &mut stderr,
                &mut raw_stderr_fed,
                &chunk.stderr,
                stderr_cap,
            );
            exit_code = chunk.exit_code.or(exit_code);
            if chunk.done {
                state.remote_done = true;
                break;
            }
            if let Some(d) = pacer.delay_after(polled_at.elapsed(), progressed) {
                tokio::time::sleep(d).await;
            }
        }
        extend_capped(&mut stderr, &stderr_decoder.finish(), stderr_cap);

        if exit_code.unwrap_or(-1) != 0 {
            if let Some(expected) = expected_sha
                && let Ok(Some(actual)) = parse_upload_sha256(&stdout)
                && actual != expected
            {
                return Err(WinrmError::Transfer(TransferError::ChecksumMismatch {
                    expected,
                    actual,
                }));
            }
            return Err(WinrmError::Transfer(TransferError::Host(format!(
                "upload failed: {}",
                crate::auth::excerpt(&String::from_utf8_lossy(&stderr))
            ))));
        }

        if let Some(send_err) = early_send_err {
            return Err(send_err);
        }

        if let Some(expected) = expected_sha {
            let Some(actual) = parse_upload_sha256(&stdout)? else {
                return Err(WinrmError::Transfer(TransferError::Decode(
                    "host did not confirm upload SHA-256 digest".into(),
                )));
            };
            if actual != expected {
                return Err(WinrmError::Transfer(TransferError::ChecksumMismatch {
                    expected,
                    actual,
                }));
            }
        }
        Ok(())
    }

    /// Clean up after an upload: terminate the running command (if any), remove
    /// any orphaned remote temp file when the upload process did not finish
    /// cleanly, and delete the shell.
    async fn cleanup_upload_shell(
        &self,
        shell: Shell<'_>,
        state: &UploadState,
        remote_path: &str,
        temp_name: &str,
        unbounded_close: bool,
    ) {
        let budget = self.cleanup_budget();
        if let Some(command_id) = state.command_id.as_deref() {
            if let Err(e) = crate::client::bounded(
                budget,
                self.signal_terminate_with_uri(
                    shell.host(),
                    shell.shell_id(),
                    command_id,
                    shell.resource_uri(),
                ),
            )
            .await
            {
                tracing::debug!(error = %e, "failed to terminate upload command (best-effort)");
            }
            if !state.remote_done {
                let cleanup_script =
                    cleanup_temp_script(remote_path, self.remote_path_policy, temp_name);
                let encoded = encode_powershell_command(&cleanup_script);
                let rm_budget = budget.min(Duration::from_secs(3));
                if let Err(e) = crate::client::bounded(
                    rm_budget,
                    shell.run_command(POWERSHELL_EXE, &transfer_args(&encoded)),
                )
                .await
                {
                    tracing::debug!(
                        error = %e,
                        "failed to remove remote upload temp file (best-effort)"
                    );
                }
            }
        }
        let closed = if unbounded_close {
            shell.close().await
        } else {
            crate::client::bounded(budget, shell.close()).await
        };
        if let Err(e) = closed {
            tracing::debug!(error = %e, "failed to delete upload shell (best-effort)");
        }
    }

    /// Download a file from a remote Windows host in streaming mode.
    ///
    /// Pre-validates `local_path` (parent directory, symlink/regular-file
    /// check, sticky-directory ownership check) **before** opening a remote
    /// shell, then runs a single remote
    /// `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive`
    /// process that reads the remote file in 64 KiB blocks and writes one
    /// base64 line per block. Each received chunk is decoded incrementally and
    /// written directly to the local staging file with O(1) client and host
    /// memory.
    ///
    /// This method has no overall time limit; use
    /// [`download_file_with_timeout`](Self::download_file_with_timeout),
    /// [`download_file_with_cancel`](Self::download_file_with_cancel), or
    /// [`download_file_with_options`](Self::download_file_with_options) (which
    /// also supports progress callbacks, per-call size limits, and end-to-end
    /// SHA-256 verification).
    ///
    /// # Size limit
    ///
    /// Streaming downloads are no longer bounded by
    /// [`WinrmConfig::max_output_bytes`](crate::WinrmConfig::max_output_bytes).
    /// Instead, raw downloaded bytes are capped by
    /// [`WinrmClientBuilder::max_download_bytes`](crate::WinrmClientBuilder::max_download_bytes)
    /// (default **1 GiB**; pass `None` to disable) and fail with
    /// [`TransferError::SizeLimit`] without replacing `local_path` if
    /// exceeded.
    ///
    /// # Atomic local replacement and hardening
    ///
    /// `local_path` is replaced atomically once the whole remote file has
    /// arrived: chunks stream into a temporary `.winrm-rs-<random>.tmp` file in
    /// the same directory, which is `sync_all`'d and renamed over `local_path`,
    /// so any remote error, timeout, cancellation, decode error, or checksum
    /// mismatch deletes the temporary file and leaves `local_path` untouched.
    /// On Unix, on filesystems that store Unix modes, a new file is created
    /// with mode `0600` (`chmod` it afterwards if others must read it). An
    /// existing file keeps its permission bits, minus the set-user-ID and
    /// set-group-ID bits, and, when this process may set them, its owner and
    /// group; ACLs and extended attributes are not carried over. A symbolic
    /// link at `local_path` is refused (resolve it yourself and pass its
    /// target), and so is anything that is not a regular file; directories
    /// along the path are still resolved through links. A read-only
    /// destination is refused. In a sticky, world-writable directory such as
    /// `/tmp`, an existing file owned by neither this user nor the directory's
    /// owner is refused, matching Linux's `fs.protected_regular` rule. When
    /// the file has other hard links or its owner cannot be kept, bytes are
    /// still staged in a mode-`0600` temporary file and copied into place only
    /// on commit (after size and SHA-256 verification succeed); only when the
    /// parent directory itself is not writable is the file rewritten directly
    /// in place (which `verify_sha256(true)` refuses). On Windows the rename
    /// fails while another process holds `local_path` open without delete
    /// sharing.
    ///
    /// Returns the number of raw bytes downloaded.
    ///
    /// # Security
    ///
    /// - `remote_path` is checked on both client and host under the configured
    ///   [`RemotePathPolicy`] (default [`RemotePathPolicy::LocalDrive`]). Never
    ///   pass an untrusted `remote_path`.
    /// - The file travels as base64 on the command's stdout. PowerShell
    ///   transcription on the host, if enabled, records it.
    /// - `local_path` is written with this process's privileges. A symbolic
    ///   link at `local_path` itself is refused, but directories above it are
    ///   resolved through links. Check an untrusted local path yourself before
    ///   passing it.
    ///
    /// # Errors
    ///
    /// [`WinrmError::Transfer`] when `remote_path` is refused before anything
    /// is sent, when `local_path` is refused or cannot be written, when the
    /// remote script fails (quoting its stderr), when the base64 stream is
    /// invalid, or when `max_download_bytes` is exceeded. Otherwise the errors
    /// of [`open_shell`](Self::open_shell) and of the shell's `Command` and
    /// `Receive` requests.
    #[tracing::instrument(
        level = "debug",
        skip(self, host),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn download_file(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<u64, WinrmError> {
        self.download_file_with_options(host, remote_path, local_path, TransferOptions::new())
            .await
    }

    /// Download a file from a remote Windows host, giving up after `timeout`.
    ///
    /// Like [`download_file`](Self::download_file), but the transfer must
    /// finish within `timeout`. On expiry the remote command is terminated,
    /// the shell is deleted, any local staging file is removed (leaving
    /// `local_path` untouched), and [`WinrmError::Timeout`] is returned with
    /// `timeout` rounded up to whole seconds (at least 1).
    ///
    /// Returns the number of raw bytes downloaded.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use std::{path::Path, time::Duration};
    /// # use winrm_rs::{WinrmClient, WinrmConfig, WinrmCredentials, WinrmError};
    /// # async fn example() -> Result<(), WinrmError> {
    /// # let client = WinrmClient::new(WinrmConfig::default(), WinrmCredentials::new("u","p",""))?;
    /// let bytes = client
    ///     .download_file_with_timeout(
    ///         "server",
    ///         r"C:\logs\app.log",
    ///         Path::new("app.log"),
    ///         Duration::from_secs(60),
    ///     )
    ///     .await?;
    /// println!("{bytes} bytes");
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`download_file`](Self::download_file), and
    /// [`WinrmError::Timeout`] when `timeout` passes before the transfer ends.
    #[tracing::instrument(
        level = "debug",
        skip(self, host),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn download_file_with_timeout(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        timeout: Duration,
    ) -> Result<u64, WinrmError> {
        self.download_file_with_options(
            host,
            remote_path,
            local_path,
            TransferOptions::new().timeout(timeout),
        )
        .await
    }

    /// Download a file from a remote Windows host, with cooperative
    /// cancellation via a [`CancellationToken`](crate::CancellationToken).
    ///
    /// Like [`download_file`](Self::download_file), but cancelling `cancel`
    /// terminates the remote read, deletes the remote shell (best effort),
    /// removes any local staging file (leaving `local_path` untouched), and
    /// returns [`WinrmError::Cancelled`]. A token that is already cancelled
    /// returns at once without touching `local_path` or sending anything
    /// (after checking `remote_path`).
    ///
    /// Returns the number of raw bytes downloaded.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use std::path::Path;
    /// # use winrm_rs::{CancellationToken, WinrmClient, WinrmConfig, WinrmCredentials, WinrmError};
    /// # async fn example() -> Result<(), WinrmError> {
    /// # let client = WinrmClient::new(WinrmConfig::default(), WinrmCredentials::new("u", "p", ""))?;
    /// let cancel = CancellationToken::new();
    /// let bytes = client
    ///     .download_file_with_cancel(
    ///         "server",
    ///         r"C:\logs\app.log",
    ///         Path::new("app.log"),
    ///         cancel,
    ///     )
    ///     .await?;
    /// println!("{bytes} bytes");
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`download_file`](Self::download_file), and
    /// [`WinrmError::Cancelled`] when `cancel` is cancelled before the
    /// transfer ends.
    #[tracing::instrument(
        level = "debug",
        skip(self, host, cancel),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn download_file_with_cancel(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        cancel: CancellationToken,
    ) -> Result<u64, WinrmError> {
        self.download_file_with_options(
            host,
            remote_path,
            local_path,
            TransferOptions::new().cancel(cancel),
        )
        .await
    }

    /// Download a file while reporting streaming progress through
    /// `on_progress`.
    ///
    /// Convenience wrapper around
    /// [`download_file_with_options`](Self::download_file_with_options).
    ///
    /// # Errors
    ///
    /// Those of [`download_file`](Self::download_file).
    #[tracing::instrument(
        level = "debug",
        skip(self, host, on_progress),
        fields(host = %crate::transport::log_host(host))
    )]
    pub async fn download_file_with_progress(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        on_progress: impl FnMut(TransferProgress) + Send,
    ) -> Result<u64, WinrmError> {
        self.download_file_with_options(
            host,
            remote_path,
            local_path,
            TransferOptions::new().on_progress(on_progress),
        )
        .await
    }

    /// Download a file with composable [`TransferOptions`] (timeout,
    /// cancellation, progress callback, `max_download_bytes` override, and
    /// optional end-to-end SHA-256 verification).
    ///
    /// # Errors
    ///
    /// Those of [`download_file`](Self::download_file), plus
    /// [`WinrmError::Timeout`], [`WinrmError::Cancelled`], and
    /// [`TransferError::ChecksumMismatch`] when `verify_sha256` detects a
    /// digest mismatch.
    #[tracing::instrument(
        level = "debug",
        skip(self, host, options),
        fields(host = %crate::transport::log_host(host), verify_sha256 = options.verify_sha256)
    )]
    pub async fn download_file_with_options(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        options: TransferOptions<'_>,
    ) -> Result<u64, WinrmError> {
        validate_remote_path_for(remote_path, self.remote_path_policy)?;
        let TransferOptions {
            timeout,
            cancel,
            verify_sha256,
            max_download_bytes,
            on_progress,
        } = options;
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(WinrmError::Cancelled);
        }
        let max_download_bytes = match max_download_bytes {
            DownloadLimitOverride::ClientDefault => self.max_download_bytes,
            DownloadLimitOverride::Override(limit) => limit,
        };
        let stoppable = timeout.is_some() || cancel.is_some();
        let stop = transfer_stop(timeout, cancel);
        self.download_file_core(
            host,
            remote_path,
            local_path,
            verify_sha256,
            max_download_bytes,
            on_progress,
            stop,
            stoppable,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal transfer driver taking path, limits, progress callback, and stop future"
    )]
    async fn download_file_core(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        verify_sha256: bool,
        max_download_bytes: Option<u64>,
        progress: ProgressCallback<'_>,
        stop: impl Future<Output = WinrmError>,
        stoppable: bool,
    ) -> Result<u64, WinrmError> {
        let script = streaming_download_script(remote_path, self.remote_path_policy, verify_sha256);
        let encoded = encode_powershell_command(&script);
        if encoded_transfer_command_line_len(&encoded) > CMD_LINE_BUDGET {
            return Err(path_refused(
                "remote path too long for a transfer command line".into(),
            ));
        }

        let mut stop = pin!(stop);
        if let Some(reason) = poll_stop(stop.as_mut()).await {
            return Err(reason);
        }

        let mut sink = tokio::select! {
            biased;
            prepared = LocalDownloadSink::prepare(local_path, verify_sha256) => prepared?,
            reason = &mut stop => return Err(reason),
        };

        if let Some(reason) = poll_stop(stop.as_mut()).await {
            sink.abort().await;
            return Err(reason);
        }

        let shell = match self.open_transfer_shell(host, stop.as_mut()).await {
            Ok(shell) => shell,
            Err(e) => {
                sink.abort().await;
                return Err(e);
            }
        };

        let mut command_id = None;
        let downloaded = {
            let run = self.stream_download_in_shell(
                &shell,
                &encoded,
                &mut sink,
                max_download_bytes,
                verify_sha256,
                progress,
                &mut command_id,
            );
            tokio::select! {
                biased;
                result = run => result,
                reason = &mut stop => Err(reason),
            }
        };

        let result = match downloaded {
            Ok(bytes) => sink.commit().await.map(|()| bytes),
            Err(err) => {
                sink.abort().await;
                Err(err)
            }
        };

        self.cleanup_download_shell(shell, command_id.as_deref(), result.is_ok() && !stoppable)
            .await;
        result
    }

    /// Drive one streaming download command inside `shell`, decoding stdout
    /// chunks directly into `sink`.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal streaming download state machine"
    )]
    async fn stream_download_in_shell(
        &self,
        shell: &Shell<'_>,
        encoded: &str,
        sink: &mut LocalDownloadSink,
        max_download_bytes: Option<u64>,
        verify_sha256: bool,
        mut progress: ProgressCallback<'_>,
        started: &mut Option<String>,
    ) -> Result<u64, WinrmError> {
        let command_id = shell
            .start_command(POWERSHELL_EXE, &transfer_args(encoded))
            .await?;
        let command_id: &str = started.insert(command_id);

        let stderr_cap = self
            .config()
            .max_output_bytes
            .unwrap_or(FALLBACK_TRANSFER_STDERR_CAP);
        let mut decoder = DownloadStreamDecoder::new(max_download_bytes, verify_sha256);
        let mut decoded_buf = Vec::new();
        let mut stderr = Vec::new();
        let mut stderr_decoder = ClixmlDecoder::new();
        let mut raw_stderr_fed = 0usize;
        let mut exit_code: Option<i32> = None;
        let mut reported_any = false;
        let mut pacer = PollPacer::default();

        loop {
            let polled_at = tokio::time::Instant::now();
            let chunk = self
                .receive_output_raw_with_uri(
                    shell.host(),
                    shell.shell_id(),
                    command_id,
                    shell.resource_uri(),
                )
                .await?;
            push_capped_stderr(
                &mut stderr_decoder,
                &mut stderr,
                &mut raw_stderr_fed,
                &chunk.stderr,
                stderr_cap,
            );
            exit_code = chunk.exit_code.or(exit_code);

            if chunk.done && exit_code.unwrap_or(-1) != 0 {
                extend_capped(&mut stderr, &stderr_decoder.finish(), stderr_cap);
                return Err(WinrmError::Transfer(TransferError::Host(format!(
                    "download failed: {}",
                    crate::auth::excerpt(&String::from_utf8_lossy(&stderr))
                ))));
            }

            let prev_decoded = decoder.bytes_decoded();
            let prev_total = decoder.total_bytes();
            if !chunk.stdout.is_empty() {
                decoded_buf.clear();
                decoder.push(&chunk.stdout, &mut decoded_buf)?;
                if !decoded_buf.is_empty() {
                    sink.write_chunk(&decoded_buf).await?;
                    reported_any = true;
                    if let Some(cb) = progress.as_deref_mut() {
                        cb(TransferProgress {
                            bytes_transferred: decoder.bytes_decoded(),
                            total_bytes: decoder.total_bytes(),
                        });
                    }
                }
            }

            if chunk.done {
                break;
            }

            let progressed = decoder.bytes_decoded() > prev_decoded
                || decoder.total_bytes() != prev_total
                || !chunk.stderr.is_empty();
            if let Some(d) = pacer.delay_after(polled_at.elapsed(), progressed) {
                tokio::time::sleep(d).await;
            }
        }

        decoded_buf.clear();
        decoder.finish(&mut decoded_buf)?;
        if !decoded_buf.is_empty() {
            sink.write_chunk(&decoded_buf).await?;
            if let Some(cb) = progress.as_deref_mut() {
                cb(TransferProgress {
                    bytes_transferred: decoder.bytes_decoded(),
                    total_bytes: decoder.total_bytes(),
                });
            }
        } else if !reported_any && let Some(cb) = progress.as_deref_mut() {
            cb(TransferProgress {
                bytes_transferred: 0,
                total_bytes: decoder.total_bytes(),
            });
        }
        decoder.verify_digest()?;
        Ok(decoder.bytes_decoded())
    }

    /// Clean up after a download: terminate the command (if started) and delete
    /// the shell.
    async fn cleanup_download_shell(
        &self,
        shell: Shell<'_>,
        command_id: Option<&str>,
        unbounded_close: bool,
    ) {
        let budget = self.cleanup_budget();
        if let Some(command_id) = command_id
            && let Err(e) = crate::client::bounded(
                budget,
                self.signal_terminate_with_uri(
                    shell.host(),
                    shell.shell_id(),
                    command_id,
                    shell.resource_uri(),
                ),
            )
            .await
        {
            tracing::debug!(error = %e, "failed to terminate download command (best-effort)");
        }
        let closed = if unbounded_close {
            shell.close().await
        } else {
            crate::client::bounded(budget, shell.close()).await
        };
        if let Err(e) = closed {
            tracing::debug!(error = %e, "failed to delete download shell (best-effort)");
        }
    }

    /// Open a shell for a transfer while honouring `stop`; if `stop` fires
    /// after `open_shell` was already polled, drain `Create` (bounded) so the
    /// shell can still be deleted.
    async fn open_transfer_shell<'a>(
        &'a self,
        host: &str,
        mut stop: Pin<&mut impl Future<Output = WinrmError>>,
    ) -> Result<Shell<'a>, WinrmError> {
        let mut open = pin!(self.open_shell(host));
        let mut open_polled = false;
        let outcome = {
            let mut open_fut = std::future::poll_fn(|cx| {
                open_polled = true;
                open.as_mut().poll(cx)
            });
            tokio::select! {
                biased;
                reason = &mut stop => Err(reason),
                opened = &mut open_fut => Ok(opened),
            }
        };
        match outcome {
            Ok(opened) => opened,
            Err(reason) => {
                if open_polled {
                    let budget = self.cleanup_budget();
                    if let Ok(shell) = crate::client::bounded(budget, &mut open).await
                        && let Err(e) = crate::client::bounded(budget, shell.close()).await
                    {
                        tracing::debug!(
                            error = %e,
                            "failed to delete transfer shell (best-effort)"
                        );
                    }
                }
                Err(reason)
            }
        }
    }
}

/// Feed up to `cap` raw stderr bytes into `decoder` and append decoded text
/// into `stderr` (also bounded by `cap`).
fn push_capped_stderr(
    decoder: &mut ClixmlDecoder,
    stderr: &mut Vec<u8>,
    raw_fed: &mut usize,
    raw: &[u8],
    cap: usize,
) {
    let remaining = cap.saturating_sub(*raw_fed);
    if remaining == 0 || raw.is_empty() {
        return;
    }
    let take = raw.len().min(remaining);
    if let Some(slice) = raw.get(..take) {
        *raw_fed = raw_fed.saturating_add(take);
        let plain = decoder.push(slice);
        extend_capped(stderr, &plain, cap);
    }
}

/// Append the end-of-upload sentinel (`:END\n` or `:SHA256:<hex>\n`) to
/// `stdin_buf`.
fn append_upload_sentinel(stdin_buf: &mut String, hasher: Option<&Sha256>) {
    if let Some(h) = hasher {
        stdin_buf.push_str(SHA256_PREFIX);
        stdin_buf.push_str(&hex_lower(&h.clone().finalize()));
        stdin_buf.push('\n');
    } else {
        stdin_buf.push_str(UPLOAD_END_SENTINEL);
        stdin_buf.push('\n');
    }
}

/// Append up to `cap` total bytes into `buf` so transfer error collection stays
/// memory-bounded even against a hostile server.
fn extend_capped(buf: &mut Vec<u8>, src: &[u8], cap: usize) {
    let remaining = cap.saturating_sub(buf.len());
    if remaining == 0 {
        return;
    }
    let take = src.len().min(remaining);
    if let Some(slice) = src.get(..take) {
        buf.extend_from_slice(slice);
    }
}

/// Combine optional deadline and cancellation token into a single stop future.
async fn transfer_stop(timeout: Option<Duration>, cancel: Option<CancellationToken>) -> WinrmError {
    match (timeout, cancel) {
        (None, None) => std::future::pending().await,
        (Some(t), None) => deadline_stop(t).await,
        (None, Some(c)) => cancelled(c).await,
        (Some(t), Some(c)) => {
            tokio::select! {
                biased;
                reason = cancelled(c) => reason,
                reason = deadline_stop(t) => reason,
            }
        }
    }
}

/// Resolves to [`WinrmError::Timeout`] once `timeout` elapses, matching
/// [`WinrmClient::run_command_with_timeout`].
fn deadline_stop(timeout: Duration) -> impl Future<Output = WinrmError> {
    let deadline = tokio::time::Instant::now().checked_add(timeout);
    let secs = crate::client::timeout_secs(timeout);
    async move {
        match deadline {
            // A sleep whose deadline is already past is not ready on its
            // first poll (the timer wheel has to tick), so check first.
            Some(at) if tokio::time::Instant::now() >= at => {}
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
        WinrmError::Timeout(secs)
    }
}

/// Resolves to [`WinrmError::Cancelled`] once `cancel` is cancelled.
async fn cancelled(cancel: CancellationToken) -> WinrmError {
    cancel.cancelled().await;
    WinrmError::Cancelled
}

/// Return `Some(reason)` if `stop` is already ready on a single poll, without
/// yielding.
async fn poll_stop(mut stop: Pin<&mut impl Future<Output = WinrmError>>) -> Option<WinrmError> {
    match std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await {
        Poll::Ready(reason) => Some(reason),
        Poll::Pending => None,
    }
}

/// `len` as the byte count the transfer API returns. `usize` is at most 64
/// bits on every supported target, so the saturation never applies.
fn byte_count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
