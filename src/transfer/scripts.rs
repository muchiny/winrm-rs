// Remote PowerShell transfer scripts, chunk sizing, and incremental base64
// download decoding.

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest as _, Sha256};

use super::RemotePathPolicy;
use crate::command::{
    NON_INTERACTIVE_FLAGS, POWERSHELL_EXE, command_line_len, escape_ps_single_quoted,
    send_stdin_budget,
};
use crate::error::{TransferError, WinrmError};

/// Maximum raw file bytes packed into one upload `Send` request (64 KiB).
///
/// 64 KiB raw encodes to 87,384 bytes of base64 text on stdin, which in turn
/// SOAP-base64-encodes to ~116.5 KiB inside `<rsp:Stream Name="stdin">` —
/// comfortably inside the default 153,600-byte `max_envelope_size`.
pub(super) const MAX_UPLOAD_CHUNK: usize = 64 * 1024;

/// Minimum raw file bytes per upload `Send` request even under a tiny
/// configured `max_envelope_size`.
const MIN_UPLOAD_CHUNK: usize = 512;

/// Bytes reserved in the upload stdin payload for a newline plus the trailing
/// `:SHA256:<64 hex>\n` sentinel (74 bytes + margin) so the final data chunk
/// and sentinel always fit in one `Send`.
const UPLOAD_SENTINEL_RESERVE: usize = 80;

/// Maximum bytes buffered for a single `:SIZE:` or `:SHA256:` control line on
/// download stdout.
const MAX_CONTROL_LINE_BYTES: usize = 256;

/// Flush threshold (in base64 characters, divisible by 4) for an unusually long
/// base64 line without newlines on download stdout so memory stays O(1).
const STREAM_FLUSH_B64_LEN: usize = 128 * 1024;

/// Extra wire-byte slack allowed on top of the encoded `max_download_bytes`
/// limit for `:SIZE:`, `:SHA256:`, and line endings so legitimate downloads
/// never trip the raw-wire ceiling while hostile whitespace floods do.
const DOWNLOAD_WIRE_OVERHEAD: u64 = 64 * 1024;

/// The drive types [`RemotePathPolicy::LocalDrive`] lets a transfer script
/// open, under the names of .NET's `System.IO.DriveType`. The types left out
/// are `Network` (a mapped drive, a `subst` drive made on a share),
/// `NoRootDirectory` (no such drive) and `Unknown`.
const LOCAL_DRIVE_TYPES: &str = "'Fixed', 'Removable', 'CDRom', 'Ram'";

/// Sentinel written on upload stdin to confirm clean EOF when SHA-256
/// verification is disabled.
pub(super) const UPLOAD_END_SENTINEL: &str = ":END";

/// Prefix for SHA-256 metadata/verification lines on upload stdin/stdout and
/// download stdout.
pub(super) const SHA256_PREFIX: &str = ":SHA256:";

/// Prefix for remote file size metadata lines on download stdout.
const SIZE_PREFIX: &str = ":SIZE:";

/// Maximum raw file bytes per streaming upload `Send` chunk for
/// `max_envelope_size`.
pub(super) fn upload_raw_chunk_size(max_envelope_size: u32) -> usize {
    let stdin_budget = send_stdin_budget(max_envelope_size);
    let inner_b64_budget = stdin_budget.saturating_sub(UPLOAD_SENTINEL_RESERVE);
    (inner_b64_budget / 4)
        .saturating_mul(3)
        .clamp(MIN_UPLOAD_CHUNK, MAX_UPLOAD_CHUNK)
}

/// The arguments that run `encoded` (an `-EncodedCommand` payload) without
/// profile scripts or prompts.
pub(super) fn transfer_args(encoded: &str) -> [&str; 4] {
    let [no_profile, non_interactive] = NON_INTERACTIVE_FLAGS;
    [no_profile, non_interactive, "-EncodedCommand", encoded]
}

/// The length of the command line that launches `encoded`.
pub(super) fn encoded_transfer_command_line_len(encoded: &str) -> usize {
    command_line_len(POWERSHELL_EXE, &transfer_args(encoded))
}

/// The length of the command line that launches `script`: the executable,
/// then a space and each argument of [`transfer_args`].
#[cfg(test)]
pub(super) fn transfer_command_line_len(script: &str) -> usize {
    let encoded = crate::command::encode_powershell_command(script);
    encoded_transfer_command_line_len(&encoded)
}

/// Format a byte slice as lowercase hexadecimal.
pub(super) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Validate a 64-character hexadecimal SHA-256 string and normalize to
/// lowercase.
pub(super) fn parse_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim_ascii();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Strictly extract a single `:SHA256:<64 hex>` digest from upload stdout.
///
/// Rejects non-UTF-8 stdout, malformed `:SHA256:` lines, and duplicate
/// `:SHA256:` lines with [`TransferError::Decode`].
pub(super) fn parse_upload_sha256(stdout: &[u8]) -> Result<Option<String>, WinrmError> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| decode_err("non-UTF-8 stdout when verifying upload SHA-256"))?;
    let mut found: Option<String> = None;
    for line in text.lines().map(str::trim_ascii) {
        if let Some(raw_hex) = line.strip_prefix(SHA256_PREFIX) {
            if found.is_some() {
                return Err(decode_err("duplicate :SHA256: line in upload stdout"));
            }
            let digest = parse_sha256_hex(raw_hex)
                .ok_or_else(|| decode_err("invalid :SHA256: digest in upload stdout"))?;
            found = Some(digest);
        }
    }
    Ok(found)
}

/// The remote script that runs `action` on the raw `remote_path`, escaping it
/// into `$p` once.
///
/// Under [`RemotePathPolicy::LocalDrive`] the host checks the drive type
/// (`[IO.DriveInfo]`) BEFORE resolving the path (`[IO.Path]::GetFullPath`),
/// and runs `action` only if the resolved path still starts with a drive
/// letter and resolves to itself.
fn transfer_script(remote_path: &str, policy: RemotePathPolicy, action: &str) -> String {
    let escaped_path = escape_ps_single_quoted(remote_path);
    match policy {
        RemotePathPolicy::Any => {
            format!("$ErrorActionPreference = 'Stop'; $p = '{escaped_path}'; {action}")
        }
        RemotePathPolicy::LocalDrive => format!(
            "$ErrorActionPreference = 'Stop'; $p = '{escaped_path}'; \
             $t = if ($p -cmatch '^[A-Za-z]:[\\\\/]') {{ ([IO.DriveInfo]$p.Substring(0, 1)).DriveType }}; \
             $l = {LOCAL_DRIVE_TYPES} -ccontains $t; \
             if ($l) {{ $p = [IO.Path]::GetFullPath($p) }}; \
             if ($l -and $p -cmatch '^[A-Za-z]:\\\\' -and [IO.Path]::GetFullPath($p) -ceq $p) {{ {action} }} \
             else {{ [Console]::Error.WriteLine(\"RemotePathPolicy::LocalDrive refuses '$p' (drive type '$t')\"); exit 1 }}"
        ),
    }
}

/// Remote PowerShell script for a single-process streaming upload.
///
/// Fails fast on empty file names or existing directories, creates `temp_name`
/// in the target directory with `FileMode::CreateNew`, reads base64 lines from
/// `[Console]::In`, decodes and writes each chunk as it arrives, requires an
/// explicit `:END` or `:SHA256:<hex>` sentinel before replacing `$p`
/// atomically (`[IO.File]::Replace($tmp, $p, [NullString]::Value, $true)` /
/// `[IO.File]::Move`), and deletes the temporary file in `finally` on any
/// failure.
pub(super) fn streaming_upload_script(
    remote_path: &str,
    policy: RemotePathPolicy,
    temp_name: &str,
    verify_sha256: bool,
) -> String {
    let action = if verify_sha256 {
        format!(
            "if ([string]::IsNullOrEmpty([IO.Path]::GetFileName($p))) {{ throw 'remote path has no file name' }}; \
             if ([IO.Directory]::Exists($p)) {{ throw 'remote path is a directory' }}; \
             $d = [IO.Path]::GetDirectoryName($p); \
             $tmp = if ($d) {{ [IO.Path]::Combine($d, '{temp_name}') }} else {{ '{temp_name}' }}; \
             $ok = $false; $fs = $null; $sha = $null; \
             try {{ \
               $sha = [Security.Cryptography.SHA256]::Create(); \
               $fs = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None); \
               $want = $null; \
               while ($null -ne ($line = [Console]::In.ReadLine())) {{ \
                 if ($line.StartsWith(':SHA256:')) {{ $want = $line.Substring(8); break }}; \
                 if ($line.Length -gt 0) {{ \
                   $b = [Convert]::FromBase64String($line); \
                   $fs.Write($b, 0, $b.Length); \
                   [void]$sha.TransformBlock($b, 0, $b.Length, $null, 0) \
                 }} \
               }}; \
               if ($null -eq $want) {{ throw 'incomplete upload stream' }}; \
               [void]$sha.TransformFinalBlock([byte[]]@(), 0, 0); \
               $got = [BitConverter]::ToString($sha.Hash).Replace('-', '').ToLowerInvariant(); \
               if ($got -cne $want) {{ [Console]::Out.WriteLine(':SHA256:' + $got); throw ('SHA-256 mismatch: expected ' + $want + ', got ' + $got) }}; \
               $fs.Flush(); $fs.Close(); $fs = $null; \
               if ([IO.File]::Exists($p)) {{ [IO.File]::Replace($tmp, $p, [NullString]::Value, $true) }} else {{ [IO.File]::Move($tmp, $p) }}; \
               $ok = $true; \
               [Console]::Out.WriteLine(':SHA256:' + $got) \
             }} finally {{ \
               if ($null -ne $fs) {{ try {{ $fs.Dispose() }} catch {{}} }}; \
               if ($null -ne $sha) {{ try {{ $sha.Dispose() }} catch {{}} }}; \
               if (!$ok -and [IO.File]::Exists($tmp)) {{ try {{ [IO.File]::Delete($tmp) }} catch {{}} }} \
             }}"
        )
    } else {
        format!(
            "if ([string]::IsNullOrEmpty([IO.Path]::GetFileName($p))) {{ throw 'remote path has no file name' }}; \
             if ([IO.Directory]::Exists($p)) {{ throw 'remote path is a directory' }}; \
             $d = [IO.Path]::GetDirectoryName($p); \
             $tmp = if ($d) {{ [IO.Path]::Combine($d, '{temp_name}') }} else {{ '{temp_name}' }}; \
             $ok = $false; $fs = $null; \
             try {{ \
               $fs = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None); \
               $eof = $false; \
               while ($null -ne ($line = [Console]::In.ReadLine())) {{ \
                 if ($line -ceq ':END') {{ $eof = $true; break }}; \
                 if ($line.Length -gt 0) {{ \
                   $b = [Convert]::FromBase64String($line); \
                   $fs.Write($b, 0, $b.Length) \
                 }} \
               }}; \
               if (!$eof) {{ throw 'incomplete upload stream' }}; \
               $fs.Flush(); $fs.Close(); $fs = $null; \
               if ([IO.File]::Exists($p)) {{ [IO.File]::Replace($tmp, $p, [NullString]::Value, $true) }} else {{ [IO.File]::Move($tmp, $p) }}; \
               $ok = $true \
             }} finally {{ \
               if ($null -ne $fs) {{ try {{ $fs.Dispose() }} catch {{}} }}; \
               if (!$ok -and [IO.File]::Exists($tmp)) {{ try {{ [IO.File]::Delete($tmp) }} catch {{}} }} \
             }}"
        )
    };
    transfer_script(remote_path, policy, &action)
}

/// Best-effort remote cleanup script that deletes `temp_name` in `$p`'s
/// directory if the streaming upload process was terminated before its
/// `finally` block ran. Enforces the same [`RemotePathPolicy`].
pub(super) fn cleanup_temp_script(
    remote_path: &str,
    policy: RemotePathPolicy,
    temp_name: &str,
) -> String {
    let action = format!(
        "if (![string]::IsNullOrEmpty([IO.Path]::GetFileName($p))) {{ \
           $d = [IO.Path]::GetDirectoryName($p); \
           $tmp = if ($d) {{ [IO.Path]::Combine($d, '{temp_name}') }} else {{ '{temp_name}' }}; \
           if ([IO.File]::Exists($tmp)) {{ [IO.File]::Delete($tmp) }} \
         }}"
    );
    transfer_script(remote_path, policy, &action)
}

/// Remote PowerShell script for a streaming download.
///
/// Emits `:SIZE:<len>` (when the stream is seekable), then one base64 line per
/// 64 KiB block via `[Console]::Out.WriteLine`, and finally `:SHA256:<hex>`
/// when `verify_sha256` is enabled.
pub(super) fn streaming_download_script(
    remote_path: &str,
    policy: RemotePathPolicy,
    verify_sha256: bool,
) -> String {
    let action = if verify_sha256 {
        "$fs = $null; $sha = $null; \
         try { \
           $sha = [Security.Cryptography.SHA256]::Create(); \
           $fs = [IO.File]::OpenRead($p); \
           if ($fs.CanSeek) { [Console]::Out.WriteLine(':SIZE:' + $fs.Length) }; \
           $buf = New-Object byte[] 65536; \
           while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) { \
             [void]$sha.TransformBlock($buf, 0, $n, $null, 0); \
             [Console]::Out.WriteLine([Convert]::ToBase64String($buf, 0, $n)) \
           }; \
           [void]$sha.TransformFinalBlock([byte[]]@(), 0, 0); \
           $h = [BitConverter]::ToString($sha.Hash).Replace('-', '').ToLowerInvariant(); \
           [Console]::Out.WriteLine(':SHA256:' + $h) \
         } finally { \
           if ($null -ne $fs) { try { $fs.Dispose() } catch {} }; \
           if ($null -ne $sha) { try { $sha.Dispose() } catch {} } \
         }"
    } else {
        "$fs = $null; \
         try { \
           $fs = [IO.File]::OpenRead($p); \
           if ($fs.CanSeek) { [Console]::Out.WriteLine(':SIZE:' + $fs.Length) }; \
           $buf = New-Object byte[] 65536; \
           while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) { \
             [Console]::Out.WriteLine([Convert]::ToBase64String($buf, 0, $n)) \
           } \
         } finally { \
           if ($null -ne $fs) { try { $fs.Dispose() } catch {} } \
         }"
    };
    transfer_script(remote_path, policy, action)
}

/// Parser state for the current stdout line in [`DownloadStreamDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineMode {
    Start,
    Control,
    Base64,
}

/// Incremental decoder for streaming download stdout.
///
/// Accepts line-delimited base64 chunks, optional `:SIZE:<u64>` metadata, and
/// optional `:SHA256:<64 hex>` trailers, as well as a single un-delimited
/// base64 body. Enforces `max_download_bytes` (on both decoded bytes and raw
/// wire bytes to defeat whitespace floods) and bounds internal buffering to
/// O(1) memory (~128 KiB).
pub(super) struct DownloadStreamDecoder {
    mode: LineMode,
    buf: Vec<u8>,
    padding_seen: u8,
    ws_after_padding: bool,
    total_bytes: Option<u64>,
    host_sha256: Option<String>,
    bytes_decoded: u64,
    raw_wire_bytes: u64,
    max_download_bytes: Option<u64>,
    max_wire_bytes: Option<u64>,
    hasher: Option<Sha256>,
}

impl DownloadStreamDecoder {
    pub(super) fn new(max_download_bytes: Option<u64>, verify_sha256: bool) -> Self {
        let max_wire_bytes = max_download_bytes.map(|limit| {
            // 4/3 base64 expansion + ~2 bytes CRLF per 64 KiB block + generous
            // overhead for `:SIZE:`/`:SHA256:` and line breaks.
            let b64 = limit.div_ceil(3).saturating_mul(4);
            let newlines = limit.div_ceil(65_536).saturating_mul(4);
            b64.saturating_add(newlines)
                .saturating_add(DOWNLOAD_WIRE_OVERHEAD)
        });
        Self {
            mode: LineMode::Start,
            buf: Vec::new(),
            padding_seen: 0,
            ws_after_padding: false,
            total_bytes: None,
            host_sha256: None,
            bytes_decoded: 0,
            raw_wire_bytes: 0,
            max_download_bytes,
            max_wire_bytes,
            hasher: verify_sha256.then(Sha256::new),
        }
    }

    pub(super) fn total_bytes(&self) -> Option<u64> {
        self.total_bytes
    }

    pub(super) fn bytes_decoded(&self) -> u64 {
        self.bytes_decoded
    }

    /// Feed a stdout chunk from one `Receive` poll, appending any newly decoded
    /// raw file bytes to `out`.
    pub(super) fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), WinrmError> {
        let added_wire = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.raw_wire_bytes = self.raw_wire_bytes.saturating_add(added_wire);
        if let (Some(limit), Some(wire_cap)) = (self.max_download_bytes, self.max_wire_bytes)
            && self.raw_wire_bytes > wire_cap
        {
            return Err(WinrmError::Transfer(TransferError::SizeLimit { limit }));
        }

        for &b in chunk {
            match self.mode {
                LineMode::Start => match b {
                    b'\r' | b'\n' | b' ' | b'\t' => {}
                    b':' => {
                        self.mode = LineMode::Control;
                        self.buf.clear();
                        self.buf.push(b);
                    }
                    b'=' => {
                        return Err(decode_err("unexpected base64 padding at start of line"));
                    }
                    other => {
                        self.mode = LineMode::Base64;
                        self.padding_seen = 0;
                        self.ws_after_padding = false;
                        self.buf.clear();
                        self.buf.push(other);
                    }
                },
                LineMode::Control => {
                    if b == b'\n' {
                        self.finish_control_line()?;
                    } else if b != b'\r' {
                        if self.buf.len() >= MAX_CONTROL_LINE_BYTES {
                            return Err(decode_err("control line exceeds maximum length"));
                        }
                        self.buf.push(b);
                    }
                }
                LineMode::Base64 => self.push_base64_byte(b, out)?,
            }
        }
        Ok(())
    }

    /// Handle one byte while inside `LineMode::Base64`, bounding `self.buf` to
    /// `<= STREAM_FLUSH_B64_LEN + 2` even against repeated `=` padding floods.
    fn push_base64_byte(&mut self, b: u8, out: &mut Vec<u8>) -> Result<(), WinrmError> {
        if b == b'\n' {
            self.flush_b64_line(out)?;
            self.mode = LineMode::Start;
            self.padding_seen = 0;
            self.ws_after_padding = false;
            return Ok(());
        }
        if matches!(b, b'\r' | b' ' | b'\t') {
            if self.padding_seen > 0 {
                self.ws_after_padding = true;
            }
            return Ok(());
        }
        if b == b'=' {
            if self.ws_after_padding || self.padding_seen >= 2 {
                return Err(decode_err("excessive or misplaced base64 padding"));
            }
            self.padding_seen = self.padding_seen.saturating_add(1);
            self.buf.push(b);
            if self.buf.len() > STREAM_FLUSH_B64_LEN.saturating_add(4) {
                return Err(decode_err("base64 line buffer exceeded limit"));
            }
            return Ok(());
        }
        if self.padding_seen > 0 {
            return Err(decode_err("unexpected character after base64 padding"));
        }
        self.buf.push(b);
        if self.buf.len() >= STREAM_FLUSH_B64_LEN {
            self.flush_b64_line(out)?;
        }
        Ok(())
    }

    /// Flush any trailing line at EOF (when the stream did not end with `\n`).
    pub(super) fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), WinrmError> {
        match self.mode {
            LineMode::Start => Ok(()),
            LineMode::Control => self.finish_control_line(),
            LineMode::Base64 => {
                self.flush_b64_line(out)?;
                self.mode = LineMode::Start;
                self.padding_seen = 0;
                self.ws_after_padding = false;
                Ok(())
            }
        }
    }

    /// Verify the accumulated SHA-256 digest against the host's `:SHA256:` line
    /// when SHA-256 verification was enabled.
    pub(super) fn verify_digest(&mut self) -> Result<(), WinrmError> {
        let Some(hasher) = self.hasher.take() else {
            return Ok(());
        };
        let actual = hex_lower(&hasher.finalize());
        let Some(expected) = self.host_sha256.clone() else {
            return Err(decode_err("host did not report SHA-256 digest"));
        };
        if actual != expected {
            return Err(WinrmError::Transfer(TransferError::ChecksumMismatch {
                expected,
                actual,
            }));
        }
        Ok(())
    }

    fn finish_control_line(&mut self) -> Result<(), WinrmError> {
        let line = std::str::from_utf8(&self.buf)
            .map_err(|_| decode_err("non-UTF-8 control line in download stream"))?;
        let trimmed = line.trim_ascii();
        if let Some(size_str) = trimmed.strip_prefix(SIZE_PREFIX) {
            if self.total_bytes.is_some() {
                return Err(decode_err("duplicate :SIZE: line in download stream"));
            }
            let size: u64 = size_str
                .parse()
                .map_err(|_| decode_err("invalid :SIZE: value in download stream"))?;
            if let Some(limit) = self.max_download_bytes
                && size > limit
            {
                return Err(WinrmError::Transfer(TransferError::SizeLimit { limit }));
            }
            self.total_bytes = Some(size);
        } else if let Some(hex_str) = trimmed.strip_prefix(SHA256_PREFIX) {
            if self.host_sha256.is_some() {
                return Err(decode_err("duplicate :SHA256: line in download stream"));
            }
            let digest = parse_sha256_hex(hex_str)
                .ok_or_else(|| decode_err("invalid :SHA256: digest in download stream"))?;
            self.host_sha256 = Some(digest);
        } else {
            return Err(decode_err("unknown control line in download stream"));
        }
        self.buf.clear();
        self.mode = LineMode::Start;
        Ok(())
    }

    fn flush_b64_line(&mut self, out: &mut Vec<u8>) -> Result<(), WinrmError> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let decoded = B64
            .decode(&self.buf)
            .map_err(|e| WinrmError::Transfer(TransferError::Decode(e.to_string())))?;
        self.buf.clear();

        let added = u64::try_from(decoded.len()).unwrap_or(u64::MAX);
        let next_total = self.bytes_decoded.saturating_add(added);
        if let Some(limit) = self.max_download_bytes
            && next_total > limit
        {
            return Err(WinrmError::Transfer(TransferError::SizeLimit { limit }));
        }
        self.bytes_decoded = next_total;
        if let Some(hasher) = self.hasher.as_mut() {
            hasher.update(&decoded);
        }
        out.extend_from_slice(&decoded);
        Ok(())
    }
}

fn decode_err(msg: &str) -> WinrmError {
    WinrmError::Transfer(TransferError::Decode(msg.into()))
}
