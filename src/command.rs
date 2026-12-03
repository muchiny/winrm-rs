// Command output and PowerShell encoding utilities.
//
// Extracted from client.rs for separation of concerns.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

/// Collected output from a completed remote command.
///
/// Returned by [`WinrmClient::run_command`](crate::WinrmClient::run_command) and
/// [`WinrmClient::run_powershell`](crate::WinrmClient::run_powershell).
/// Streams are raw bytes; use [`String::from_utf8_lossy`] for text conversion.
/// `stdout` and `stderr` are returned exactly as the command wrote them:
/// sanitise them before printing them to a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Standard output bytes accumulated from all Receive polls.
    pub stdout: Vec<u8>,
    /// Standard error bytes accumulated from all Receive polls.
    pub stderr: Vec<u8>,
    /// Process exit code, or `-1` if the server did not report one, or
    /// reported one that is not a 32-bit number.
    ///
    /// Windows keeps an exit code as an unsigned 32-bit number, and WinRM
    /// writes it so. It is given here as the `i32` with the same bits, as
    /// `std::process::ExitStatus::code` gives it on Windows: a process that
    /// ends on an access violation (`0xC0000005`) has the exit code
    /// `-1073741819`, and `exit_code.cast_unsigned()` is the number Windows
    /// shows. A process that exits with `0xFFFFFFFF` reads as `-1` too.
    pub exit_code: i32,
}

/// Windows PowerShell addressed by its full path.
///
/// WinRS runs the command line through `cmd.exe /C`, which expands
/// `%SystemRoot%`, so a `powershell.exe` placed in the working directory or
/// found through a `PATH` set by the caller does not decide which
/// interpreter runs. A `SystemRoot` entry in `WinrmConfig::env_vars` does:
/// it sets the directory this path starts from.
pub(crate) const POWERSHELL_EXE: &str =
    r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe";

/// Flags that keep profile scripts from running and turn a prompt into an
/// error instead of a wait.
pub(crate) const NON_INTERACTIVE_FLAGS: [&str; 2] = ["-NoProfile", "-NonInteractive"];

/// Command-line length budget for `cmd.exe /C` execution inside WinRS:
/// Windows `cmd.exe`'s 8,191-character maximum minus a 91-character margin for
/// the `cmd.exe /C ` wrapper and the separators WinRS adds.
pub(crate) const CMD_LINE_BUDGET: usize = 8100;

/// Conservative byte budget reserved for the SOAP XML wrapper of a WinRM
/// `Send` envelope around the base64-encoded `<rsp:Stream Name="stdin">`
/// payload (namespaces, WS-Addressing headers, `SessionId`, `SelectorSet`,
/// `CommandId`).
const SEND_ENVELOPE_OVERHEAD: usize = 4_096;

/// Upper bound on raw stdin bytes carried in a single SOAP `Send` request
/// (64 KiB) so streaming callers keep memory bounded and stay comfortably
/// below typical server `MaxEnvelopeSize` defaults.
const MAX_SEND_STDIN_BYTES: usize = 64 * 1024;

/// Minimum raw stdin bytes carried in a single SOAP `Send` request (1 KiB) so
/// even a very small configured `max_envelope_size` still makes progress.
const MIN_SEND_STDIN_BYTES: usize = 1_024;

/// Length of a command line built from `command` followed by a space and each
/// argument in `args`.
pub(crate) fn command_line_len(command: &str, args: &[&str]) -> usize {
    args.iter().fold(command.len(), |len, arg| {
        len.saturating_add(1).saturating_add(arg.len())
    })
}

/// Length of standard base64 text for `n` raw bytes.
pub(crate) fn base64_len(n: usize) -> usize {
    n.div_ceil(3).saturating_mul(4)
}

/// Whether running `script` via `POWERSHELL_EXE ... -EncodedCommand <b64>`
/// fits within [`CMD_LINE_BUDGET`].
///
/// Computes the UTF-16LE base64 length without allocating the encoded string,
/// returning `false` as soon as the budget is exceeded.
pub(crate) fn encoded_powershell_fits(script: &str, non_interactive: bool) -> bool {
    let [no_profile, non_interactive_flag] = NON_INTERACTIVE_FLAGS;
    let overhead = if non_interactive {
        command_line_len(
            POWERSHELL_EXE,
            &[no_profile, non_interactive_flag, "-EncodedCommand", ""],
        )
    } else {
        command_line_len(POWERSHELL_EXE, &["-EncodedCommand", ""])
    };
    let Some(avail_b64) = CMD_LINE_BUDGET.checked_sub(overhead) else {
        return false;
    };
    let max_utf16_bytes = (avail_b64 / 4).saturating_mul(3);
    let mut utf16_bytes = 0usize;
    for _unit in script.encode_utf16() {
        utf16_bytes = utf16_bytes.saturating_add(2);
        if utf16_bytes > max_utf16_bytes {
            return false;
        }
    }
    base64_len(utf16_bytes) <= avail_b64
}

/// Raw stdin byte capacity of one SOAP `Send` request for `max_envelope_size`
/// before applying per-use upper caps.
pub(crate) fn send_stdin_budget(max_envelope_size: u32) -> usize {
    let env = usize::try_from(max_envelope_size).unwrap_or(usize::MAX);
    let avail_b64 = env.saturating_sub(SEND_ENVELOPE_OVERHEAD);
    (avail_b64 / 4).saturating_mul(3).max(MIN_SEND_STDIN_BYTES)
}

/// Maximum raw stdin bytes sent in one SOAP `Send` request when streaming a
/// PowerShell script over stdin.
pub(crate) fn send_stdin_chunk_size(max_envelope_size: u32) -> usize {
    send_stdin_budget(max_envelope_size).min(MAX_SEND_STDIN_BYTES)
}

/// Split `s` at the largest UTF-8 character boundary `<= max_bytes`, advancing
/// by at least one scalar value when `s` is non-empty so chunking always
/// terminates.
pub(crate) fn split_utf8_chunk(s: &str, max_bytes: usize) -> (&str, &str) {
    if s.len() <= max_bytes {
        return (s, "");
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    if end == 0 {
        end = s.chars().next().map_or(0, char::len_utf8);
    }
    s.split_at(end)
}

/// The five characters PowerShell accepts as a single quote.
pub(crate) const PS_SINGLE_QUOTES: [char; 5] =
    ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];

/// Escape a value for embedding in a PowerShell single-quoted (verbatim)
/// string literal whose delimiters are ASCII `'` (U+0027) written by this
/// crate.
///
/// PowerShell opens and closes a verbatim string on any of the five
/// [`PS_SINGLE_QUOTES`] (`single-quote-character`, Windows PowerShell
/// Language Specification 3.0, section 2.3.5.2). Inside one, two adjacent
/// quote characters read as one literal quote: the second (`verbatim-string-part`).
/// No other character is special there. Each of the five is therefore
/// doubled with itself, as `CodeGeneration.EscapeSingleQuotedStringContent`
/// does. Every run of quotes then comes out as equal adjacent pairs, so
/// none can end the literal, and keeping one character of each pair gives
/// the input back. Doubling with a different quote would also close no
/// literal, but it would change the value.
///
/// The output is valid only between the crate's own U+0027 delimiters.
pub(crate) fn escape_ps_single_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        out.push(c);
        if PS_SINGLE_QUOTES.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Quote a value as one PowerShell single-quoted (verbatim) string literal.
///
/// The result is a single literal for any input: every one of the five
/// characters PowerShell reads as a single quote is doubled, and no other
/// character is special inside a verbatim string, so `$`, backticks and
/// double quotes stay literal. NUL and control characters are kept as they
/// are; the cmdlet receiving the value decides whether it accepts them. Use it to put an untrusted value into a
/// script passed to [`WinrmClient::run_powershell`](crate::WinrmClient::run_powershell):
/// the script travels through `-EncodedCommand`, which carries it unchanged.
///
/// The result is valid only inside a PowerShell script. Never put it on a
/// `cmd.exe` command line: `cmd.exe` does not read `'` as a quote.
///
/// ```
/// let script = format!(
///     "Get-Item -LiteralPath {}",
///     winrm_rs::quote_powershell_string("C:\\Users\\o'brien")
/// );
/// assert_eq!(script, "Get-Item -LiteralPath 'C:\\Users\\o''brien'");
/// ```
#[must_use]
pub fn quote_powershell_string(value: &str) -> String {
    format!("'{}'", escape_ps_single_quoted(value))
}

/// Encode a PowerShell script as UTF-16LE base64 for use with `-EncodedCommand`.
///
/// This is the encoding format expected by `powershell.exe -EncodedCommand`.
/// The input is converted to UTF-16LE and then base64-encoded, which avoids
/// shell quoting and character escaping issues.
#[must_use]
pub fn encode_powershell_command(script: &str) -> String {
    let mut utf16 = Vec::with_capacity(script.len().saturating_mul(2));
    for c in script.encode_utf16() {
        utf16.extend_from_slice(&c.to_le_bytes());
    }
    B64.encode(&utf16)
}

#[cfg(test)]
mod tests;
