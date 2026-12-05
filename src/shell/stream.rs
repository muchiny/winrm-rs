// High-level ergonomic command output streaming (`CommandStream` and `StreamEvent`).
//
// Encapsulates WinRM `Receive` polling, `PollPacer` backoff on quick empty
// polls and `w:TimedOut` faults, incremental UTF-8 reassembly across chunk
// boundaries, continuous PowerShell CLIXML stderr decoding, optional byte
// budget, timeout/cancellation, and best-effort `signal_terminate` cleanup.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::Shell;
use crate::client::{PollPacer, timeout_secs};
use crate::error::{OutputKind, WinrmError};
use crate::soap::ReceiveOutput;
use crate::soap::clixml::ClixmlDecoder;

/// One incremental item yielded by [`CommandStream::next`].
///
/// # Security
///
/// `Stdout` and `Stderr` strings contain bytes produced by the remote host.
/// They are decoded to valid UTF-8, **not** sanitized for terminal display:
/// strip or replace control characters and bidirectional controls before
/// writing untrusted host output to a terminal (see `examples/streaming.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamEvent {
    /// Valid UTF-8 text received on stdout.
    ///
    /// Multi-byte UTF-8 sequences split across `Receive` polls are held until
    /// complete; genuinely invalid byte sequences are replaced with `U+FFFD`.
    Stdout(String),
    /// Valid UTF-8 text received on stderr, after continuous PowerShell
    /// CLIXML decoding.
    ///
    /// Multi-byte UTF-8 sequences and CLIXML records split across `Receive`
    /// polls are reassembled; genuinely invalid UTF-8 byte sequences are
    /// replaced with `U+FFFD`.
    Stderr(String),
    /// The command finished on the host.
    ///
    /// Holds `Some(code)` when the host reported an `<rsp:ExitCode>`, or
    /// `None` when the command reached `Done` without reporting one.
    Exited(Option<i32>),
}

/// Incremental UTF-8 decoder holding at most 3 trailing bytes of an incomplete
/// scalar value across chunks, replacing genuinely invalid byte sequences
/// with `U+FFFD`.
#[derive(Debug, Default)]
struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    /// Decode `chunk`, buffering any incomplete trailing 1–3 byte UTF-8
    /// sequence until more bytes arrive.
    fn push(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        let data: Cow<'_, [u8]> = if self.pending.is_empty() {
            Cow::Borrowed(chunk)
        } else {
            let mut buf = std::mem::take(&mut self.pending);
            buf.extend_from_slice(chunk);
            Cow::Owned(buf)
        };
        let mut rest: &[u8] = &data;
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if let Some(prefix) = rest.get(..valid_len)
                        && let Ok(valid) = std::str::from_utf8(prefix)
                    {
                        out.push_str(valid);
                    }
                    if let Some(bad_len) = err.error_len() {
                        out.push(char::REPLACEMENT_CHARACTER);
                        let next = valid_len.saturating_add(bad_len);
                        rest = rest.get(next..).unwrap_or_default();
                    } else {
                        if let Some(tail) = rest.get(valid_len..) {
                            self.pending.extend_from_slice(tail);
                        }
                        break;
                    }
                }
            }
        }
        out
    }

    /// Flush any incomplete trailing bytes at EOF as `U+FFFD`.
    fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let tail = std::mem::take(&mut self.pending);
        String::from_utf8_lossy(&tail).into_owned()
    }
}

/// High-level streaming handle for a running command inside a [`Shell`].
///
/// Created by [`Shell::stream_command`] or [`Shell::stream_powershell`]. Intended
/// for UTF-8 text command shells (`cmd` / PowerShell); for binary PSRP
/// framing use [`Shell::start_command_with_id`] and [`Shell::receive_next`].
/// Call [`next`](Self::next) in a loop to receive decoded [`StreamEvent`]
/// values as output arrives:
///
/// - `w:TimedOut` Receive faults (command silent for `operation_timeout_secs`)
///   are handled transparently as empty polls;
/// - quick polls that yield no visible [`StreamEvent`] (empty polls or
///   no-output CLIXML/progress chunks from a misbehaving server or proxy) are
///   paced with exponential backoff (50 ms to 1 s after two quick empty
///   polls);
/// - UTF-8 code points split across Receive chunks are reassembled cleanly;
/// - PowerShell CLIXML stderr documents split across polls are decoded
///   continuously;
/// - once all final stdout/stderr chunks have been yielded, a best-effort
///   `signal_terminate` is sent to release command state on the shell before
///   [`StreamEvent::Exited`] is returned.
///
/// Optionally chain [`with_timeout`](Self::with_timeout),
/// [`with_cancel`](Self::with_cancel), or
/// [`with_max_output_bytes`](Self::with_max_output_bytes) before polling. If
/// any of those limits triggers, `CommandStream` sends a best-effort
/// `signal_terminate` (bounded by `operation_timeout_secs`, at most 10 s) and
/// returns the corresponding error while leaving the [`Shell`] open.
///
/// Unlike buffered [`Shell::run_command`], `CommandStream` defaults to no
/// cumulative byte cap (`max_output_bytes = None`) because each chunk is
/// yielded without buffering the full output. Set
/// [`with_max_output_bytes`](Self::with_max_output_bytes) when you want a
/// total raw-byte budget.
///
/// `CommandStream` deliberately has no `Drop` implementation so Rust's
/// non-lexical lifetimes release the borrow on [`Shell`] as soon as the
/// stream is no longer used (letting `shell.close().await` compile cleanly
/// after a `while let Some(ev) = stream.next().await?` loop). If you stop
/// polling early (before [`StreamEvent::Exited`]) on a reused [`Shell`], call
/// [`terminate`](Self::terminate) to stop the remote process immediately.
#[must_use = "a command stream does nothing until polled with `next` or stopped with `terminate`"]
pub struct CommandStream<'a> {
    shell: &'a Shell<'a>,
    command_id: String,
    prefetched: VecDeque<ReceiveOutput>,
    pending_events: VecDeque<StreamEvent>,
    /// Set once `poll.done == true` is observed and final stdout/stderr chunks
    /// have been queued; `terminate_best_effort` runs and `Exited` is emitted
    /// only after `pending_events` drains.
    pending_exit: bool,
    stdout_utf8: Utf8StreamDecoder,
    stderr_utf8: Utf8StreamDecoder,
    stderr_clixml: ClixmlDecoder,
    pacer: PollPacer,
    exit_code: Option<i32>,
    received_bytes: usize,
    max_output_bytes: Option<usize>,
    deadline: Option<(Instant, u64)>,
    cancel: Option<CancellationToken>,
    finished: bool,
    terminated: bool,
}

impl std::fmt::Debug for CommandStream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandStream")
            .field("shell_id", &self.shell.shell_id())
            .field("command_id", &self.command_id)
            .field("finished", &self.finished)
            .field("terminated", &self.terminated)
            .field("received_bytes", &self.received_bytes)
            .field("max_output_bytes", &self.max_output_bytes)
            .finish_non_exhaustive()
    }
}

impl<'a> CommandStream<'a> {
    pub(super) fn new(
        shell: &'a Shell<'a>,
        command_id: String,
        early_polls: Vec<ReceiveOutput>,
    ) -> Self {
        Self {
            shell,
            command_id,
            prefetched: early_polls.into(),
            pending_events: VecDeque::new(),
            pending_exit: false,
            stdout_utf8: Utf8StreamDecoder::default(),
            stderr_utf8: Utf8StreamDecoder::default(),
            stderr_clixml: ClixmlDecoder::new(),
            pacer: PollPacer::default(),
            exit_code: None,
            received_bytes: 0,
            max_output_bytes: None,
            deadline: None,
            cancel: None,
            finished: false,
            terminated: false,
        }
    }

    /// The WinRM `CommandId` of the running command.
    #[must_use]
    pub fn command_id(&self) -> &str {
        &self.command_id
    }

    /// Bound the total lifetime of this stream from now.
    ///
    /// When `timeout` elapses while polling [`next`](Self::next), the remote
    /// command is sent a best-effort terminate signal (bounded by
    /// `operation_timeout_secs`, at most 10 s) and [`WinrmError::Timeout`] is
    /// returned with `timeout` rounded up to whole seconds (at least 1). A
    /// `timeout` too large to add to the current instant never elapses.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now()
            .checked_add(timeout)
            .map(|at| (at, timeout_secs(timeout)));
        self
    }

    /// Attach a cooperative [`CancellationToken`] to this stream.
    ///
    /// When `cancel` is triggered before or during [`next`](Self::next), the
    /// remote command is sent a best-effort terminate signal (bounded by
    /// `operation_timeout_secs`, at most 10 s) and [`WinrmError::Cancelled`]
    /// is returned.
    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Cap cumulative raw stdout + stderr bytes received on this stream.
    ///
    /// Defaults to `None` (unbounded streaming). When `Some(limit)` is set and
    /// raw received bytes exceed `limit`, the check fires before decoding the
    /// over-cap poll, the remote command is sent a best-effort terminate
    /// signal, and [`WinrmError::OutputLimit`] is returned.
    ///
    /// Note that each single HTTP Receive response is independently bounded at
    /// transport level by `4 * max(max_envelope_size, 512 KiB)`, and invalid
    /// UTF-8 bytes expand up to 3x into `U+FFFD` when decoded to `String`.
    pub fn with_max_output_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_output_bytes = limit;
        self
    }

    /// Send input bytes (`stdin`) to the running command.
    ///
    /// Set `end_of_stream` to `true` to close stdin (EOF). Because
    /// [`next`](Self::next) borrows `&mut self` while awaiting a `Receive`,
    /// callers that need to send stdin concurrently with a pending `next()`
    /// should clone [`command_id`](Self::command_id) and call
    /// [`Shell::send_input`] on the shared `&Shell`.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::send_input`].
    pub async fn send_input(&self, data: &[u8], end_of_stream: bool) -> Result<(), WinrmError> {
        self.shell
            .send_input(&self.command_id, data, end_of_stream)
            .await
    }

    /// Send a Ctrl+C signal to this command.
    ///
    /// To interrupt a command concurrently while [`next`](Self::next) is
    /// pending, clone [`command_id`](Self::command_id) and call
    /// [`Shell::signal_ctrl_c`] on `&Shell`, or attach
    /// [`with_cancel`](Self::with_cancel).
    ///
    /// # Errors
    ///
    /// Those of [`Shell::signal_ctrl_c`].
    pub async fn signal_ctrl_c(&self) -> Result<(), WinrmError> {
        self.shell.signal_ctrl_c(&self.command_id).await
    }

    /// Explicitly terminate the remote command and consume this stream.
    ///
    /// Use this when stopping early (before [`StreamEvent::Exited`]) on a
    /// reused [`Shell`] so the remote process is cleaned up immediately. If
    /// the stream has already finished and signalled termination, this is a
    /// no-op returning `Ok(())`.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request) from
    /// the terminate signal.
    pub async fn terminate(mut self) -> Result<(), WinrmError> {
        self.finished = true;
        if self.terminated {
            return Ok(());
        }
        let res = self.shell.signal_terminate(&self.command_id).await;
        self.terminated = true;
        res
    }

    /// Poll for the next [`StreamEvent`].
    ///
    /// Returns `Ok(Some(event))` until [`StreamEvent::Exited`] has been
    /// yielded, then `Ok(None)` on subsequent calls without sending further
    /// requests.
    ///
    /// # Cancel safety
    ///
    /// This method is **not** cancel safe: dropping the returned future while
    /// a WinRM `Receive` request is in flight can discard server-drained
    /// output bytes and tear down dedicated sealed NTLM/Kerberos connections.
    /// Prefer [`with_cancel`](Self::with_cancel) or
    /// [`with_timeout`](Self::with_timeout) instead of racing `next()` inside
    /// `tokio::select!`.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request)
    /// (excluding `w:TimedOut` Receive faults, which are retried transparently);
    /// [`WinrmError::Timeout`] if [`with_timeout`](Self::with_timeout) expires;
    /// [`WinrmError::Cancelled`] if [`with_cancel`](Self::with_cancel) fires;
    /// [`WinrmError::OutputLimit`] if
    /// [`with_max_output_bytes`](Self::with_max_output_bytes) is exceeded.
    pub async fn next(&mut self) -> Result<Option<StreamEvent>, WinrmError> {
        loop {
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(Some(event));
            }
            if self.pending_exit {
                self.terminate_on_stop().await;
                self.pending_exit = false;
                return Ok(Some(StreamEvent::Exited(self.exit_code)));
            }
            if self.finished {
                return Ok(None);
            }
            if let Some(reason) = self.ready_stop() {
                self.terminate_on_stop().await;
                return Err(reason);
            }

            let polled_at = Instant::now();
            let (poll, from_network) = match self.prefetched.pop_front() {
                Some(prefetched) => (prefetched, false),
                None => match self.receive_bounded().await {
                    Ok(output) => (output, true),
                    Err(ReceiveOutcome::Stop(reason)) => {
                        self.terminate_on_stop().await;
                        return Err(reason);
                    }
                    Err(ReceiveOutcome::Transport(err)) => return Err(err),
                },
            };

            self.received_bytes = self
                .received_bytes
                .saturating_add(poll.stdout.len())
                .saturating_add(poll.stderr.len());
            if let Some(cap) = self.max_output_bytes
                && self.received_bytes > cap
            {
                self.terminate_on_stop().await;
                return Err(WinrmError::OutputLimit {
                    kind: OutputKind::CommandOutput,
                    limit: cap,
                });
            }

            self.ingest_poll(&poll);
            let progressed = !self.pending_events.is_empty() || self.pending_exit;
            if progressed {
                if from_network {
                    let _ = self.pacer.delay_after(polled_at.elapsed(), true);
                }
                continue;
            }

            if from_network && let Some(delay) = self.pacer.delay_after(polled_at.elapsed(), false)
            {
                debug!(delay = ?delay, "pacing a quick empty stream poll");
                if let Some(reason) = self.sleep_bounded(delay).await {
                    self.terminate_on_stop().await;
                    return Err(reason);
                }
            }
        }
    }

    /// Decode one poll's stdout/stderr into `pending_events`, recording
    /// `pending_exit` when `poll.done` is `true` so final chunks are delivered
    /// immediately before `signal_terminate` and [`StreamEvent::Exited`].
    fn ingest_poll(&mut self, poll: &ReceiveOutput) {
        self.exit_code = poll.exit_code.or(self.exit_code);

        let mut stdout_text = self.stdout_utf8.push(&poll.stdout);
        let decoded_stderr = self.stderr_clixml.push(&poll.stderr);
        let mut stderr_text = self.stderr_utf8.push(&decoded_stderr);

        if poll.done {
            let tail_clixml = self.stderr_clixml.finish();
            if !tail_clixml.is_empty() {
                stderr_text.push_str(&self.stderr_utf8.push(&tail_clixml));
            }
            stdout_text.push_str(&self.stdout_utf8.finish());
            stderr_text.push_str(&self.stderr_utf8.finish());
            self.pending_exit = true;
        }

        if !stdout_text.is_empty() {
            self.pending_events
                .push_back(StreamEvent::Stdout(stdout_text));
        }
        if !stderr_text.is_empty() {
            self.pending_events
                .push_back(StreamEvent::Stderr(stderr_text));
        }
    }

    /// Synchronously check whether `cancel` or `deadline` has already fired.
    fn ready_stop(&self) -> Option<WinrmError> {
        if self
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Some(WinrmError::Cancelled);
        }
        if let Some((at, secs)) = self.deadline
            && Instant::now() >= at
        {
            return Some(WinrmError::Timeout(secs));
        }
        None
    }

    /// Wait until either `cancel` fires or `deadline` elapses; pends forever
    /// when neither is configured.
    async fn wait_stop(&self) -> WinrmError {
        if let Some(reason) = self.ready_stop() {
            return reason;
        }
        match (self.cancel.as_ref(), self.deadline) {
            (None, None) => std::future::pending().await,
            (Some(cancel), None) => {
                cancel.cancelled().await;
                WinrmError::Cancelled
            }
            (None, Some((at, secs))) => {
                tokio::time::sleep_until(at).await;
                WinrmError::Timeout(secs)
            }
            (Some(cancel), Some((at, secs))) => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => WinrmError::Cancelled,
                    () = tokio::time::sleep_until(at) => WinrmError::Timeout(secs),
                }
            }
        }
    }

    /// Perform one `receive_raw` raced against `wait_stop`.
    async fn receive_bounded(&self) -> Result<ReceiveOutput, ReceiveOutcome> {
        tokio::select! {
            biased;
            res = self.shell.receive_raw(&self.command_id) => res.map_err(ReceiveOutcome::Transport),
            reason = self.wait_stop() => Err(ReceiveOutcome::Stop(reason)),
        }
    }

    /// Sleep for `delay` unless `wait_stop` fires first.
    async fn sleep_bounded(&self, delay: Duration) -> Option<WinrmError> {
        tokio::select! {
            biased;
            reason = self.wait_stop() => Some(reason),
            () = tokio::time::sleep(delay) => None,
        }
    }

    /// Send a best-effort terminate signal (if not already sent) and mark the
    /// stream finished. Flags are updated only after the signal returns so an
    /// external drop mid-signal leaves [`Self::terminate`] able to retry.
    async fn terminate_on_stop(&mut self) {
        if !self.terminated {
            self.shell.terminate_best_effort(&self.command_id).await;
            self.terminated = true;
        }
        self.finished = true;
    }
}

/// Internal outcome of racing `receive_raw` against deadline/cancel.
enum ReceiveOutcome {
    Stop(WinrmError),
    Transport(WinrmError),
}

#[cfg(test)]
mod utf8_tests {
    use super::*;

    #[test]
    fn reassembles_multi_byte_utf8_across_arbitrary_splits() {
        let input = "héllo € 日本語 🚀!";
        for step in 1..=4 {
            let mut dec = Utf8StreamDecoder::default();
            let mut out = String::new();
            for chunk in input.as_bytes().chunks(step) {
                out.push_str(&dec.push(chunk));
            }
            out.push_str(&dec.finish());
            assert_eq!(out, input, "step={step}");
        }
    }

    #[test]
    fn replaces_invalid_bytes_and_flushes_truncated_tail() {
        let mut dec = Utf8StreamDecoder::default();
        assert_eq!(dec.push(b""), "");
        // Invalid byte 0xFF, valid "ok", then first byte of 'é' (0xC3).
        assert_eq!(dec.push(b"\xFFok\xC3"), "\u{FFFD}ok");
        // Completing byte of 'é' (0xA9), followed by truncated 2 bytes of '€'.
        assert_eq!(dec.push(b"\xA9\xE2\x82"), "é");
        // EOF flushes the incomplete '€' as one replacement character.
        assert_eq!(dec.finish(), "\u{FFFD}");
        assert_eq!(dec.finish(), "");
    }
}
