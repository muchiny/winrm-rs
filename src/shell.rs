// Reusable WinRM shell session.
//
// Wraps a shell ID and provides methods to run commands, send input,
// and signal Ctrl+C within a persistent shell.

#![warn(clippy::arithmetic_side_effects)]

mod stream;

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tracing::debug;

pub use self::stream::{CommandStream, StreamEvent};
use crate::client::{PollOutcome, WinrmClient, cancelled, deadline_stop, empty_poll_on_timeout};
use crate::command::CommandOutput;
use crate::error::WinrmError;
use crate::soap::clixml::ClixmlDecoder;
use crate::soap::{self, ReceiveOutput};

/// Total deadline of `Shell::run_command`: twice `operation_timeout_secs`,
/// saturating at `u64::MAX` so that no value of the setting can overflow.
pub(crate) fn run_command_deadline_secs(operation_timeout_secs: u64) -> u64 {
    operation_timeout_secs.saturating_mul(2)
}

/// What a shell runs, fixed when the shell is opened: it picks the SOAP
/// requests that differ between a `cmd` shell and a PowerShell (PSRP) shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShellKind {
    /// A `cmd` shell (also any shell that is not under the PowerShell
    /// `ResourceURI`).
    Cmd,
    /// A shell under the PowerShell `ResourceURI` (PSRP).
    Psrp,
}

impl ShellKind {
    /// `Psrp` when `uri`, compared in ASCII lowercase, has the path segment
    /// `/powershell` followed by `/` or by the end of the string; `Cmd`
    /// otherwise (so `.../powershellish/x` is `Cmd`).
    pub(crate) fn from_resource_uri(uri: &str) -> Self {
        const SEGMENT: &str = "/powershell";
        let lower = uri.to_ascii_lowercase();
        let is_psrp = lower.match_indices(SEGMENT).any(|(start, matched)| {
            let after = lower.as_bytes().get(start.saturating_add(matched.len()));
            matches!(after, None | Some(b'/'))
        });
        if is_psrp { Self::Psrp } else { Self::Cmd }
    }
}

/// Default deadline stop for [`Shell::run_command`] and
/// [`Shell::run_command_with_cancel`]: resolves to
/// `WinrmError::Timeout(deadline_secs)` once `deadline_secs` has elapsed, or
/// pends forever if adding `deadline_secs` overflows `Instant`.
fn shell_default_deadline(deadline_secs: u64) -> impl Future<Output = WinrmError> {
    let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(deadline_secs));
    async move {
        match deadline {
            Some(at) if tokio::time::Instant::now() >= at => {}
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
        WinrmError::Timeout(deadline_secs)
    }
}

/// A reusable WinRM shell session.
///
/// Created via [`WinrmClient::open_shell`]. The shell persists across
/// multiple command executions, avoiding the overhead of creating and
/// deleting a shell per command.
///
/// Dropping a `Shell` without calling [`close`](Self::close) does not
/// delete it: a warning is logged and the server keeps the shell until its
/// idle timeout ([`WinrmConfig::idle_timeout_secs`](crate::WinrmConfig::idle_timeout_secs),
/// or the server's default). Call [`close`](Self::close) when done.
#[must_use = "a shell stays open on the server until `close` is called"]
pub struct Shell<'a> {
    client: &'a WinrmClient,
    host: String,
    #[expect(
        clippy::struct_field_names,
        reason = "the protocol's own name (`ShellId`), and the name of the accessor"
    )]
    shell_id: String,
    closed: bool,
    /// Resource URI used for all subsequent SOAP operations on this shell.
    /// Defaults to `RESOURCE_URI_CMD` for standard command shells;
    /// PSRP shells use `RESOURCE_URI_PSRP`.
    resource_uri: String,
    /// Whether this is a `cmd` or a PSRP shell, recorded when it was opened.
    kind: ShellKind,
    stderr_decoders: Mutex<StderrDecoders>,
}

impl std::fmt::Debug for Shell<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shell")
            .field("host", &crate::transport::redact_userinfo(&self.host))
            .field("shell_id", &self.shell_id)
            .field("resource_uri", &self.resource_uri)
            .field("kind", &self.kind)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl<'a> Shell<'a> {
    pub(crate) fn new(client: &'a WinrmClient, host: String, shell_id: String) -> Self {
        Self {
            client,
            host,
            shell_id,
            closed: false,
            resource_uri: crate::soap::namespaces::RESOURCE_URI_CMD.to_string(),
            kind: ShellKind::Cmd,
            stderr_decoders: Mutex::default(),
        }
    }

    pub(crate) fn new_with_resource_uri(
        client: &'a WinrmClient,
        host: String,
        shell_id: String,
        resource_uri: String,
        kind: ShellKind,
    ) -> Self {
        Self {
            client,
            host,
            shell_id,
            closed: false,
            resource_uri,
            kind,
            stderr_decoders: Mutex::default(),
        }
    }

    /// The host this shell talks to.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The resource URI this shell was created with.
    #[must_use]
    pub fn resource_uri(&self) -> &str {
        &self.resource_uri
    }

    /// Whether this shell lives under the PowerShell `ResourceURI` (PSRP).
    fn is_psrp(&self) -> bool {
        self.kind == ShellKind::Psrp
    }

    /// Execute a command in this shell.
    ///
    /// Runs the command and polls its output until it is done, for at most
    /// `2 * operation_timeout_secs`. When that deadline passes, or the output
    /// exceeds `max_output_bytes`, the command is told to terminate and the
    /// error is returned ([`WinrmError::Timeout`] with
    /// `2 * operation_timeout_secs`, or [`WinrmError::OutputLimit`]); the shell
    /// stays open. The terminate request is best effort, bounded by
    /// `operation_timeout_secs` capped at 10 s, so the call can take that
    /// much longer than the deadline. Use
    /// [`run_command_with_timeout`](Self::run_command_with_timeout) for an
    /// explicit deadline, or [`stream_command`](Self::stream_command) /
    /// [`start_command`](Self::start_command) to stream output incrementally.
    /// If polling itself fails (network error, or a hook refusing Receive), no
    /// terminate signal is sent and the command keeps running until the shell
    /// is closed.
    ///
    /// See [`WinrmClient::run_command`](crate::WinrmClient::run_command) (Arguments) for
    /// how `args` reach the host.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request),
    /// from the Execute or a Receive; [`WinrmError::Timeout`] when the
    /// deadline passes; [`WinrmError::OutputLimit`] when the output exceeds
    /// `max_output_bytes`. An exit code other than zero is not an error: it
    /// is in the [`CommandOutput`].
    pub async fn run_command(
        &self,
        command: &str,
        args: &[&str],
    ) -> Result<CommandOutput, WinrmError> {
        let deadline_secs = run_command_deadline_secs(self.client.config().operation_timeout_secs);
        self.run_command_until(command, args, None, shell_default_deadline(deadline_secs))
            .await
    }

    /// Execute a command in this shell with an explicit total time limit.
    ///
    /// Like [`run_command`](Self::run_command), but replaces the default
    /// `2 * operation_timeout_secs` deadline with `timeout`. When `timeout`
    /// passes after the command has started, a best-effort terminate signal
    /// (bounded by `operation_timeout_secs`, at most 10 s) is sent and
    /// [`WinrmError::Timeout`] is returned with `timeout` rounded up to whole
    /// seconds (at least 1); the shell stays open. A `Duration::ZERO` timeout
    /// returns immediately without sending anything.
    ///
    /// See [`WinrmClient::run_command`](crate::WinrmClient::run_command) (Arguments) for
    /// how `args` reach the host.
    ///
    /// # Errors
    ///
    /// Those of [`run_command`](Self::run_command), with
    /// [`WinrmError::Timeout`] when `timeout` passes first.
    pub async fn run_command_with_timeout(
        &self,
        command: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CommandOutput, WinrmError> {
        self.run_command_until(command, args, None, deadline_stop(timeout))
            .await
    }

    /// Shared execution lifecycle for `Shell::run_command*` and
    /// `Shell::run_powershell*`.
    async fn run_command_until(
        &self,
        command: &str,
        args: &[&str],
        stdin_script: Option<&str>,
        stop: impl Future<Output = WinrmError>,
    ) -> Result<CommandOutput, WinrmError> {
        let mut stop = pin!(stop);
        if let Poll::Ready(reason) =
            std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await
        {
            return Err(reason);
        }

        crate::client::validate_command_args(command, args)?;
        if let Some(script) = stdin_script {
            self.client.validate_stdin_powershell_codepage(script)?;
        }

        // Start the command while honouring `stop`; if `stop` fires after
        // Execute was already polled, wait bounded for its CommandId so the
        // started command can still be terminated on this reusable shell.
        let command_id = self
            .execute_command_bounded(command, args, stop.as_mut())
            .await?;

        let polled = {
            let run = async {
                let early_polls = match stdin_script {
                    Some(script) => match self
                        .client
                        .send_script_stdin(
                            &self.host,
                            &self.shell_id,
                            &command_id,
                            &self.resource_uri,
                            script,
                        )
                        .await
                    {
                        Ok(polls) => polls,
                        Err(e) => return Err(ShellRunError::Stdin(e)),
                    },
                    None => Vec::new(),
                };
                self.client
                    .poll_command_output(
                        &self.host,
                        &self.shell_id,
                        &command_id,
                        &self.resource_uri,
                        early_polls,
                    )
                    .await
                    .map_err(ShellRunError::Receive)
            };
            tokio::select! {
                biased;
                result = run => Ok(result),
                reason = &mut stop => Err(reason),
            }
        };

        // The terminate runs outside `stop`, so a deadline or cancellation
        // that fires as the command finishes cannot discard its output.
        match polled {
            Ok(Ok(PollOutcome::Done(output))) => {
                self.terminate_best_effort(&command_id).await;
                Ok(output)
            }
            Ok(Ok(PollOutcome::OverCap(cap))) => {
                self.terminate_best_effort(&command_id).await;
                Err(WinrmError::OutputLimit {
                    kind: crate::error::OutputKind::CommandOutput,
                    limit: cap,
                })
            }
            Ok(Err(ShellRunError::Stdin(e))) => {
                // A stdin-streamed `powershell.exe -Command -` left without
                // `End="true"` stays blocked on stdin until terminated.
                self.terminate_best_effort(&command_id).await;
                Err(e)
            }
            // A failed Receive says nothing about the command: no signal.
            Ok(Err(ShellRunError::Receive(e))) => Err(e),
            Err(reason) => {
                self.terminate_best_effort(&command_id).await;
                Err(reason)
            }
        }
    }

    /// Execute `command` while honouring `stop`; if `stop` fires after the
    /// Execute future has been polled, drain it within `cleanup_budget()` and
    /// terminate any started command so reusable shells do not leak processes.
    async fn execute_command_bounded(
        &self,
        command: &str,
        args: &[&str],
        mut stop: std::pin::Pin<&mut impl Future<Output = WinrmError>>,
    ) -> Result<String, WinrmError> {
        let mut execute = pin!(self.client.execute_command_with_uri(
            &self.host,
            &self.shell_id,
            command,
            args,
            &self.resource_uri,
        ));
        let mut execute_polled = false;
        let outcome = {
            let mut execute_fut = std::future::poll_fn(|cx| {
                execute_polled = true;
                execute.as_mut().poll(cx)
            });
            tokio::select! {
                biased;
                reason = &mut stop => Err(reason),
                started = &mut execute_fut => Ok(started),
            }
        };
        match outcome {
            Ok(Ok(cid)) => {
                debug!(command_id = ?cid, "shell command started");
                Ok(cid)
            }
            Ok(Err(e)) => Err(e),
            Err(reason) => {
                if execute_polled
                    && let Ok(cid) =
                        crate::client::bounded(self.client.cleanup_budget(), &mut execute).await
                {
                    self.terminate_best_effort(&cid).await;
                }
                Err(reason)
            }
        }
    }

    /// Send a terminate signal to `command_id` under this shell's `ResourceURI`.
    pub(super) async fn signal_terminate(&self, command_id: &str) -> Result<(), WinrmError> {
        self.client
            .signal_terminate_with_uri(&self.host, &self.shell_id, command_id, &self.resource_uri)
            .await
    }

    /// Best effort: tell `command_id` to terminate, bounded by the client's
    /// clean-up budget; a failure is logged at debug and ignored, so it never
    /// replaces the result of the call.
    pub(super) async fn terminate_best_effort(&self, command_id: &str) {
        crate::client::bounded(
            self.client.cleanup_budget(),
            self.signal_terminate(command_id),
        )
        .await
        .inspect_err(|e| debug!(error = %e, "failed to terminate command (best-effort)"))
        .ok();
    }

    /// Execute a command with cancellation support.
    ///
    /// Like [`run_command`](Self::run_command) (keeping its default
    /// `2 * operation_timeout_secs` deadline), but can be cancelled via a
    /// [`CancellationToken`](crate::CancellationToken). A token that is
    /// already cancelled returns [`WinrmError::Cancelled`] at once without
    /// sending anything. When cancelled after the command has started, a
    /// best-effort terminate signal (bounded by `operation_timeout_secs`, at
    /// most 10 s) is sent and [`WinrmError::Cancelled`] is returned while the
    /// shell stays open.
    ///
    /// See [`WinrmClient::run_command`](crate::WinrmClient::run_command) (Arguments) for
    /// how `args` reach the host.
    ///
    /// # Errors
    ///
    /// Those of [`run_command`](Self::run_command), and
    /// [`WinrmError::Cancelled`] when `cancel` is cancelled first.
    pub async fn run_command_with_cancel(
        &self,
        command: &str,
        args: &[&str],
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<CommandOutput, WinrmError> {
        // Honour a pre-cancelled token deterministically: nothing is sent.
        if cancel.is_cancelled() {
            return Err(WinrmError::Cancelled);
        }
        let deadline_secs = run_command_deadline_secs(self.client.config().operation_timeout_secs);
        let stop = async move {
            tokio::select! {
                biased;
                reason = cancelled(cancel) => reason,
                reason = shell_default_deadline(deadline_secs) => reason,
            }
        };
        self.run_command_until(command, args, None, stop).await
    }

    /// Shared PowerShell dispatch for `Self::run_powershell*`.
    async fn run_powershell_until(
        &self,
        script: &str,
        stop: impl Future<Output = WinrmError>,
    ) -> Result<CommandOutput, WinrmError> {
        if crate::command::encoded_powershell_fits(script, self.client.non_interactive_powershell())
        {
            let encoded = crate::command::encode_powershell_command(script);
            self.run_command_until(
                crate::command::POWERSHELL_EXE,
                &self.client.powershell_args(&encoded),
                None,
                stop,
            )
            .await
        } else {
            let args = self.client.powershell_stdin_args();
            self.run_command_until(crate::command::POWERSHELL_EXE, &args, Some(script), stop)
                .await
        }
    }

    /// Execute a PowerShell script in this shell.
    ///
    /// Short scripts are encoded as UTF-16LE base64 and executed via
    /// `powershell.exe -EncodedCommand`; scripts whose encoded command line
    /// would exceed 8,100 characters automatically switch to
    /// `powershell.exe -Command -` with UTF-8 streamed over stdin (see
    /// `# Large scripts` below).
    ///
    /// PowerShell starts by its full path,
    /// `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, so a
    /// `powershell.exe` in the working directory or on the `PATH` does not
    /// decide which interpreter runs. The 32-bit Windows PowerShell is not
    /// used; a caller who needs it runs
    /// `%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`
    /// through [`run_command`](Self::run_command).
    ///
    /// Short scripts travel in the `-EncodedCommand` argument of
    /// `powershell.exe`: hosts that audit process command lines (event 4688,
    /// Sysmon event 1) or log script blocks (event 4104) record their text
    /// (and event 4104 logs stdin-streamed script blocks too). Do not embed
    /// secrets in scripts sent to such hosts.
    ///
    /// PowerShell starts with `-NoProfile -NonInteractive` (the default since
    /// 2.0): the host's profile scripts do not run and a prompt fails at once.
    /// A client built with
    /// [`non_interactive_powershell(false)`](crate::WinrmClientBuilder::non_interactive_powershell)
    /// runs the profile scripts first, and a prompt waits for input until the
    /// call is bounded or cancelled.
    /// [`upload_file`](crate::WinrmClient::upload_file) and
    /// [`download_file`](crate::WinrmClient::download_file) always use the
    /// flags.
    ///
    /// # Large scripts
    ///
    /// Scripts whose full `powershell.exe ... -EncodedCommand <b64>` command
    /// line fits within Windows `cmd.exe`'s safe command-line budget (8,100
    /// characters, roughly 3,000 ASCII characters of script) run via
    /// `-EncodedCommand`. Larger scripts automatically switch to
    /// `powershell.exe ... -Command -` and stream the UTF-8 script over stdin
    /// (chunked to fit [`WinrmConfig::max_envelope_size`](crate::WinrmConfig::max_envelope_size)),
    /// relying on the shell's `WINRS_CODEPAGE` (default `65001` = UTF-8). Exit
    /// code, stdout, and CLIXML stderr decoding work identically on both paths.
    ///
    /// # Errors
    ///
    /// Those of [`run_command`](Self::run_command). A script that fails is
    /// not an error of the call: PowerShell reports it on stderr and in the
    /// exit code of the [`CommandOutput`].
    pub async fn run_powershell(&self, script: &str) -> Result<CommandOutput, WinrmError> {
        let deadline_secs = run_command_deadline_secs(self.client.config().operation_timeout_secs);
        self.run_powershell_until(script, shell_default_deadline(deadline_secs))
            .await
    }

    /// Execute a PowerShell script in this shell with an explicit total time
    /// limit.
    ///
    /// Like [`run_powershell`](Self::run_powershell), including automatic
    /// stdin streaming for scripts that exceed the `cmd.exe` command-line
    /// budget, but replaces the default `2 * operation_timeout_secs` deadline
    /// with `timeout`. On expiry after the script has started, a best-effort
    /// terminate signal (bounded by `operation_timeout_secs`, at most 10 s) is
    /// sent and [`WinrmError::Timeout`] is returned with `timeout` rounded up
    /// to whole seconds (at least 1); the shell stays open.
    ///
    /// # Errors
    ///
    /// Those of [`run_powershell`](Self::run_powershell), with
    /// [`WinrmError::Timeout`] when `timeout` passes first.
    pub async fn run_powershell_with_timeout(
        &self,
        script: &str,
        timeout: Duration,
    ) -> Result<CommandOutput, WinrmError> {
        self.run_powershell_until(script, deadline_stop(timeout))
            .await
    }

    /// Execute a PowerShell script with cancellation support.
    ///
    /// Like [`run_powershell`](Self::run_powershell) (keeping its default
    /// `2 * operation_timeout_secs` deadline and automatic stdin streaming for
    /// scripts that exceed the `cmd.exe` command-line budget), but can be
    /// cancelled via a [`CancellationToken`](crate::CancellationToken). A token
    /// that is already cancelled returns [`WinrmError::Cancelled`] at once
    /// without sending anything. When cancelled after the script has started,
    /// a best-effort terminate signal (bounded by `operation_timeout_secs`, at
    /// most 10 s) is sent and [`WinrmError::Cancelled`] is returned while the
    /// shell stays open. It starts PowerShell by the same full path as
    /// [`run_powershell`](Self::run_powershell) (never the 32-bit one).
    ///
    /// # Errors
    ///
    /// Those of [`run_powershell`](Self::run_powershell), and
    /// [`WinrmError::Cancelled`] when `cancel` is cancelled first.
    pub async fn run_powershell_with_cancel(
        &self,
        script: &str,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<CommandOutput, WinrmError> {
        if cancel.is_cancelled() {
            return Err(WinrmError::Cancelled);
        }
        let deadline_secs = run_command_deadline_secs(self.client.config().operation_timeout_secs);
        let stop = async move {
            tokio::select! {
                biased;
                reason = cancelled(cancel) => reason,
                reason = shell_default_deadline(deadline_secs) => reason,
            }
        };
        self.run_powershell_until(script, stop).await
    }

    /// Start a command and return a high-level [`CommandStream`] yielding
    /// incremental [`StreamEvent`] items.
    ///
    /// Prefer this over manual [`start_command`](Self::start_command) +
    /// [`receive_next`](Self::receive_next) loops for UTF-8 text streams:
    /// [`CommandStream`] handles poll pacing (`PollPacer`), `w:TimedOut` empty
    /// polls, multi-byte UTF-8 reassembly across chunks, continuous PowerShell
    /// CLIXML stderr decoding, optional timeout/cancellation/byte budgets, and
    /// best-effort `signal_terminate` cleanup on completion or stop.
    ///
    /// See [`WinrmClient::run_command`](crate::WinrmClient::run_command) (Arguments) for
    /// how `args` reach the host.
    ///
    /// # Errors
    ///
    /// Those of [`start_command`](Self::start_command).
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use winrm_rs::{Shell, StreamEvent, WinrmError};
    /// # async fn example(shell: &Shell<'_>) -> Result<(), WinrmError> {
    /// let mut stream = shell.stream_command("ping", &["-n", "4", "127.0.0.1"]).await?;
    /// while let Some(event) = stream.next().await? {
    ///     match event {
    ///         StreamEvent::Stdout(text) => print!("{text}"),
    ///         StreamEvent::Stderr(text) => eprint!("{text}"),
    ///         StreamEvent::Exited(code) => println!("exit: {code:?}"),
    ///         _ => {}
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn stream_command(
        &self,
        command: &str,
        args: &[&str],
    ) -> Result<CommandStream<'_>, WinrmError> {
        let command_id = self.start_command(command, args).await?;
        Ok(CommandStream::new(self, command_id, Vec::new()))
    }

    /// Start a PowerShell script and return a high-level [`CommandStream`]
    /// yielding incremental [`StreamEvent`] items.
    ///
    /// Uses the same full-path PowerShell launch, `-NoProfile -NonInteractive`
    /// setting, and automatic `-Command -` stdin streaming (> 8,100-character
    /// command lines) as [`run_powershell`](Self::run_powershell). For large
    /// scripts, the UTF-8 script body is streamed over stdin inside
    /// `stream_powershell().await` before returning the [`CommandStream`]; if
    /// sending stdin fails, the started remote process is terminated best
    /// effort before returning the error.
    ///
    /// # Errors
    ///
    /// Those of [`start_command`](Self::start_command) and (for large scripts
    /// streamed over stdin) [`send_input`](Self::send_input), plus
    /// [`WinrmError::Config`] when streaming a large non-ASCII script under a
    /// non-UTF-8 [`WinrmConfig::codepage`](crate::WinrmConfig::codepage).
    pub async fn stream_powershell(&self, script: &str) -> Result<CommandStream<'_>, WinrmError> {
        if crate::command::encoded_powershell_fits(script, self.client.non_interactive_powershell())
        {
            let encoded = crate::command::encode_powershell_command(script);
            self.stream_command(
                crate::command::POWERSHELL_EXE,
                &self.client.powershell_args(&encoded),
            )
            .await
        } else {
            self.client.validate_stdin_powershell_codepage(script)?;
            let args = self.client.powershell_stdin_args();
            let command_id = self
                .start_command(crate::command::POWERSHELL_EXE, &args)
                .await?;
            match self
                .client
                .send_script_stdin(
                    &self.host,
                    &self.shell_id,
                    &command_id,
                    &self.resource_uri,
                    script,
                )
                .await
            {
                Ok(early_polls) => Ok(CommandStream::new(self, command_id, early_polls)),
                Err(err) => {
                    self.terminate_best_effort(&command_id).await;
                    Err(err)
                }
            }
        }
    }

    /// Send input data (stdin) to a running command.
    ///
    /// The `command_id` identifies which command receives the input.
    /// Set `end_of_stream` to `true` to signal EOF on stdin.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request):
    /// among them the fault of a server that no longer knows the command.
    pub async fn send_input(
        &self,
        command_id: &str,
        data: &[u8],
        end_of_stream: bool,
    ) -> Result<(), WinrmError> {
        // send_input doesn't have a _with_uri variant yet — the resource URI
        // in the header doesn't affect the Send action on most servers, but
        // let's be correct and use the shell's URI anyway by calling the
        // low-level builder directly.
        let endpoint = self.client.endpoint(&self.host);
        let target = soap::SoapEndpoint::with_session(&endpoint, self.client.session_id());
        let config = self.client.config();
        let envelope = if self.is_psrp() && (command_id.is_empty() || command_id == self.shell_id) {
            // PSRP without a command: no CommandId on the stream.
            soap::send_psrp_request(
                target,
                &self.shell_id,
                data,
                config.operation_timeout_secs,
                config.max_envelope_size,
                &self.resource_uri,
            )
        } else {
            return self
                .client
                .send_input_with_uri(
                    &self.host,
                    &self.shell_id,
                    command_id,
                    data,
                    end_of_stream,
                    &self.resource_uri,
                )
                .await;
        };
        self.client.send_soap_raw(&self.host, envelope).await?;
        Ok(())
    }

    /// Send Ctrl+C signal to a running command.
    ///
    /// Requests graceful interruption of the command identified by `command_id`.
    ///
    /// On a PSRP shell (one opened under the PowerShell `ResourceURI`) this is
    /// the PSRP stop signal of MS-PSRP 3.1.5.3.9, addressed to that
    /// `ResourceURI`: the server then stops the pipeline and reports
    /// `PipelineState` `Stopped`. The plain `cmd` signal used to be sent
    /// there, which the server answers with a fault because no such shell
    /// exists under `cmd`.
    ///
    /// Like every request, it goes through the client's [`before_send`](crate::WinrmClientBuilder::before_send) hook: a refusal fails with [`WinrmError::Cancelled`](crate::WinrmError::Cancelled) and the command keeps running.
    /// A [`before_send_with`](crate::WinrmClientBuilder::before_send_with) hook
    /// can let it through by its kind, [`RequestKind::Signal`](crate::RequestKind::Signal).
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request):
    /// among them the fault of a server that no longer knows the command.
    pub async fn signal_ctrl_c(&self, command_id: &str) -> Result<(), WinrmError> {
        let endpoint = self.client.endpoint(&self.host);
        let target = soap::SoapEndpoint::with_session(&endpoint, self.client.session_id());
        let config = self.client.config();
        let envelope = if self.is_psrp() {
            soap::signal_psrp_ctrl_c_request(
                target,
                &self.shell_id,
                command_id,
                &self.resource_uri,
                config.operation_timeout_secs,
                config.max_envelope_size,
            )
        } else {
            soap::signal_ctrl_c_request_with_uri(
                target,
                &self.shell_id,
                command_id,
                &self.resource_uri,
                config.operation_timeout_secs,
                config.max_envelope_size,
            )
        };
        self.client.send_soap_cleanup(&self.host, envelope).await?;
        Ok(())
    }

    /// Like [`start_command`](Self::start_command) but lets the caller
    /// specify the `CommandId` that the server should assign to the
    /// command. Used by PSRP where the pipeline UUID must match the
    /// `CommandId`.
    ///
    /// See [`WinrmClient::run_command`](crate::WinrmClient::run_command) (Arguments) for
    /// how `args` reach the host.
    ///
    /// # Errors
    ///
    /// Those of [`start_command`](Self::start_command).
    pub async fn start_command_with_id(
        &self,
        command: &str,
        args: &[&str],
        command_id: &str,
    ) -> Result<String, WinrmError> {
        crate::client::validate_command_args(command, args)?;
        soap::validate_xml_1_0_text("command_id", command_id)?;
        let endpoint = self.client.endpoint(&self.host);
        let target = soap::SoapEndpoint::with_session(&endpoint, self.client.session_id());
        let config = self.client.config();
        let envelope = soap::execute_command_with_id_request(
            target,
            &self.shell_id,
            command,
            args,
            command_id,
            config.operation_timeout_secs,
            config.max_envelope_size,
            &self.resource_uri,
        );
        let response = self.client.send_soap_raw(&self.host, envelope).await?;
        let returned_id = soap::parse_command_id(&response).map_err(WinrmError::Soap)?;
        debug!(command_id = ?returned_id, "shell command started with specified ID");
        Ok(returned_id)
    }

    /// Start a command and return the command ID for manual polling.
    ///
    /// Use with [`receive_next`](Self::receive_next) and
    /// [`signal_ctrl_c`](Self::signal_ctrl_c) for fine-grained control over
    /// long-running commands.
    ///
    /// See [`WinrmClient::run_command`](crate::WinrmClient::run_command) (Arguments) for
    /// how `args` reach the host.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request), and
    /// [`SoapError::MissingElement`](crate::SoapError::MissingElement) for
    /// an answer without a `CommandId`.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example(shell: &winrm_rs::Shell<'_>) -> Result<(), winrm_rs::WinrmError> {
    /// let cmd_id = shell.start_command("ping", &["-t", "10.0.0.1"]).await?;
    /// loop {
    ///     let chunk = shell.receive_next(&cmd_id).await?;
    ///     print!("{}", String::from_utf8_lossy(&chunk.stdout));
    ///     if chunk.done { break; }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn start_command(&self, command: &str, args: &[&str]) -> Result<String, WinrmError> {
        crate::client::validate_command_args(command, args)?;
        let endpoint = self.client.endpoint(&self.host);
        let target = soap::SoapEndpoint::with_session(&endpoint, self.client.session_id());
        let config = self.client.config();
        let envelope = soap::execute_command_request_with_uri(
            target,
            &self.shell_id,
            command,
            args,
            config.operation_timeout_secs,
            config.max_envelope_size,
            &self.resource_uri,
        );
        let response = self.client.send_soap_raw(&self.host, envelope).await?;
        let command_id = soap::parse_command_id(&response).map_err(WinrmError::Soap)?;
        debug!(command_id = ?command_id, "shell command started (streaming)");
        Ok(command_id)
    }

    /// Poll for the next output chunk from a running command.
    ///
    /// Returns a single [`ReceiveOutput`] representing one poll cycle.
    /// Callers should accumulate stdout/stderr and stop when
    /// [`done`](ReceiveOutput::done) is `true`.
    ///
    /// PowerShell CLIXML on stderr is decoded across polls, as a
    /// [`StderrDecoder`](crate::StderrDecoder) kept per command would: each
    /// error, warning, verbose or debug record comes out on the poll that
    /// delivers its last byte, even though `powershell.exe` only closes its
    /// `<Objs>` document when it exits. Only a record split across Receive
    /// responses is held back until its end arrives, and a `#< CLIXML` line
    /// that raw stderr follows is held until an `<Objs` document takes it or
    /// until the `done` poll (the text after it comes out at once), so a poll
    /// may return an empty `stderr` while bytes are buffered; anything left
    /// comes out on the `done` poll. Note that `powershell.exe` buffers its own stderr:
    /// measured on Server 2025, it sends stderr in blocks of a few KiB and
    /// the rest at exit, so a few small errors still reach the client only
    /// when the command ends. Decoders of commands never polled to `done` are
    /// dropped, least recently polled first, when a 33rd would be tracked. A
    /// decoder buffers at most one record of 16 MiB, so a `Shell` holds at most
    /// 32 x 16 MiB of undecoded stderr in the worst case.
    ///
    /// A `TimedOut` fault (the command stayed silent for
    /// `operation_timeout_secs`) is not an error: it is returned as an empty,
    /// not-done poll, and the caller should poll again.
    ///
    /// This sends one Receive and never waits. In a loop, the caller sets the
    /// pace: a server that answers at once with nothing makes such a loop
    /// spin, so back off after a few empty polls in a row, as
    /// [`run_command`](Self::run_command) does (50 ms after the third poll
    /// that brought nothing in under 250 ms, doubling up to 1 s).
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request),
    /// the `TimedOut` fault excepted (above), and
    /// [`SoapError::ParseError`](crate::SoapError::ParseError) for a stream
    /// that is not valid base64.
    pub async fn receive_next(&self, command_id: &str) -> Result<ReceiveOutput, WinrmError> {
        let mut output = self.receive_raw(command_id).await?;

        output.stderr = self
            .stderr_decoders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .decode(command_id, &output.stderr, output.done);
        Ok(output)
    }

    /// Poll one raw output chunk for `command_id` (no CLIXML decoding),
    /// handling PSRP shells and turning `w:TimedOut` faults into empty polls.
    pub(super) async fn receive_raw(&self, command_id: &str) -> Result<ReceiveOutput, WinrmError> {
        let endpoint = self.client.endpoint(&self.host);
        let target = soap::SoapEndpoint::with_session(&endpoint, self.client.session_id());
        let config = self.client.config();
        let envelope = if self.is_psrp() {
            // PSRP: stdout only, optional CommandId.
            let cid = if command_id.is_empty() || command_id == self.shell_id {
                None
            } else {
                Some(command_id)
            };
            soap::receive_psrp_request(
                target,
                &self.shell_id,
                cid,
                config.operation_timeout_secs,
                config.max_envelope_size,
                &self.resource_uri,
            )
        } else {
            soap::receive_output_request_with_uri(
                target,
                &self.shell_id,
                command_id,
                config.operation_timeout_secs,
                config.max_envelope_size,
                &self.resource_uri,
            )
        };
        let polled = async {
            let response = self.client.send_soap_raw(&self.host, envelope).await?;
            soap::parse_receive_output_raw(&response).map_err(WinrmError::Soap)
        }
        .await;
        empty_poll_on_timeout(polled)
    }

    /// Get the shell ID.
    #[must_use]
    pub fn shell_id(&self) -> &str {
        &self.shell_id
    }

    /// Explicitly close the shell, releasing server-side resources.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request).
    /// The shell value is consumed either way: after an error, a shell the
    /// server still has stays there until its idle timeout.
    pub async fn close(mut self) -> Result<(), WinrmError> {
        self.closed = true;
        self.client
            .delete_shell_with_resource_uri(&self.host, &self.shell_id, &self.resource_uri)
            .await
    }

    /// Disconnect from the shell while leaving it alive on the server.
    ///
    /// Returns the `shell_id` so the caller can later reconnect via
    /// [`WinrmClient::reconnect_shell`]. The local `Shell` value is
    /// consumed; calling [`close`](Self::close) on a disconnected shell
    /// is unnecessary because the server-side resources are still
    /// owned by the runspace.
    ///
    /// With [`AuthMethod::CredSsp`](crate::AuthMethod::CredSsp), a
    /// disconnected shell keeps running on the server with your delegated
    /// credentials; prefer [`close`](Self::close) unless you will reconnect.
    ///
    /// If the Disconnect fails, a refusal by the client's `before_send` hook
    /// included, the shell is deleted instead (that Delete goes through the
    /// hook too) and the Disconnect's error is returned: the runspace is gone.
    /// A Disconnect whose answer is not one (a body that is not XML, behind
    /// a success status) has failed in that sense, whatever the server did.
    /// A hook that refuses [`RequestKind::Disconnect`](crate::RequestKind::Disconnect)
    /// but lets [`RequestKind::Delete`](crate::RequestKind::Delete) through
    /// therefore deletes the shell.
    ///
    /// # Errors
    ///
    /// The [errors of a request](crate::WinrmClient#errors-of-a-request),
    /// for the Disconnect request. After such an error the shell is deleted
    /// (above); a failure of that Delete is logged, not returned.
    pub async fn disconnect(mut self) -> Result<String, WinrmError> {
        self.closed = true;
        let endpoint = self.client.endpoint(&self.host);
        let target = soap::SoapEndpoint::with_session(&endpoint, self.client.session_id());
        let config = self.client.config();
        let envelope = soap::disconnect_shell_request_with_uri(
            target,
            &self.shell_id,
            config.operation_timeout_secs,
            config.max_envelope_size,
            &self.resource_uri,
        );
        if let Err(e) = self.client.send_soap_raw(&self.host, envelope).await {
            // `disconnect` consumes the shell, so returning here would drop
            // the only handle to a shell that is still running — and `Drop`
            // cannot delete it, being sync. The WinRS PowerShell plugin on
            // Server 2012 R2 rejects Disconnect outright, so every attempt
            // leaked a shell against `MaxShellsPerUser` until Create started
            // failing with `InternalError`. Tear it down, then surface the
            // original error.
            if let Err(delete_err) = crate::client::bounded(
                self.client.cleanup_budget(),
                self.client.delete_shell_with_resource_uri(
                    &self.host,
                    &self.shell_id,
                    &self.resource_uri,
                ),
            )
            .await
            {
                tracing::debug!(
                    shell_id = ?self.shell_id,
                    error = %delete_err,
                    "shell delete after failed disconnect also failed"
                );
            }
            return Err(e);
        }
        Ok(std::mem::take(&mut self.shell_id))
    }
}

/// Distinguishes stdin delivery failure (where a started `powershell.exe -Command -`
/// would stay blocked on stdin unless terminated) from Receive errors.
enum ShellRunError {
    Stdin(WinrmError),
    Receive(WinrmError),
}

/// Commands tracked at once by [`StderrDecoders`]. WinRM caps a shell at 25
/// concurrent processes (`MaxProcessesPerShell`), so past this the least
/// recently polled entry belongs to a command the caller stopped polling.
const MAX_STREAMED_COMMANDS: usize = 32;

/// stderr decoders of the commands polled through [`Shell::receive_next`],
/// keyed by command ID, so a CLIXML record split across polls is
/// reassembled.
#[derive(Default)]
struct StderrDecoders {
    /// Command ID to (sequence number of its last poll, decoder).
    by_command: HashMap<String, (u64, ClixmlDecoder)>,
    next_seq: u64,
}

impl StderrDecoders {
    /// Decode one poll's stderr for `command_id`; `done` releases whatever
    /// the command's decoder still buffers and forgets it.
    fn decode(&mut self, command_id: &str, chunk: &[u8], done: bool) -> Vec<u8> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if let Some((last_poll, decoder)) = self.by_command.get_mut(command_id) {
            *last_poll = seq;
            let mut out = decoder.push(chunk);
            if done {
                out.extend(decoder.finish());
                self.by_command.remove(command_id);
            }
            return out;
        }
        if chunk.is_empty() {
            // Nothing buffered and nothing to buffer: no entry needed.
            return Vec::new();
        }
        let mut decoder = ClixmlDecoder::new();
        let mut out = decoder.push(chunk);
        if done {
            out.extend(decoder.finish());
            return out;
        }
        if self.by_command.len() >= MAX_STREAMED_COMMANDS {
            self.evict_least_recently_polled();
        }
        self.by_command
            .insert(command_id.to_string(), (seq, decoder));
        out
    }

    fn evict_least_recently_polled(&mut self) {
        let stale = self
            .by_command
            .iter()
            .min_by_key(|(_, (last_poll, _))| *last_poll)
            .map(|(id, _)| id.clone());
        if let Some(id) = stale {
            debug!(command_id = ?id, "dropping stderr decoder of a command never polled to Done");
            self.by_command.remove(&id);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_command.len()
    }
}

impl Drop for Shell<'_> {
    fn drop(&mut self) {
        if !self.closed {
            tracing::warn!(
                shell_id = ?self.shell_id,
                "shell dropped without close -- resources may leak on server"
            );
        }
    }
}

#[cfg(test)]
mod stderr_decoder_tests {
    use super::*;

    #[test]
    fn decoder_is_kept_across_polls_and_dropped_when_done() {
        let mut decoders = StderrDecoders::default();
        assert!(
            decoders
                .decode("c1", b"#< CLIXML\r\n<Objs><S S=\"Error\">a", false)
                .is_empty()
        );
        assert_eq!(decoders.len(), 1);
        assert_eq!(decoders.decode("c1", b"</S></Objs>", true), b"a");
        assert_eq!(decoders.len(), 0);
    }

    #[test]
    fn in_flight_command_survives_many_abandoned_ones() {
        // The in-flight command started first but keeps being polled; the
        // abandoned ones are polled once each. Least-recently-used eviction
        // must drop those, not the oldest-inserted in-flight decoder.
        let mut decoders = StderrDecoders::default();
        assert!(
            decoders
                .decode("live", b"#< CLIXML\r\n<Objs><S S=\"Error\">kept", false)
                .is_empty()
        );
        for i in 0..MAX_STREAMED_COMMANDS * 2 {
            decoders.decode(&format!("gone{i}"), b"#< CLIXML\r\n<Objs>", false);
            assert!(decoders.decode("live", b"", false).is_empty());
        }
        assert_eq!(decoders.len(), MAX_STREAMED_COMMANDS);
        assert_eq!(
            decoders.decode("live", b" text</S></Objs>", true),
            b"kept text"
        );
    }

    #[test]
    fn empty_poll_of_an_unknown_command_tracks_nothing() {
        let mut decoders = StderrDecoders::default();
        assert!(decoders.decode("quiet", b"", false).is_empty());
        assert_eq!(decoders.len(), 0);
        // A one-shot done poll decodes without taking a slot either.
        assert_eq!(
            decoders.decode(
                "once",
                b"#< CLIXML\r\n<Objs><S S=\"Error\">x</S></Objs>",
                true
            ),
            b"x"
        );
        assert_eq!(decoders.len(), 0);
    }

    #[test]
    fn abandoned_commands_are_evicted_least_recently_polled_first() {
        let mut decoders = StderrDecoders::default();
        for i in 0..MAX_STREAMED_COMMANDS + 10 {
            decoders.decode(&format!("c{i}"), b"#< CLIXML\r\n<Objs>", false);
        }
        assert_eq!(decoders.len(), MAX_STREAMED_COMMANDS);
        // The 10 least recently polled (c0..c9) were evicted: with no decoder
        // left, their next poll is plain text, not a decoded record.
        let rest: &[u8] = b"<S S=\"Error\">z</S></Objs>";
        for i in 0..10 {
            assert_eq!(
                decoders.decode(&format!("c{i}"), rest, true),
                rest,
                "c{i} should have been evicted"
            );
        }
        // c10, the oldest survivor, and the newest are still tracked and
        // decode normally.
        for i in [10, MAX_STREAMED_COMMANDS + 9] {
            assert_eq!(
                decoders.decode(&format!("c{i}"), rest, true),
                b"z",
                "c{i} should still be tracked"
            );
        }
    }
}

#[cfg(test)]
mod tests;
