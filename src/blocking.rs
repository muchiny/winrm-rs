//! Synchronous wrapper around the async [`WinrmClient`], [`Shell`], and
//! [`CommandStream`] APIs.
//!
//! Enabled by the `blocking` Cargo feature. A single global Tokio runtime with
//! one dedicated background worker thread (`"winrm-blocking"`) is created on
//! demand inside a [`OnceLock`] and reused across calls so idle connection
//! pools, keepalive eviction, and timers continue to make progress between
//! synchronous requests. Suitable for command-line tools or synchronous code
//! where driving an async runtime manually is inconvenient.
//!
//! # Calling from async code
//!
//! Every method in this module that performs I/O checks
//! `tokio::runtime::Handle::try_current()` and returns
//! `Err(WinrmError::Internal(_))` if invoked from inside an active Tokio
//! runtime (including `tokio::task::spawn_blocking`, which enters the calling
//! runtime's context). Inside async code, use [`WinrmClient`], [`Shell`], and
//! [`CommandStream`] directly, or run blocking calls on a dedicated
//! [`std::thread::spawn`] thread.
//!
//! # Example
//! ```no_run
//! use winrm_rs::blocking::BlockingClient;
//! use winrm_rs::{WinrmConfig, WinrmCredentials};
//!
//! # fn main() -> Result<(), winrm_rs::WinrmError> {
//! let client = BlockingClient::new(
//!     WinrmConfig::default(),
//!     WinrmCredentials::new("administrator", "password", ""),
//! )?;
//! let output = client.run_powershell("win-server", "hostname")?;
//! println!("{}", String::from_utf8_lossy(&output.stdout));
//! # Ok(())
//! # }
//! ```

use std::future::Future;
use std::iter::FusedIterator;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

use crate::client::WinrmClient;
use crate::command::CommandOutput;
use crate::config::{WinrmConfig, WinrmCredentials};
use crate::error::WinrmError;
use crate::shell::{CommandStream, Shell, StreamEvent};
use crate::soap::ReceiveOutput;
use crate::transfer::{TransferOptions, TransferProgress};

/// Cap on Tokio's blocking thread pool for the shared blocking runtime (used
/// for filesystem I/O and Kerberos KDC calls).
const BLOCKING_MAX_THREADS: usize = 32;

fn runtime() -> Result<&'static Runtime, WinrmError> {
    static RT: OnceLock<Runtime> = OnceLock::new();
    if let Some(rt) = RT.get() {
        return Ok(rt);
    }
    // Only a built runtime is cached. A failed build (threads or file
    // descriptors exhausted) is returned, and the next call tries again.
    // A single-worker multi-thread runtime keeps hyper's connection pool,
    // keepalive eviction, and timers alive between blocking calls.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(BLOCKING_MAX_THREADS)
        .thread_name("winrm-blocking")
        .enable_all()
        .build()
        .map_err(|e| {
            WinrmError::Internal(format!("failed to build the blocking Tokio runtime: {e}"))
        })?;
    // Two first calls may race: the runtime that loses is dropped unused.
    let _ = RT.set(rt);
    RT.get()
        .ok_or_else(|| WinrmError::Internal("the blocking Tokio runtime was not stored".into()))
}

fn run_on_runtime<R>(fut: impl Future<Output = Result<R, WinrmError>>) -> Result<R, WinrmError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(WinrmError::Internal(
            "winrm_rs::blocking cannot be called from inside an active Tokio runtime (including \
             tokio::task::spawn_blocking); use the async WinrmClient API directly or run on a \
             dedicated std::thread"
                .into(),
        ));
    }
    runtime()?.block_on(fut)
}

/// Synchronous wrapper around [`WinrmClient`].
///
/// Construct directly with [`BlockingClient::new`], via
/// [`WinrmClientBuilder::build_blocking`](crate::WinrmClientBuilder::build_blocking),
/// or by wrapping a freshly constructed async client with
/// [`BlockingClient::from_async`].
///
/// I/O methods return `Err(WinrmError::Internal(_))` if called from inside an
/// active Tokio runtime (see module documentation).
#[derive(Debug)]
pub struct BlockingClient {
    client: WinrmClient,
}

impl From<WinrmClient> for BlockingClient {
    fn from(client: WinrmClient) -> Self {
        Self::from_async(client)
    }
}

impl From<BlockingClient> for WinrmClient {
    fn from(blocking: BlockingClient) -> Self {
        blocking.into_async()
    }
}

impl BlockingClient {
    /// Create a new [`BlockingClient`] from the given configuration and
    /// credentials.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::new`].
    pub fn new(config: WinrmConfig, credentials: WinrmCredentials) -> Result<Self, WinrmError> {
        Ok(Self {
            client: WinrmClient::new(config, credentials)?,
        })
    }

    /// Wrap an existing [`WinrmClient`] (for example, one built with
    /// [`WinrmClient::builder`]).
    ///
    /// Prefer [`WinrmClientBuilder::build_blocking`](crate::WinrmClientBuilder::build_blocking)
    /// when constructing from a builder. Wrap only a freshly constructed client
    /// that has not performed I/O on another Tokio runtime: pooled sockets and
    /// background HTTP tasks are bound to the runtime that opened them.
    #[must_use]
    pub fn from_async(client: WinrmClient) -> Self {
        Self { client }
    }

    /// Unwrap the inner async [`WinrmClient`].
    ///
    /// Avoid performing I/O on the returned client from a different Tokio
    /// runtime after using this `BlockingClient`: pooled connections stay bound
    /// to the runtime that created them.
    #[must_use]
    pub fn into_async(self) -> WinrmClient {
        self.client
    }

    /// Borrow the inner async [`WinrmClient`] (for inspecting configuration,
    /// etc.).
    ///
    /// Do not drive I/O futures on the borrowed client from an external Tokio
    /// runtime while also calling blocking methods on the same client.
    #[must_use]
    pub fn as_async(&self) -> &WinrmClient {
        &self.client
    }

    // --- High-level command execution ---

    /// Run a command on `host`, collecting all output.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_command`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_command(
        &self,
        host: &str,
        command: &str,
        args: &[&str],
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.client.run_command(host, command, args))
    }

    /// Run a command on `host` with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_command_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_command_with_timeout(
        &self,
        host: &str,
        command: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(
            self.client
                .run_command_with_timeout(host, command, args, timeout),
        )
    }

    /// Run a command on `host` with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_command_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_command_with_cancel(
        &self,
        host: &str,
        command: &str,
        args: &[&str],
        cancel: CancellationToken,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(
            self.client
                .run_command_with_cancel(host, command, args, cancel),
        )
    }

    /// Run a PowerShell script on `host`, collecting all output.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_powershell`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_powershell(&self, host: &str, script: &str) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.client.run_powershell(host, script))
    }

    /// Run a PowerShell script on `host` with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_powershell_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_powershell_with_timeout(
        &self,
        host: &str,
        script: &str,
        timeout: Duration,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(
            self.client
                .run_powershell_with_timeout(host, script, timeout),
        )
    }

    /// Run a PowerShell script on `host` with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_powershell_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_powershell_with_cancel(
        &self,
        host: &str,
        script: &str,
        cancel: CancellationToken,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.client.run_powershell_with_cancel(host, script, cancel))
    }

    // --- WQL ---

    /// Run a WQL query against `host`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_wql`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_wql(
        &self,
        host: &str,
        query: &str,
        namespace: Option<&str>,
    ) -> Result<String, WinrmError> {
        run_on_runtime(self.client.run_wql(host, query, namespace))
    }

    /// Run a WQL query against `host` with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_wql_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_wql_with_timeout(
        &self,
        host: &str,
        query: &str,
        namespace: Option<&str>,
        timeout: Duration,
    ) -> Result<String, WinrmError> {
        run_on_runtime(
            self.client
                .run_wql_with_timeout(host, query, namespace, timeout),
        )
    }

    /// Run a WQL query against `host` with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::run_wql_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_wql_with_cancel(
        &self,
        host: &str,
        query: &str,
        namespace: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<String, WinrmError> {
        run_on_runtime(
            self.client
                .run_wql_with_cancel(host, query, namespace, cancel),
        )
    }

    // --- File transfers ---

    /// Upload a local file to `host`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::upload_file`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn upload_file(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(self.client.upload_file(host, local_path, remote_path))
    }

    /// Upload a local file to `host` with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::upload_file_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn upload_file_with_timeout(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        timeout: Duration,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(
            self.client
                .upload_file_with_timeout(host, local_path, remote_path, timeout),
        )
    }

    /// Upload a local file to `host` with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::upload_file_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn upload_file_with_cancel(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        cancel: CancellationToken,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(
            self.client
                .upload_file_with_cancel(host, local_path, remote_path, cancel),
        )
    }

    /// Upload a local file while reporting progress through `on_progress`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::upload_file_with_progress`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn upload_file_with_progress(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        on_progress: impl FnMut(TransferProgress) + Send,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(self.client.upload_file_with_progress(
            host,
            local_path,
            remote_path,
            on_progress,
        ))
    }

    /// Upload a local file with composable [`TransferOptions`].
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::upload_file_with_options`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn upload_file_with_options(
        &self,
        host: &str,
        local_path: &Path,
        remote_path: &str,
        options: TransferOptions<'_>,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(
            self.client
                .upload_file_with_options(host, local_path, remote_path, options),
        )
    }

    /// Download a remote file from `host`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::download_file`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn download_file(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(self.client.download_file(host, remote_path, local_path))
    }

    /// Download a remote file from `host` with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::download_file_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn download_file_with_timeout(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        timeout: Duration,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(self.client.download_file_with_timeout(
            host,
            remote_path,
            local_path,
            timeout,
        ))
    }

    /// Download a remote file from `host` with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::download_file_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn download_file_with_cancel(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        cancel: CancellationToken,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(
            self.client
                .download_file_with_cancel(host, remote_path, local_path, cancel),
        )
    }

    /// Download a remote file while reporting progress through `on_progress`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::download_file_with_progress`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn download_file_with_progress(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        on_progress: impl FnMut(TransferProgress) + Send,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(self.client.download_file_with_progress(
            host,
            remote_path,
            local_path,
            on_progress,
        ))
    }

    /// Download a remote file with composable [`TransferOptions`].
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::download_file_with_options`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn download_file_with_options(
        &self,
        host: &str,
        remote_path: &str,
        local_path: &Path,
        options: TransferOptions<'_>,
    ) -> Result<u64, WinrmError> {
        run_on_runtime(self.client.download_file_with_options(
            host,
            remote_path,
            local_path,
            options,
        ))
    }

    // --- Reusable shells ---

    /// Open a reusable synchronous shell session on `host`.
    ///
    /// Call [`BlockingShell::close`] when finished to delete the shell on the
    /// server cleanly.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::open_shell`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn open_shell(&self, host: &str) -> Result<BlockingShell<'_>, WinrmError> {
        let shell = run_on_runtime(self.client.open_shell(host))?;
        Ok(BlockingShell { shell })
    }

    /// Open a PSRP shell on `host` under `resource_uri`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::open_psrp_shell`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn open_psrp_shell(
        &self,
        host: &str,
        creation_xml_b64: &str,
        resource_uri: &str,
    ) -> Result<BlockingShell<'_>, WinrmError> {
        let shell = run_on_runtime(self.client.open_psrp_shell(
            host,
            creation_xml_b64,
            resource_uri,
        ))?;
        Ok(BlockingShell { shell })
    }

    /// Reconnect to a previously-disconnected shell on `host`.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::reconnect_shell`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn reconnect_shell(
        &self,
        host: &str,
        shell_id: &str,
        resource_uri: &str,
    ) -> Result<BlockingShell<'_>, WinrmError> {
        let shell = run_on_runtime(self.client.reconnect_shell(host, shell_id, resource_uri))?;
        Ok(BlockingShell { shell })
    }

    // --- Low-level shell lifecycle ---

    /// Create a new remote shell and return its shell ID.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::create_shell`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn create_shell(&self, host: &str) -> Result<String, WinrmError> {
        run_on_runtime(self.client.create_shell(host))
    }

    /// Execute a command in an existing remote shell and return its command ID.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::execute_command`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn execute_command(
        &self,
        host: &str,
        shell_id: &str,
        command: &str,
        args: &[&str],
    ) -> Result<String, WinrmError> {
        run_on_runtime(self.client.execute_command(host, shell_id, command, args))
    }

    /// Poll for command output (decoding CLIXML stderr per response).
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::receive_output`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn receive_output(
        &self,
        host: &str,
        shell_id: &str,
        command_id: &str,
    ) -> Result<ReceiveOutput, WinrmError> {
        run_on_runtime(self.client.receive_output(host, shell_id, command_id))
    }

    /// Poll for command output with raw undecoded stderr.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::receive_output_raw`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn receive_output_raw(
        &self,
        host: &str,
        shell_id: &str,
        command_id: &str,
    ) -> Result<ReceiveOutput, WinrmError> {
        run_on_runtime(self.client.receive_output_raw(host, shell_id, command_id))
    }

    /// Send a terminate signal to a running command.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::signal_terminate`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn signal_terminate(
        &self,
        host: &str,
        shell_id: &str,
        command_id: &str,
    ) -> Result<(), WinrmError> {
        run_on_runtime(self.client.signal_terminate(host, shell_id, command_id))
    }

    /// Delete (close) a remote shell.
    ///
    /// # Errors
    ///
    /// Those of [`WinrmClient::delete_shell`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn delete_shell(&self, host: &str, shell_id: &str) -> Result<(), WinrmError> {
        run_on_runtime(self.client.delete_shell(host, shell_id))
    }
}

/// Synchronous wrapper around a persistent [`Shell`].
///
/// Keeps the remote shell alive across multiple commands.
///
/// # Cleanup
///
/// Dropping a `BlockingShell` does **not** perform network I/O to close the
/// remote shell (it only logs a warning via [`Shell`]'s `Drop`, leaving the
/// remote shell open on Windows until its idle timeout expires). Call
/// [`close`](Self::close) or [`disconnect`](Self::disconnect) explicitly when
/// finished.
#[must_use = "a blocking shell stays open on the server until close() or disconnect() is called"]
#[derive(Debug)]
pub struct BlockingShell<'a> {
    shell: Shell<'a>,
}

impl BlockingShell<'_> {
    /// The remote shell identifier.
    #[must_use]
    pub fn shell_id(&self) -> &str {
        self.shell.shell_id()
    }

    /// The WS-Management `ResourceURI` this shell was created under.
    #[must_use]
    pub fn resource_uri(&self) -> &str {
        self.shell.resource_uri()
    }

    /// Run a command in this shell and collect all output.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::run_command`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_command(&self, command: &str, args: &[&str]) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.shell.run_command(command, args))
    }

    /// Run a command in this shell with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::run_command_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_command_with_timeout(
        &self,
        command: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.shell.run_command_with_timeout(command, args, timeout))
    }

    /// Run a command in this shell with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::run_command_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_command_with_cancel(
        &self,
        command: &str,
        args: &[&str],
        cancel: CancellationToken,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.shell.run_command_with_cancel(command, args, cancel))
    }

    /// Run a PowerShell script in this shell and collect all output.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::run_powershell`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_powershell(&self, script: &str) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.shell.run_powershell(script))
    }

    /// Run a PowerShell script in this shell with a total time limit.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::run_powershell_with_timeout`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_powershell_with_timeout(
        &self,
        script: &str,
        timeout: Duration,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.shell.run_powershell_with_timeout(script, timeout))
    }

    /// Run a PowerShell script in this shell with cooperative cancellation.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::run_powershell_with_cancel`], plus
    /// [`WinrmError::Internal`] if the blocking Tokio runtime cannot be
    /// initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn run_powershell_with_cancel(
        &self,
        script: &str,
        cancel: CancellationToken,
    ) -> Result<CommandOutput, WinrmError> {
        run_on_runtime(self.shell.run_powershell_with_cancel(script, cancel))
    }

    /// Start a command in this shell and return a synchronous
    /// [`BlockingCommandStream`] (which also implements [`Iterator`]).
    ///
    /// # Errors
    ///
    /// Those of [`Shell::stream_command`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn stream_command(
        &self,
        command: &str,
        args: &[&str],
    ) -> Result<BlockingCommandStream<'_>, WinrmError> {
        let stream = run_on_runtime(self.shell.stream_command(command, args))?;
        Ok(BlockingCommandStream {
            stream,
            terminated: false,
        })
    }

    /// Start a PowerShell script in this shell and return a synchronous
    /// [`BlockingCommandStream`] (which also implements [`Iterator`]).
    ///
    /// # Errors
    ///
    /// Those of [`Shell::stream_powershell`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn stream_powershell(&self, script: &str) -> Result<BlockingCommandStream<'_>, WinrmError> {
        let stream = run_on_runtime(self.shell.stream_powershell(script))?;
        Ok(BlockingCommandStream {
            stream,
            terminated: false,
        })
    }

    /// Send stdin data to a running command in this shell.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::send_input`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn send_input(
        &self,
        command_id: &str,
        data: &[u8],
        end_of_stream: bool,
    ) -> Result<(), WinrmError> {
        run_on_runtime(self.shell.send_input(command_id, data, end_of_stream))
    }

    /// Send a Ctrl+C signal to a running command in this shell.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::signal_ctrl_c`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn signal_ctrl_c(&self, command_id: &str) -> Result<(), WinrmError> {
        run_on_runtime(self.shell.signal_ctrl_c(command_id))
    }

    /// Start a command in this shell and return its command ID.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::start_command`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn start_command(&self, command: &str, args: &[&str]) -> Result<String, WinrmError> {
        run_on_runtime(self.shell.start_command(command, args))
    }

    /// Start a command with a caller-supplied command ID.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::start_command_with_id`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn start_command_with_id(
        &self,
        command: &str,
        args: &[&str],
        command_id: &str,
    ) -> Result<String, WinrmError> {
        run_on_runtime(self.shell.start_command_with_id(command, args, command_id))
    }

    /// Poll for the next raw chunk of output from a started command.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::receive_next`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn receive_next(&self, command_id: &str) -> Result<ReceiveOutput, WinrmError> {
        run_on_runtime(self.shell.receive_next(command_id))
    }

    /// Close (delete) the remote shell cleanly.
    ///
    /// # Errors
    ///
    /// Those of [`Shell::close`], plus [`WinrmError::Internal`] if the blocking
    /// Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn close(self) -> Result<(), WinrmError> {
        run_on_runtime(self.shell.close())
    }

    /// Disconnect from the remote shell without deleting it, returning the
    /// shell ID for later reconnection via [`BlockingClient::reconnect_shell`].
    ///
    /// # Errors
    ///
    /// Those of [`Shell::disconnect`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn disconnect(self) -> Result<String, WinrmError> {
        run_on_runtime(self.shell.disconnect())
    }
}

/// Synchronous wrapper around [`CommandStream`].
///
/// Pulls [`StreamEvent`] items via [`next_event`](Self::next_event) or the
/// standard [`Iterator`] implementation.
///
/// The [`Iterator`] implementation is fused ([`FusedIterator`]): it yields
/// `None` permanently once the command completes **or** after the first error,
/// preventing `for item in stream` loops from spinning on persistent transport
/// or SOAP errors. Callers that want to retry after a transient transport error
/// can call [`next_event`](Self::next_event) directly.
///
/// # Cleanup
///
/// Dropping a `BlockingCommandStream` early (for example via `break`,
/// `.take(..)`, or `?`) does **not** contact the server: the remote process
/// keeps running until it exits on its own, counting against the server's
/// `MaxProcessesPerShell` (default 25) quota. Call
/// [`terminate`](Self::terminate) when stopping before completion.
#[must_use = "a blocking command stream stays running on the server until drained or terminate() is called"]
#[derive(Debug)]
pub struct BlockingCommandStream<'a> {
    stream: CommandStream<'a>,
    terminated: bool,
}

impl BlockingCommandStream<'_> {
    /// The remote command identifier.
    #[must_use]
    pub fn command_id(&self) -> &str {
        self.stream.command_id()
    }

    /// Bound the total lifetime of this stream.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.stream = self.stream.with_timeout(timeout);
        self
    }

    /// Attach a [`CancellationToken`] to stop this stream cooperatively.
    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.stream = self.stream.with_cancel(cancel);
        self
    }

    /// Override the cumulative raw stdout + stderr byte cap for this stream.
    pub fn with_max_output_bytes(mut self, limit: Option<usize>) -> Self {
        self.stream = self.stream.with_max_output_bytes(limit);
        self
    }

    /// Send stdin data to the running command.
    ///
    /// # Errors
    ///
    /// Those of [`CommandStream::send_input`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn send_input(&self, data: &[u8], end_of_stream: bool) -> Result<(), WinrmError> {
        run_on_runtime(self.stream.send_input(data, end_of_stream))
    }

    /// Send a Ctrl+C signal to the running command.
    ///
    /// # Errors
    ///
    /// Those of [`CommandStream::signal_ctrl_c`], plus [`WinrmError::Internal`]
    /// if the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn signal_ctrl_c(&self) -> Result<(), WinrmError> {
        run_on_runtime(self.stream.signal_ctrl_c())
    }

    /// Pull the next [`StreamEvent`], or `Ok(None)` once the command has
    /// completed and all buffered output has been yielded.
    ///
    /// # Errors
    ///
    /// Those of [`CommandStream::next`], plus [`WinrmError::Internal`] if the
    /// blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn next_event(&mut self) -> Result<Option<StreamEvent>, WinrmError> {
        run_on_runtime(self.stream.next())
    }

    /// Terminate the running command early.
    ///
    /// # Errors
    ///
    /// Those of [`CommandStream::terminate`], plus [`WinrmError::Internal`] if
    /// the blocking Tokio runtime cannot be initialized.
    ///
    /// Returns [`WinrmError::Internal`] if called from inside an active Tokio
    /// runtime (see module docs).
    pub fn terminate(self) -> Result<(), WinrmError> {
        run_on_runtime(self.stream.terminate())
    }
}

impl Iterator for BlockingCommandStream<'_> {
    type Item = Result<StreamEvent, WinrmError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.terminated {
            return None;
        }
        match self.next_event() {
            Ok(Some(event)) => Some(Ok(event)),
            Ok(None) => {
                self.terminated = true;
                None
            }
            Err(err) => {
                self.terminated = true;
                Some(Err(err))
            }
        }
    }
}

impl FusedIterator for BlockingCommandStream<'_> {}

#[cfg(test)]
mod tests;
