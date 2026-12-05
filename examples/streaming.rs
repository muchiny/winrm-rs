//! Streaming the output of a long-running command.
//!
//! Usage: `WINRM_HOST=win-server WINRM_USER=admin WINRM_PASS=password cargo run --example streaming`
//!
//! `run_command` and `run_powershell` return once the command has ended. To
//! show output while the command runs, open a shell and start a
//! [`CommandStream`](winrm_rs::CommandStream) with `Shell::stream_command` (or
//! `Shell::stream_powershell`): it yields UTF-8 [`StreamEvent`] items as
//! output arrives while handling poll pacing, `w:TimedOut` empty polls, split
//! multi-byte UTF-8 sequences, PowerShell CLIXML stderr decoding, and
//! best-effort command termination on completion.
//!
//! `examples/common/mod.rs` reads the connection settings and lists the
//! optional ones (`WINRM_CA`, `WINRM_HTTP`, `WINRM_PORT`).

use std::io::Write;

use winrm_rs::{Shell, StreamEvent};

mod common;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = common::host()?;
    let client = common::connect()?;

    let shell = client.open_shell(&host).await?;
    // Five echo requests, one second apart: a line of output per second.
    let streamed = stream(&shell, "ping", &["-n", "5", "127.0.0.1"]).await;
    // Close the shell whether or not the command went well: a shell that is
    // only dropped stays on the host until its idle timeout.
    let closed = shell.close().await;

    match streamed? {
        Some(code) => println!("exit code: {code}"),
        None => println!("the host reported no exit code"),
    }
    closed?;
    Ok(())
}

/// Run `command` in `shell` and copy its output to this process's stdout and
/// stderr as it arrives. Returns the exit code, if the host reported one.
async fn stream(
    shell: &Shell<'_>,
    command: &str,
    args: &[&str],
) -> Result<Option<i32>, Box<dyn std::error::Error>> {
    let mut stream = shell.stream_command(command, args).await?;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut exit_code = None;
    while let Some(event) = stream.next().await? {
        match event {
            StreamEvent::Stdout(text) => {
                stdout.write_all(common::printable(text.as_bytes()).as_bytes())?;
                stdout.flush()?;
            }
            StreamEvent::Stderr(text) => {
                stderr.write_all(common::printable(text.as_bytes()).as_bytes())?;
            }
            StreamEvent::Exited(code) => exit_code = code,
            _ => {}
        }
    }
    Ok(exit_code)
}
