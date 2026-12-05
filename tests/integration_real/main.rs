//! Real WinRM integration tests — gated by environment variables.
//!
//! These tests require a real Windows host with WinRM enabled.
//! Set the following environment variables to run them:
//!
//! ```bash
//! export WINRM_TEST_HOST=192.168.x.x     # Windows host IP
//! export WINRM_TEST_USER=vagrant          # WinRM username
//! export WINRM_TEST_PASS=...              # WinRM password
//! cargo test --test integration_real -- --ignored
//! ```
//!
//! With the Hyper-V bench VM (`tests/vagrant/2025/Vagrantfile`), the helper
//! script starts it if needed and prints those variables:
//! ```bash
//! eval "$(tests/scripts/vm-connect.sh 2>/dev/null | tr -d '\r')"
//! cargo test --test integration_real -- --ignored
//! ```
//! (`tests/scripts/vm-connect-2012r2.sh` does the same for the Server 2012 R2
//! bench.) When the HTTPS listener answers, they also export its certificate
//! pin, `WINRM_TEST_HTTPS_CERT_SHA256`, read with `openssl`.
//!
//! The certificate tests (`certificate_auth_*`,
//! `silent_command_completes_over_certificate_auth`) also need
//! `eval "$(tests/scripts/make-client-cert.sh)"`; without it they panic by
//! design instead of passing vacuously. A full run therefore needs both
//! `eval "$(tests/scripts/vm-connect.sh 2>/dev/null | tr -d '\r')"` (bench
//! variables) and that one, and `--features credssp` adds the
//! CredSSP tests.
//!
//! The Kerberos tests (`kerberos_*`, `silent_command_completes_over_kerberos`,
//! `--features kerberos`) target a separate domain controller bench instead
//! and, like the certificate tests, panic by design without its `eval`: see
//! `tests/integration_real/kerberos.rs`. The relay tests there make
//! the relay's certificate with the `openssl` command, which must be on the
//! `PATH`.
//!
//! BENCH ONLY: the `setup_*` and `enable_*` tests change the host's
//! configuration (HTTPS listener, CredSSP, CBT hardening, a trusted root CA
//! and a certificate mapping) and do not undo it. Never point
//! `WINRM_TEST_HOST` at a real machine.
//!
//! A few tests run with a short `operation_timeout_secs` (15 s) to exercise
//! the Receive timeout path. Under a busy bench, a request sent with such a
//! window (for instance shell creation while dozens of other tests hit the
//! same host) can exceed it and fail with a `TimedOut` fault. The tests that
//! create the shell or start the command inside that window
//! (`shell_run_command_times_out` and the silent-command tests) retry such a
//! failure a few times and report every one if they never get a verdict; they
//! are still most reliable with `-- --ignored --test-threads=1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    reason = "test code"
)]

mod basic;
mod common;
#[cfg(feature = "credssp")]
mod credssp;
#[cfg(feature = "kerberos")]
mod kerberos;
mod ntlm;
mod shell;
mod transfer;
mod wql;
