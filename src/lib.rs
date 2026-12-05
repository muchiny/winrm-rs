//! Async `WinRM` (WS-Management) client for Rust.
//!
//! Provides remote command execution on Windows hosts via the `WinRM` protocol
//! with `NTLMv2`, Basic, Kerberos, Negotiate, Certificate and `CredSSP`
//! authentication support.
//!
//! # Architecture
//!
//! The crate is layered top-down:
//!
//! - **Public API (`client`, `builder`, `config`, `error`, `request`)** --
//!   [`WinrmClient`], the typestate [`WinrmClientBuilder`], [`WinrmConfig`],
//!   [`WinrmCredentials`], structured [`WinrmError`] types, and the
//!   [`OutgoingRequest`] inspection surface for request hooks.
//!
//! - **Shell, command, and file transfer (`shell`, `command`, `transfer`)** --
//!   persistent [`Shell`] lifecycle (Create, Execute, Receive, Send, Signal,
//!   Disconnect, Reconnect, Delete), high-level [`CommandStream`] /
//!   [`StreamEvent`] streaming, PowerShell `-EncodedCommand` / stdin execution
//!   and quoting, WQL enumeration, and streaming file upload/download with
//!   [`RemotePathPolicy`] enforcement.
//!
//! - **SOAP and CLIXML (`soap`, internal)** -- builds WS-Management XML
//!   envelopes with one XML escaping function, parses responses with
//!   `quick-xml` by element name and document position, and decodes PowerShell
//!   CLIXML stderr streams via [`StderrDecoder`].
//!
//! - **Transport, TLS, and proxy (`transport`, `tls`, internal)** -- HTTP
//!   transport over `reqwest` and `rustls` (crypto provider chosen with
//!   [`WinrmClientBuilder::tls_provider`]), explicit and opt-in environment
//!   proxy routing, dedicated connection pooling and slot limits, certificate
//!   pinning and channel-binding capture, and retry of pre-send connect errors.
//!
//! - **Authentication (`auth`, internal)** -- per-method transports for Basic,
//!   `NTLMv2`, Kerberos (feature `kerberos`), TLS client Certificate, and
//!   `CredSSP` (feature `credssp`, driving raw `tokio-rustls` + OpenSSL inner
//!   TLS 1.2 outside `reqwest`), plus shared MS-WSMV encrypted framing for
//!   NTLM and Kerberos message sealing.
//!
//! - **Protocol primitives (`ntlm`, `asn1`, internal)** -- pure-Rust `NTLMv2`
//!   handshake and message sealing per MS-NLMP (`NTLMv1` is intentionally
//!   excluded) and DER ASN.1 / SPNEGO / `TSRequest` encoding and decoding for
//!   `CredSSP`.
//!
//! # Authentication methods
//!
//! | Method | Enum variant | Notes |
//! |--------|-------------|-------|
//! | HTTP Basic | [`AuthMethod::Basic`] | Credentials sent base64-encoded per request. Use only over HTTPS with a verified certificate: refused with `accept_invalid_certs` over HTTPS, and over plain HTTP unless `encryption` is [`EncryptionMode::Never`]. |
//! | `NTLMv2` | [`AuthMethod::Ntlm`] | Three-step handshake (negotiate / challenge / authenticate). Default. Authenticates the client only: over plain HTTP the handshake can be relayed, or recorded to guess the password offline (sealing protects the bodies, not the handshake); on untrusted networks use HTTPS with certificate validation (channel binding) or Kerberos. See [`WinrmConfig`] (Security). |
//! | Kerberos | [`AuthMethod::Kerberos`] | Raw Kerberos GSS-API tokens (not SPNEGO) under the `Negotiate` HTTP scheme, via the system Kerberos library. Messages sealed with the Kerberos context over HTTP, and over HTTPS with [`WinrmConfig::accept_invalid_certs`] (see [`EncryptionMode`]); over HTTPS, channel binding to the probe's certificate, pinned for the connection's life. Requires the `kerberos` feature and either a ticket cache (`kinit` / SSPI, optionally picking a principal with [`WinrmClientBuilder::kerberos_principal`]) or direct Unix password acquisition via [`WinrmClientBuilder::kerberos_password_auth`]. Windows clients: SSPI path built by the `kerberos-windows` CI job, not tested live; `EncryptionMode::Never` is the way back. |
//! | Certificate | [`AuthMethod::Certificate`] | TLS client certificate; requires `use_tls = true` (building the client fails with [`WinrmError::Config`] otherwise). Set `client_cert_pem` and `client_key_pem` on config. |
//! | `CredSSP` | [`AuthMethod::CredSsp`] | Delegates the user's credentials to the host (double hop), using Kerberos inside SPNEGO when combined with `kerberos` and a local ticket is available, otherwise `NTLMv2`. Requires the `credssp` feature and `use_tls = true` with a verified certificate: it refuses [`WinrmConfig::accept_invalid_certs`], so pin the certificate or add a root. |
//! | Negotiate | [`AuthMethod::Negotiate`] | Heterogeneous-fleet auth: selects Kerberos when the `kerberos` feature is enabled and a local ticket for `HTTP/<host>` is available, otherwise falls back pre-wire to `NTLMv2` with the same sealing, CBT, and pinning guarantees (no post-wire downgrade). |
//!
//! # Error handling
//!
//! All fallible operations return `Result<T, WinrmError>`. The variant of
//! [`WinrmError`] says what failed, so that a program decides without
//! reading a message:
//!
//! - [`WinrmError::Config`]: what was asked cannot be done as configured;
//!   nothing was sent;
//! - [`WinrmError::Http`] and [`WinrmError::Connection`]: the network path;
//! - [`WinrmError::AuthRejected`]: the server refused the credentials or
//!   the method. [`WinrmError::Authentication`]: the authentication failed
//!   for another reason (a Kerberos ticket, a pinned certificate that does
//!   not match);
//! - [`WinrmError::HttpStatus`] and [`WinrmError::Soap`] ([`SoapError`]):
//!   what the server answered. [`WinrmError::Protocol`],
//!   [`WinrmError::Ntlm`] ([`NtlmError`]) and [`WinrmError::CredSsp`]
//!   ([`CredSspError`]): an answer that does not follow the protocol or
//!   does not verify;
//! - [`WinrmError::Timeout`] and [`WinrmError::OutputLimit`]: a limit;
//! - [`WinrmError::Transfer`] ([`TransferError`]): a file transfer;
//! - [`WinrmError::Cancelled`]: the caller's own decision;
//! - [`WinrmError::Internal`]: a bug of this crate.
//!
//! The enums are `#[non_exhaustive]`: a `match` needs a wildcard arm, and a
//! pattern on a variant with named fields ends with `..`. The messages
//! ([`Display`](std::fmt::Display)) are for people, and their wording can
//! change between releases. No error has a
//! [`source`](std::error::Error::source): what a variant wraps is part of
//! its message.
//!
//! # Shell reuse
//!
//! For running multiple commands on the same host, use [`WinrmClient::open_shell`]
//! to create a [`Shell`] that persists across commands, avoiding the overhead of
//! shell creation and deletion per command.
//!
//! # Logging
//!
//! The crate logs through `tracing`. What each level records:
//!
//! - `warn`: at each client construction, settings that weaken security
//!   (`accept_invalid_certs`, `danger_accept_invalid_proxy_certs` when an
//!   `https://` proxy applies, Basic over plain HTTP (`EncryptionMode::Never`)
//!   or NTLM over plain HTTP) and proxy settings that may surprise (a
//!   plain-HTTP client that opted in with
//!   [`use_env_proxy`](WinrmClientBuilder::use_env_proxy), an environment
//!   variable that is not a usable proxy URL, which is ignored). At run time:
//!   a plain-HTTP `NTLMv2` fallback under [`AuthMethod::Negotiate`] (once per
//!   transport, under `winrm_rs::ntlm_over_http`), a proxy that does not
//!   announce session-based authentication (once per endpoint), a shell
//!   dropped without `close`, a retry, and, on a client
//!   that left the port to its HTTPS default and goes through no proxy, a
//!   hint naming `WinrmConfig::http()` once per call that fails to connect
//!   (a host name that does not resolve included). The NTLM one has its own
//!   target, `winrm_rs::ntlm_over_http`, so a deliberate plain-HTTP
//!   deployment can silence it alone.
//! - `info`: no request content.
//! - `debug`: spans with the host (userinfo replaced by `<redacted>`), shell
//!   and command ids, `args_len`, `script_len`, `query_len`, the WQL
//!   namespace, the PSRP `resource_uri`, the `upload_file*` and
//!   `download_file*` remote and local paths, and the errors of best-effort
//!   clean-up requests. Never command
//!   text, arguments, scripts or queries. An error message can quote up to
//!   512 characters of a failed answer (an HTTP error body, a transfer's
//!   stderr) and up to 2048 characters of a SOAP fault reason.
//! - `trace`: request and response body lengths (`body_len`, `response_len`).
//!   The bodies themselves, in plaintext, only on a client built with
//!   [`WinrmClientBuilder::log_soap_bodies`], under the target `winrm_rs::wire`.
//!
//! # Cargo features
//!
//! - **`blocking`** -- Enables the synchronous [`blocking`] module
//!   ([`blocking::BlockingClient`], [`blocking::BlockingShell`],
//!   [`blocking::BlockingCommandStream`]) backed by a shared internal
//!   single-threaded Tokio runtime.
//! - **`kerberos`** -- Enables Kerberos authentication via `cross-krb5`.
//! - **`credssp`** -- Enables `CredSSP` authentication for double-hop
//!   delegation (negotiates Kerberos inside SPNEGO when combined with
//!   `kerberos` and a local ticket is available, otherwise NTLMv2). Links the
//!   host's OpenSSL through `openssl-sys` (required because Microsoft's
//!   `CredSSP` server has proven incompatible with `rustls` in-memory TLS —
//!   see `src/auth/credssp/tls.rs`).
//!   The inner `CredSSP` TLS client parses server-controlled records before
//!   authentication, so that library must still receive security fixes
//!   (README, "`credssp` and the host OpenSSL").
//!   Validated end-to-end against Windows Server 2016, 2019, 2022 and 2025
//!   (workgroup and Active Directory domain controller, both NTLMv2 and
//!   Kerberos-inside-CredSSP); not against Server 2012 R2, whose HTTPS
//!   listener shares no cipher suite with `rustls`.
//!   Delegates your cleartext password to the target: use it only toward
//!   hosts you trust as much as the account.
//!
//! # Re-exports
//!
//! A few third-party types appear in this crate's public API and are
//! re-exported for convenience:
//!
//! - [`SecretString`] / [`ExposeSecret`] from the `secrecy` crate —
//!   used for the `password` field of [`WinrmCredentials`] and for
//!   [`WinrmConfig::proxy`].
//! - [`CancellationToken`] from `tokio_util` — used as a parameter to
//!   the `*_with_cancel` methods of [`WinrmClient`] and [`Shell`],
//!   [`TransferOptions::cancel`], and [`CommandStream::with_cancel`] so callers
//!   can cooperatively cancel in-flight operations.
//!
//! # Example
//! ```no_run
//! use winrm_rs::{WinrmClient, WinrmConfig, WinrmCredentials};
//!
//! # async fn example() -> Result<(), winrm_rs::WinrmError> {
//! let client = WinrmClient::new(
//!     WinrmConfig::default(),
//!     WinrmCredentials::new("administrator", "password", ""),
//! )?;
//!
//! let output = client.run_powershell("win-server", "Get-Process | ConvertTo-Json").await?;
//! println!("stdout: {}", String::from_utf8_lossy(&output.stdout));
//! # Ok(())
//! # }
//! ```

// Test builds only: the plain library build still holds production code to
// these lints (Cargo.toml). `clippy.toml` exempts `#[test]` functions and
// `#[cfg(test)]` modules from some of them, not from `as` or arithmetic, and
// not modules gated on `cfg(all(test, ...))`.
//
// Of the pedantic group, test code follows everything but four lints:
// `too_many_lines`; `cast_possible_truncation`, which goes with `as`;
// `similar_names`, which refuses the names of the protocols side by side
// (`ap_req` and `ap_rep`, `port` and `pport`); and `assert_is_empty`, whose
// `assert_eq!(x, [] as [u8; 0])` reads worse than `assert!(x.is_empty())`.
#![cfg_attr(
    test,
    allow(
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
    )
)]

#[cfg(feature = "credssp")]
mod asn1;
mod auth;
#[cfg(feature = "blocking")]
pub mod blocking;
mod builder;
mod client;
mod command;
mod config;
mod error;
mod ntlm;
mod request;
mod shell;
mod soap;
#[cfg(test)]
mod test_ntlm_server;
#[cfg(test)]
mod test_pki;
#[cfg(all(test, feature = "credssp"))]
mod test_proxy;
mod tls;
mod transfer;
mod transport;

pub use builder::{NeedsCredentials, Ready, WinrmClientBuilder};
pub use client::WinrmClient;
pub use command::{CommandOutput, encode_powershell_command, quote_powershell_string};
pub use config::{
    AuthMethod, EncryptionMode, ProxySessionAuth, TlsProvider, WinrmConfig, WinrmCredentials,
};
pub use error::{CredSspError, NtlmError, OutputKind, SoapError, TransferError, WinrmError};
pub use request::{OutgoingRequest, RequestKind};
pub use secrecy::{ExposeSecret, SecretString};
pub use shell::{CommandStream, Shell, StreamEvent};
pub use soap::namespaces::RESOURCE_URI_PSRP;
pub use tokio_util::sync::CancellationToken;
// Re-export soap types that are part of the public API
pub use soap::{ReceiveOutput, StderrDecoder};
pub use transfer::{RemotePathPolicy, TransferOptions, TransferProgress};

// Internal surface for the in-tree fuzz targets and property tests. NOT
// part of the public API: anything in `__fuzz` may be removed or changed
// at any time without a SemVer bump. Enabled via the `__internal` feature.
#[cfg(feature = "__internal")]
#[doc(hidden)]
pub mod __fuzz;
