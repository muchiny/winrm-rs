# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Synchronous `blocking` feature (`winrm_rs::blocking`)**: optional
  `BlockingClient` (plus `WinrmClientBuilder::build_blocking` and
  `From<WinrmClient>`/`Into<WinrmClient>`), `BlockingShell`, and
  `BlockingCommandStream` (implementing `Iterator<Item = Result<StreamEvent, WinrmError>>`
  and `FusedIterator`) backed by a lazily initialized global single-worker Tokio
  runtime (`OnceLock`). Calling from inside an active Tokio runtime returns
  `Err(WinrmError::Internal(_))` rather than panicking.
- **Per-client Kerberos ergonomics**:
  - `WinrmClientBuilder::kerberos_principal` selects an explicit client
    principal (Unix credential cache collections and Windows SSPI) without
    mutating `KRB5CCNAME`.
  - `WinrmClientBuilder::kerberos_password_auth` acquires a Kerberos TGT
    directly from the KDC on Unix via RFC 5588
    `gss_acquire_cred_with_password` (`libgssapi::credential::Cred::acquire_with_password`)
    without external `kinit` or touching `KRB5CCNAME`; client credential
    acquisition failures fail closed (no silent NTLMv2 fallback under
    `Negotiate` or `CredSsp`).
  - Architecture Decision Record (`docs/adr/0001-kerberos-pure-rust-backend.md`)
    documenting per-client `ccache`/`keytab` constraints under
    `#![forbid(unsafe_code)]` and evaluating pure-Rust Kerberos backends
    (`sspi-rs`, `krb5`, upstream `libgssapi::Cred::acquire_from`).
- **`AuthMethod::Negotiate`**: heterogeneous-fleet authentication that selects
  Kerberos when the `kerberos` feature is enabled and a valid service ticket
  for `HTTP/<host>` is available locally, otherwise falling back to NTLMv2
  using `WinrmCredentials` with the same sealing, `tls-server-end-point`
  channel binding, certificate pinning, and `ProxySessionAuth` guarantees.
  Fails closed on any post-wire Kerberos rejection (no silent downgrade to
  NTLM).
- **Kerberos inside CredSSP & CredSSP stabilization**
  (`all(feature = "credssp", feature = "kerberos")`): attempts single-mechanism
  Kerberos SPNEGO inside the CredSSP inner TLS 1.2 channel when a service
  ticket for `HTTP/<host>` is available locally, verifying the server `AP-REP`
  and sealing `pubKeyAuth` / `TSCredentials` with RFC 4121 GSS-API wrap tokens
  before falling back pre-wire to NTLMv2. Removed the *experimental* qualifier
  from `credssp` after live validation against both workgroup (Server
  2016–2025) and Active Directory domain controller targets.
- **High-level streaming API**: `CommandStream`, `StreamEvent`
  (`Stdout(String)`, `Stderr(String)`, `Exited(Option<i32>)`,
  `#[non_exhaustive]`), `Shell::stream_command`, and
  `Shell::stream_powershell` (supporting both `-EncodedCommand` and large
  `-Command -` stdin scripts). Encapsulates adaptive polling backoff on empty
  polls and `w:TimedOut` faults, incremental UTF-8 multi-byte reassembly,
  continuous PowerShell CLIXML `stderr` decoding, per-stream
  `with_timeout` / `with_cancel` / `with_max_output_bytes`, interactive
  `send_input` / `signal_ctrl_c` / `terminate` / `command_id`, and
  best-effort `signal_terminate` cleanup.
- **Shell timeout parity**: `Shell::run_command_with_timeout` and
  `Shell::run_powershell_with_timeout` bound a command run inside a reusable
  `Shell` without tearing down the shell itself, sending best-effort
  `signal_terminate` on expiry.
- **Streaming file transfers with composable options**: `TransferOptions`,
  `TransferProgress`, `WinrmClient::upload_file_with_progress`,
  `WinrmClient::upload_file_with_options`,
  `WinrmClient::download_file_with_progress`,
  `WinrmClient::download_file_with_options`, and
  `WinrmClientBuilder::max_download_bytes` (default 1 GiB; `None` disables
  the cap), supporting progress callbacks, per-transfer download size caps,
  and optional end-to-end SHA-256 verification.
- `TransferError::SizeLimit { limit }` and
  `TransferError::ChecksumMismatch { expected, actual }`.

### Changed

- **Streaming `upload_file*`**: launches a single
  `powershell.exe -NoProfile -NonInteractive` process per transfer, streams
  the local file asynchronously via `tokio::fs::File` (O(1) RAM) in base64
  chunks sized to `max_envelope_size` (up to 64 KiB raw per `Send`) over
  `stdin` instead of placing file bytes on the command line, stages into a
  unique remote `.winrm-rs-<uuid>.tmp` file, atomically replaces the
  destination (`[IO.File]::Replace($tmp, $p, [NullString]::Value, $true)` /
  `[IO.File]::Move`) only after an explicit `:END` / `:SHA256:<hex>`
  sentinel, and removes the remote temp file on error, timeout, or
  cancellation. Both layers of `RemotePathPolicy::LocalDrive` are preserved.
- **Streaming `download_file*`**: pre-validates `local_path` before opening
  a remote shell, streams 64 KiB base64 lines from a single remote
  PowerShell process through an O(1)-RAM incremental decoder
  (`DownloadStreamDecoder`) directly into a mode-`0600` local staging file
  (including staged-in-place commits for hard-linked or cross-owner targets),
  and lifts the former 48 MiB `max_output_bytes` ceiling in favour of
  `max_download_bytes`.
- **Large PowerShell scripts (> 8,100 characters)**: all
  `run_powershell*` and `stream_powershell` methods on `WinrmClient` and
  `Shell` automatically switch from `-EncodedCommand` to `-Command -` and
  stream UTF-8 chunks over `stdin` (`Send`, relying on `WINRS_CODEPAGE=65001`)
  whenever the encoded command line would exceed `cmd.exe`'s 8,191-character
  limit, preserving stdout, exit codes, and CLIXML stderr decoding. Scripts
  containing non-ASCII characters that take the `stdin` path are refused with
  `WinrmError::Config` when `WinrmConfig::codepage` is not `65001` (UTF-8).
- **Shell cancellation & shared polling cleanup**:
  `Shell::run_command_with_cancel` and `Shell::run_powershell_with_cancel`
  now send a bounded best-effort `signal_terminate` on cancellation (including
  mid-`Execute` cancellation and `stdin` write failures) rather than leaving
  an orphaned process inside the reusable `Shell`. All command-polling paths
  now share a single implementation that checks `max_output_bytes` before
  allocating or decoding incoming chunks, bounds early-exit draining on
  `stdin` runs, and reclaims oversized `ClixmlDecoder` buffer capacity once
  drained.
- `examples/streaming.rs` now demonstrates `Shell::stream_command` and
  `StreamEvent` instead of manual `receive_next` polling.
- **Internal transport modularisation & security hardening**:
  - Split `src/transport.rs` into cohesive submodules (`host`, `pool`,
    `proxy`, `retry`, `routing`), introduced a typed `SoapRequest` boundary
    (inline `wsmv:SessionId` injection at construction, avoiding per-request
    `Action`/`MessageID` re-parsing), and pre-built per-client authenticators
    once at construction instead of cloning passwords per request.
  - `BasicAuth` now rejects usernames containing `:` (RFC 7617 §2) at client
    construction and builds the `Authorization: Basic` header directly inside
    exact-sized `Zeroizing<String>` buffers.
  - Zeroized the temporary scheme-prefixed URL in `parse_proxy_url`, bounded
    the per-client `proxy_warned` and Kerberos `proxy_probes` caches (256
    entries FIFO), explicitly set `NO_COMPRESSION | NO_RENEGOTIATION` and a
    256 KiB plaintext cap on the inner CredSSP OpenSSL TLS 1.2 channel,
    switched NTLM Type 3 flags to an explicit allow-list (`0xe28b_8235`),
    required `NEGOTIATE_KEY_EXCH` unconditionally in `check_challenge`,
    guarded the server RC4 keystream reset in `verify_mech_list_mic` on
    `server_seq_num == Some(0)`, and enforced `FLAG_SEALED` /
    `!FLAG_SENT_BY_ACCEPTOR` on the Windows SSPI branch of Kerberos
    `windows_layout`.
- **Assurance, supply-chain & test-suite hygiene**:
  - Moved the lab-only debug environment hooks (`SSLKEYLOGFILE`,
    `CREDSSP_DUMP`, `CREDSSP_DEBUG`, `CREDSSP_FIXED_CC`, `CREDSSP_FIXED_RSK`,
    `CREDSSP_FIXED_NONCE`) from Cargo feature `__internal` (which unifies
    across dependencies) to private `--cfg winrm_internal_debug` (registered
    under `[lints.rust] unexpected_cfgs`); release builds continue to compile
    them out even when `--cfg winrm_internal_debug` is set.
  - Certified six direct security-critical dependencies (`md4`, `md-5`,
    `quick-xml`, `secrecy`, `subtle`, `zeroize`) in `supply-chain/audits.toml`
    and removed their `cargo vet` exemptions from `supply-chain/config.toml`.
  - Split `tests/integration_real.rs` into thematic submodules under
    `tests/integration_real/` and excluded the live Hyper-V lab suite from the
    published `crates.io` tarball (`Cargo.toml` `include`).
  - Expanded CI coverage to include `--features credssp,kerberos,blocking`
    together with the MIT KDC integration tests (`tests/kerberos_kdc.rs`).

## [3.1.0] - 2026-12-03

Protocol, security, and API ergonomics hardening on top of 3.0.0, with no
breaking API changes: SOAP `OptionSet` placement in `<s:Header>`, custom WQL
namespace preservation on `Pull`, CredSSP Active Directory domain auth, strict
ASN.1 DER and RFC 9110 `WWW-Authenticate` parsing, NTLM-over-TLS certificate
pinning and `ConnGate` continuity, relaxed `WinrmClientBuilder` typestate,
and timeout/cancel variants for file transfers.

### Added

- `WinrmClient::upload_file_with_timeout`, `WinrmClient::upload_file_with_cancel`,
  and `WinrmClient::download_file_with_cancel`, with bounded remote shell
  cleanup on timeout or cancellation.
- Common trait implementations: `Debug`, `Clone`, `PartialEq`, `Eq` on
  `ReceiveOutput`; `Clone`, `PartialEq`, `Eq` on `CommandOutput`; `PartialEq`,
  `Eq` on `AuthMethod`; `Eq` on `EncryptionMode`; `Debug` on
  `NeedsCredentials` and `Ready`; and redacted `Debug` on `WinrmClient`,
  `WinrmClientBuilder`, and `Shell`.
- `#[tracing::instrument]` spans on `upload_file`, `download_file`,
  `run_command_with_cancel`, and `run_powershell_with_cancel`.

### Changed

- `WinrmClientBuilder`: the seven setters independent of credentials
  (`before_send`, `before_send_with`, `proxy_session_auth`,
  `ntlm_workstation`, `non_interactive_powershell`, `log_soap_bodies`,
  `remote_path_policy`) are now available on `WinrmClientBuilder<S>` before or
  after `.credentials(...)`.
- Request inputs containing illegal XML 1.0 control characters
  (`U+0000..=U+0008`, `U+000B`, `U+000C`, `U+000E..=U+001F`, `U+FFFE`,
  `U+FFFF`) are rejected fail-closed with `WinrmError::Config` at
  `WinrmClient`/`Shell` entry points; `xml_escape` replaces them with `U+FFFD`
  as defense in depth.
- `AuthMethod::CredSsp` without the `credssp` feature and target hosts sharing
  an `https://` proxy hostname now fail fast with `WinrmError::Config` before
  acquiring a connection slot or invoking `before_send`.

### Fixed

- **SOAP 1.2 `Create` shell `OptionSet` placement**: `create_shell_request` now
  places `<wsman:OptionSet>` (`WINRS_NOPROFILE`, `WINRS_CODEPAGE`) inside
  `<s:Header>` instead of as a direct child of `<s:Envelope>`, matching
  SOAP 1.2 §5.1, DMTF DSP0226 §6.4, and `create_psrp_shell_request`.
- **Multi-page WQL on custom namespaces**: `WinrmClient::run_wql` now sends the
  configured `wql_namespace` `ResourceURI` on `wsen:Pull` requests as well,
  instead of hardcoding `root/cimv2/*`.
- **`Shell` custom `ResourceURI` routing and cleanup**: `Shell::run_command`
  and non-PSRP `Shell::signal_ctrl_c` now forward `&self.resource_uri`;
  `Shell::send_input` routes to the PSRP send format only when `self.is_psrp()`
  (preserving `end_of_stream` on non-PSRP shells); `Shell::disconnect`'s
  fallback `Delete` and `run_in_shell`'s `OutputLimit` terminate are bounded by
  `cleanup_budget()`.
- **CredSSP Active Directory domain authentication**:
  `create_authenticate_message_credssp` now sends the `domain` hashed into
  `NTOWFv2` in NTLM Type 3 `DomainName` instead of hardcoding an empty wire
  `DomainName` (local accounts with `domain == ""` still send an empty
  `DomainName`).
- **NTLM `MsvAvTargetName` SPN normalization**: NTLM now emits `HTTP/<host>`
  without `:port` or IPv6 brackets, matching Kerberos and CredSSP.
- **CredSSP `WWW-Authenticate` parsing**: `extract_credssp_token_str` now
  parses top-level challenges per RFC 9110 §11.6.1 (handling quoted strings,
  scheme boundaries, and `1*SP`) instead of substring-matching `"credssp "`.
- **Documentation, CI, and supply chain**: fixed stale docs in `README.md`,
  `CONTRIBUTING.md`, `deny.toml`, `src/lib.rs`, `src/config.rs`,
  `src/error.rs`, and documented `run_powershell*` (8,191-char `cmd.exe` limit)
  and `upload_file`/`download_file` sizing limits; set
  `audit-as-crates-io = false` for `winrm-rs` in `supply-chain/config.toml`;
  added `--features kerberos` to the `msrv` CI job, narrowed `proofs.yml` path
  triggers with Aeneas caching, cached `cargo-fuzz`, and added `/fuzz` to
  Dependabot.

### Security

- **NTLM-over-TLS handshake continuity**: `NtlmAuth` now rejects
  `Connection: close` and body-drain errors on the Type 2 `401`, pins the peer
  certificate on `CertHandle`, locks `ConnGate` before Type 3 (preventing a
  silent second TLS connection), verifies the Type 3 response's peer
  certificate, and preserves `Connection: close` (including on HTTP 500 SOAP
  faults) so closing connections are not returned to the pool.
- **Strict ASN.1 DER and CredSSP version validation**: `src/asn1.rs` enforces
  minimal DER length encodings per ITU-T X.690 §10.1 (with updated Aeneas and
  Lean 4 proofs in `proofs/`), strict fallible TLV walking, trailing-byte and
  duplicate-tag rejection, SPNEGO OID/`SEQUENCE` validation, mandatory
  `TSRequest` `[0] version` with `version >= 6` enforcement, and dedicated
  `NTSTATUS` decoding for `[4] errorCode` (supporting both signed 4-byte
  Windows DER and minimal unsigned DER). `fuzz_asn1_cert` now exercises the
  production `x509-cert` SPKI extractor.
- **Confinement of `__internal` debug hooks**: `CREDSSP_FIXED_CC`,
  `CREDSSP_FIXED_RSK`, and `CREDSSP_DEBUG` are now confined to CredSSP only
  (`debug_assertions`, `credssp`, `__internal`, and an explicit CredSSP flag)
  and never affect non-CredSSP NTLM handshakes in debug builds.

## [3.0.0] - 2026-11-15

**This release breaks the API of 2.x.** `WinrmError` says what failed by
its variant: `AuthFailed` and `NtlmError::InvalidMessage` are gone,
`Transfer` holds a `TransferError`, and the error enums, `AuthMethod` and
`EncryptionMode` are `#[non_exhaustive]`. A program that matches on these
types has to be adapted; one that only shows an error or passes it on with
`?` compiles as it is. Read *Upgrading from 2.x* first.

The rest of the release hardens what 2.1 did and breaks no other API: a
server's answers are read with an XML parser, the host checks the remote
path of a transfer too, the five low-severity findings of an audit are
fixed, and the MSRV is 1.100.0.

### Upgrading from 2.x

Each entry below is a change that can break a program written for 2.x.

#### `WinrmError` says the cause by its variant

Before (2.x): `WinrmError::AuthFailed(String)` was the error of nearly
everything that was neither a SOAP fault nor an error of `reqwest`: refused
credentials, an option that contradicts another, a PEM file that does not
parse, a proxy the method cannot go through, an HTTP 404 or 503, a
malformed answer, a state the crate should never reach. Telling them apart
meant reading the message. `WinrmError::Transfer(String)` was both a failed
file transfer and an output larger than `max_output_bytes`.

After (3.0):

| Variant | What failed | In 2.x |
|---|---|---|
| `Config(String)` | What was asked cannot be done as configured: options that contradict each other, a certificate or key file, a `host` that is not a host name, a proxy the method cannot use, a cargo feature that is off, an option the HTTP client refuses. Nothing was sent. | `AuthFailed`; `Http` for an option the HTTP client refuses |
| `Http(reqwest::Error)` | The network path, where `reqwest` drives it. | `Http` |
| `Connection(String)` | The network path, where the crate drives it: the CredSSP connection (TCP, proxy tunnel, TLS), a proxy that does not keep an authenticated connection, an authenticated NTLM or Kerberos connection the server closed. | `AuthFailed`; `Ntlm(NtlmError::InvalidMessage)` for the NTLM connection |
| `AuthRejected(String)` | The server refused the credentials or the method: HTTP 401, or with CredSSP the NTSTATUS of a refused logon. | `AuthFailed`; `CredSsp(CredSspError::ServerError)` for the NTSTATUS |
| `Authentication(String)` | The authentication failed for another reason than the server's refusal: a Kerberos ticket, a channel binding that cannot be computed, mutual authentication, a pinned certificate that does not match, the TLS session inside CredSSP. | `AuthFailed`; `Ntlm(NtlmError::InvalidMessage)` for the NTLM channel binding; `Http` for a pin that does not match with Basic or Certificate |
| `HttpStatus { status, message, .. }` | An HTTP status that ends the exchange and is neither a SOAP fault nor a 401. | `AuthFailed`; `Ntlm(NtlmError::InvalidMessage)` for an error status the server did not seal |
| `Protocol(String)` | An answer that does not follow the protocol or cannot be trusted: a malformed token, a successful answer to a sealed request that is not sealed, a sealed answer with the wrong framing. | `AuthFailed`; `Ntlm(NtlmError::InvalidMessage)` for the NTLM framing and for an NTLM token that is not base64 |
| `OutputLimit { kind, limit, .. }` | The output of a command or a WQL enumeration larger than `max_output_bytes`; `kind` is an `OutputKind`. | `Transfer` |
| `Transfer(TransferError)` | A file transfer: `RemotePath`, `LocalRead { path, error, .. }`, `LocalWrite { path, error, .. }`, `Host`, `Decode`. | `Transfer(String)` |
| `Internal(String)` | A state the crate should never reach: a bug to report. | `AuthFailed("internal: …")`; `Transfer` for a local read or write whose task did not finish |

`AuthFailed` and `NtlmError::InvalidMessage` are gone. Kept under those
names with less in them, they would have let a program that matches them
go on compiling while it stopped seeing refused credentials. Such a program
now fails to compile, which shows every place that has to choose among the
variants above.

With CredSSP, Windows reports refused credentials as an NTSTATUS inside the
handshake (`STATUS_LOGON_FAILURE` for an unknown account, measured on
Server 2016, 2019, 2022 and 2025). The twelve codes of a refused logon are
`AuthRejected`, with the name of the code in the message;
`CredSspError::ServerError` keeps the others. A 401 that does not go on
with a handshake is `AuthRejected` too where it stands for a refusal: the
answer to the first round of CredSSP (a server on which CredSSP is not
enabled), the answer to its NTLM authenticate, and the answer to the NTLM
negotiate message (a server that does not accept NTLM).

`Soap`, `Timeout` and `Cancelled` are unchanged. `Ntlm` and `CredSsp` hold
what the table leaves them. `NtlmError` has three variants where it had
one: `Handshake` (a message of the handshake that does not parse, or a
challenge this client refuses, such as one that does not negotiate signing
and sealing), `BadSignature` (a signature or a `mechListMIC` that does not
verify) and `Session` (the random source failed, the sequence numbers are
spent, or the session is unusable after an earlier error).

`WinrmError`, `NtlmError`, `CredSspError`, `SoapError`, the new
`TransferError` and `OutputKind`, `AuthMethod` and `EncryptionMode` are
`#[non_exhaustive]`: a `match` on them needs a wildcard arm. So are the
variants with named fields (`HttpStatus`, `OutputLimit`,
`SoapError::Fault`, `TransferError::LocalRead`,
`TransferError::LocalWrite`): a pattern on one of them ends with `..`, and
only this crate can build one. A test double that returned
`SoapError::Fault { code, reason }` has to get its fault from a parsed
answer.

No error of the crate has a `source()`. What an error wraps (a
`reqwest::Error`, an `io::Error`, one of the enums above) is a field of its
variant and is part of its message, so a report that walks the sources
prints nothing twice.

The messages follow. The text before the first colon names the variant
(`WinRM configuration error: …`, `WinRM connection error: …`,
`WinRM authentication rejected: …`, `WinRM authentication error: …`,
`WinRM request failed: …`, `WinRM protocol error: …`,
`winrm-rs internal error: …`). An output over the limit no longer starts
with `file transfer error: `. The messages of `NtlmError` start with
`handshake: `, `signature check failed: ` or `session: ` where they started
with `NTLM error: `. The wording of a message is not part of the API.

Migration:

- To tell refused credentials from the rest, match `AuthRejected`; in 2.x
  that meant reading the message of an `AuthFailed`.
- `Transfer(message)` becomes `Transfer(error)`, and the variant of
  `TransferError` says whether the remote path, a local file or the host
  refused. `error.to_string()` is the 2.x message without its
  `file transfer error: ` prefix, except for a download that is not base64,
  whose text changed. The output limit is `OutputLimit`.
- A request whose authenticated NTLM or Kerberos connection the server had
  closed (`NOT resent` in the message) was an `Ntlm` or an `AuthFailed`
  error: it is a `Connection` error. The request may have run.
- A program that reads the text of a message should match the variant.

### Security

- **The NTLM session key comes straight from the operating system.** It was
  drawn from `rand`'s thread-local generator, whose state is never wiped and
  can produce its past output again until it reseeds (every 64 KiB). A copy
  of the key therefore outlived the sealing session, which is wiped when it
  ends: someone able to read the process memory afterwards could recompute
  the key and decrypt a recorded sealed exchange. The key is now read with
  `SysRng`, which keeps no state. This covers NTLM over HTTP and HTTPS and
  the NTLM exchange inside CredSSP. If the operating system's random source
  fails, the handshake fails with `NtlmError::Session`.
- **`run_wql` applies `max_output_bytes` to the first answer too.** The cap
  was only checked after each Pull. The Enumerate request asks for optimized
  enumeration, so a server can return every item in the Enumerate answer and
  end the sequence there: those items were returned whatever the cap, up to
  the size limit of one response (4 × max(`max_envelope_size`, 512 KiB)).
- **`RemotePathPolicy::LocalDrive` refuses a path with a component made only
  of dots and blanks**, other than `.` and `..` (`C:\x\LPT1\. `,
  `C:\x\LPT1\a\...`, a component that is a lone space). Windows reads such a
  component as nothing, as `.` or as `..` depending on the code that opens
  the path, so these paths could name a DOS device the policy refuses in its
  plain form. A TAB or a no-break space at the end of the last component is
  now dropped before the device check, like a trailing dot or space
  (`C:\x\LPT1<TAB>`). The rules come from the .NET Framework reference
  source; they were not exercised against a live Windows PowerShell 5.1.
  One real name is refused with the others: a directory named with
  no-break spaces alone, which `RemotePathPolicy::Any` still reaches.
  `RemotePathPolicy::Any` is unchanged.
- **Under `RemotePathPolicy::LocalDrive` the host checks the path too.**
  The policy read the text of a path, which cannot show where a drive
  letter leads: `T:\f.bin` went to the host, and if `T:` was a mapped
  network drive or a `subst` drive on a share there, the host opened the
  share, with the credentials of the session under CredSSP or Basic. The
  transfer scripts now read the type of the drive the path starts with and
  go on only if it is fixed, removable, a CD-ROM or a RAM disk. They then
  resolve the path as .NET does (`[IO.Path]::GetFullPath`) and open it
  only if it is still a path on a drive letter and resolves to itself.
  Otherwise nothing is opened and the call fails with
  `WinrmError::Transfer` (`TransferError::Host`), which quotes the host:
  `RemotePathPolicy::LocalDrive refuses 'T:\f.bin' (drive type 'Network')`.
  The order matters. Resolving a name that holds a `~` looks it up on the
  drive, to expand a short name; reading the type of a drive opened no
  connection to the share (measured for a `subst` drive made on a share,
  on Server 2012 R2 and 2025). The type is therefore read first, and a
  path on a network drive is refused as the caller wrote it, without being
  resolved.
  Resolving is also a second check of device names, after the client's
  list: a name the host resolves to `\\.\name` is refused there. Measured
  on Windows Server 2012 R2, 2016, 2019, 2022 and 2025: a `subst` drive on
  a share and a `net use` drive both have the type `Network`; the device
  names tried (`nul`, `nul.txt`, `con`, `aux:`, `COM1`, `LPT1.x`,
  `CONIN$`) all resolve to a device path on 2012 R2 to 2022, and `nul`
  alone on 2025, where the client's list stays the only check of the
  others. What changes for a caller:
  - a path on a network drive letter needs `RemotePathPolicy::Any`, like a
    UNC path;
  - a drive letter the host does not have fails with the policy's message
    (drive type `NoRootDirectory`), not with .NET's
    `DirectoryNotFoundException`;
  - an upload chunk carries at most 1830 bytes under `LocalDrive`, not
    2000, since the check takes room on each command line: an upload makes
    about 9 % more requests. `RemotePathPolicy::Any` keeps 2000.

  What the check does not cover. A symbolic link or a junction on the host
  is still followed: neither check sees it. And Windows PowerShell
  connects to the network drives the session sees when it starts, as the
  user of the session, so with its credentials under CredSSP or Basic. It
  does so before any script and whatever the path, under either policy and
  for `run_powershell` as well (measured on Server 2012 R2, 2016 and 2025;
  `cmd.exe` does not): the policy keeps a transfer from reading or writing
  a file on such a drive, not the host from connecting to it. Under both
  policies the transfer scripts now stop at their first
  error (`$ErrorActionPreference = 'Stop'`), so the exit code no longer
  depends on which statement failed; no failure is known that the previous
  scripts reported as a success.
- **The CredSSP proxy `CONNECT` request is built in a buffer of its final
  size.** With a long proxy password or host name the buffer grew while it
  was written, which freed its first copy, `Proxy-Authorization` value
  included, without wiping it.
- **The proxy URL is parsed once for routing, not at every decision.** To
  tell whether a request goes through the proxy, the client built a
  `hyper-util` matcher from the proxy URL each time: for a CredSSP request
  of a client that follows the environment's proxies, for an NTLM or
  Kerberos authentication to an `http://` endpoint under a
  `ProxySessionAuth` other than `Allow`, and after a connection error. Each
  build parsed the URL, proxy password included, into copies that were
  freed without being wiped. Each dedicated connection also parsed it
  again for the TLS name of an `https://` proxy. The matcher and that name
  are now read once, with the client. Unchanged: `reqwest` parses the proxy
  URL for each client it builds, one per dedicated connection, and keeps
  what it parsed as long as that client, and `hyper-util` still copies a
  SOCKS user name and password at each routing decision.
- **Raw stderr written while a CLIXML document is open is no longer lost.**
  `powershell.exe` keeps its `<Objs>` document open until it exits, and a
  native command can write to stderr in the meantime. The decoder behind
  `CommandOutput::stderr`, `Shell::receive_next` and `StderrDecoder` skipped
  any text between two records, and read any `<` as the start of a record,
  which it then dropped: after `a < b`, `<stdin>:1: error` or the
  `#< CLIXML` line of a nested `powershell.exe`, the rest of stderr was held
  back and dropped when the command ended (past 16 MiB it was released raw).
  Text reaching stderr could thus hide the errors that followed it.
  Inside a document, CLIXML is now recognised by the bytes `powershell.exe`
  writes: `<S S="` starts a string record, `<Obj S="` an object record,
  `<Objs` the root tag of a document inside this one, and `</Objs>` closes
  the innermost open document. A record must also be well-formed: a `<`
  inside a tag, or a tag other than `</S>` inside a string record, makes its
  bytes text. Everything else passes through. The documents
  `powershell.exe` writes decode as before. What changes for other input:
  - a tag that is none of those (another name, an `<S>` or `<Obj>` that
    names no stream, a lone end tag, a comment) comes out as text instead of
    being dropped, and so does a `<` left unfinished at the end of the
    stream;
  - a record that is not well-formed comes out as text, instead of being
    decoded up to its first `<` or of taking in the records after it;
  - a document inside an open one (nested `powershell.exe`) has its records
    decoded instead of being dropped whole, and its `#< CLIXML` line comes
    out as text;
  - the blank bytes between a record or a root tag and the raw text after
    it are dropped, as they are between two records.

  Raw text that holds a whole well-formed record is still read as that
  record, and an `<Obj S="` that nothing closes still holds what follows
  it.

### Changed

- **The errors are typed by cause** (breaking): `WinrmError` has `Config`,
  `Connection`, `AuthRejected`, `Authentication`, `HttpStatus`, `Protocol`,
  `OutputLimit` and `Internal` where it had `AuthFailed`, `Transfer` holds
  a `TransferError`, `NtlmError` has `Handshake`, `BadSignature` and
  `Session` where it had `InvalidMessage`, and the error enums,
  `AuthMethod` and `EncryptionMode` are `#[non_exhaustive]`. See
  *Upgrading from 2.x*.
- **A pinned certificate that does not match is never retried.** With
  Basic and Certificate it was a `WinrmError::Http`, which
  `max_retries` retried as a connection that could not be opened. It is
  `WinrmError::Authentication`, as with the other methods, and the request
  fails at once. Nothing was sent in either case.
- **With NTLM or Kerberos message encryption, an error status the server
  did not seal keeps its status.** A 503 from HTTP.sys while the WinRM
  service restarts, or a 502 from a proxy, is never sealed. It was an
  `Ntlm` or an `AuthFailed` error with no status; it is
  `WinrmError::HttpStatus`. Its body is still neither parsed nor quoted,
  since nothing shows where it comes from. The same holds for the status:
  over plain HTTP anyone on the path can have written it, and the request
  was delivered, so it may have run. The message says both; retry on such
  a status only what is safe to run twice.
- **An option the HTTP client refuses is a `WinrmError::Config`**, not a
  `WinrmError::Http`: a `user_agent` with a line break, a proxy URL
  `reqwest` does not take. Nothing was sent, and `Http` is now only what
  happens on the network. For a proxy, the message says which one it is
  and quotes neither the URL nor `reqwest`'s error, since both may hold
  the proxy's credentials.
- **The errors of the TLS session inside CredSSP read alike**: they all
  start with `CredSSP inner TLS`, where some started with `ssl configure`
  or `cert DER`. The text of a TLS error, outer or inner, is neutralised
  and bounded like a server's: an outer one can quote the names of the
  certificate.
- **NTLM looks for its challenge in every `WWW-Authenticate` header** of
  the server's 401, not only in the first: a server or a proxy that lists
  another method before `Negotiate` no longer fails the handshake.
- **The message of `WinrmError::Http` gives the reason.** `reqwest` says
  which step failed and for which URL, and leaves the reason to the causes
  of its error, which the message did not show:
  `WinRM HTTP error: error sending request for url (https://srv:5986/wsman)`
  for a refused connection as for a certificate that does not verify. The
  causes now follow, each after `": "`, as in `… (https://srv:5986/wsman):
  client error (Connect): tcp connect error: Connection refused (os error
  111)`. At most eight causes are given, 256 characters of each, with
  control characters neutralised as in a server's text. The error still
  has no `source()`: its causes are in its message, and the `reqwest`
  error is in the variant.
- **A server's SOAP answers are read with an XML parser (`quick-xml`).**
  They were searched for tag-shaped substrings. An answer is now read in one
  forward pass, and an element counts by its name and its place in the
  document: a fault is the first child of the `Body`, with its code and its
  reason at their places inside it; `MessageID` and `RelatesTo` are children
  of the `Header`; the elements of an answer (`ShellId`, `CommandId`,
  `Stream`, `CommandState`, `ExitCode`, `Items`, `EnumerationContext`,
  `EndOfSequence`) are read outside a fault and outside the `Items` of an
  enumeration. Prefixes stay free: namespaces are not resolved. What changes:
  - an answer is read to its end before any of it is returned, and one that
    is not an XML document is refused with `SoapError::ParseError`, where it
    was read as far as the search went: unbalanced or mismatched tags, an
    answer cut short, an empty body, text around the root element, a second
    root element, an entity XML does not define, a DTD. This holds for
    `ShellId` and `CommandId` too: an id that stands before a malformed
    part is no longer returned, so a Create response refused this way
    leaves its shell on the host until the server ends it for being idle;
  - this holds for every operation. The transport refuses a response that
    comes with a success status and is not an XML document, or is a fault,
    whatever was asked. Delete, Signal, Send, Disconnect and Reconnect have
    nothing to read in their answer and took for a success any body in
    which no fault was found. Such an
    error says nothing of the request, which the server may have carried
    out; a `Shell::disconnect` that ends on it deletes the shell, as it does
    for any Disconnect that fails. One case stays as it was: the body of an
    HTTP error that is not XML is not an error of its own;
  - a fault comes first. A response whose fault is read gives that fault
    from every parser, whatever else it holds: a Create or a Command
    response that is a fault and has a `ShellId` in it no longer gives an
    id. A fault that stands after the place where a response stops being a
    document is not read: the response is refused for not being one;
  - the `RelatesTo` that binds a sealed answer to its request is the first
    one of the header, and it is text alone: one that is blank, or that
    holds an element, binds nothing, where the next one that had text was
    taken. The `MessageID` of the request is read by the same rule, which
    every request the crate builds meets;
  - text is decoded: character references, the five predefined entities and
    CDATA sections are resolved, and comments are skipped, in an id, an
    enumeration context, an exit code, a fault code and a fault reason. A
    character reference that names no character reads as U+FFFD. An id or a
    context goes into the next request as the text it decodes to, escaped
    as before: a context the server wrote with `&amp;` goes back with
    `&amp;`, where it went back as `&amp;amp;`. The items of `run_wql` are
    still returned as the server wrote them, and a DTD or an entity in them
    is left there;
  - an id, an enumeration context, a stream and an exit code are text
    alone. An answer where one of them holds an element is refused, where
    the text up to that element was taken;
  - attributes are read as attributes. A `Stream` is named by its `Name`
    wherever it stands among the others and whichever quote it uses, and a
    command is done when a `CommandState` element says so in its `State`,
    where the URI of the `Done` state anywhere in the answer was enough. A
    `Stream` or a `CommandState` whose attributes are not well-formed is
    refused;
  - an element with attributes is read like one without (`ShellId`,
    `ExitCode`, `EnumerationContext`);
  - what a fault holds is the fault's: a `Stream` in its detail is not
    output.

  What is still not checked: that the root element is a SOAP `Envelope` (an
  XML document of another kind, behind a success status, is an answer with
  nothing in it), the characters of a name and of a text (a control
  character a server writes in an id goes into the next request as it is),
  where the XML declaration stands, and the attributes of the elements
  whose attributes are not read. Byte order marks at the start of
  a response are skipped, however many there are.

  New dependency: `quick-xml` 0.42 without its default features
  (`#![forbid(unsafe_code)]`). It brings `memchr`, its one dependency, into
  the build of the library: only the tests depended on it until now, and it
  has `unsafe` code. In `cargo vet` both are exemptions, not audits. The
  CLIXML decoder of stderr does not use `quick-xml` and is unchanged.
- **MSRV raised to 1.100.0** (from 1.99.0). `clippy.toml` and the MSRV job
  follow. CI and the release workflow pin 1.100.0 as well: 1.100 has no
  point release so far. Twelve `map(..).unwrap_or_default()` chains become
  `map_or_default(..)`, which Clippy 1.100 asks for now that the MSRV has
  it; no behaviour change.
- **The `credssp` feature no longer declares `hyper`, `http-body-util` and
  `bytes`.** Nothing in the library has used them since the CredSSP
  transport was rewritten over a raw `tokio-rustls` stream. The three
  crates stay in the dependency tree through `reqwest`, so a build with
  `credssp` compiles the same crates as before. `bytes` stays a
  dev-dependency (`tests/kerberos_kdc.rs`).
- `Cargo.toml` no longer sets `homepage`: it repeated `repository`, which
  Cargo 1.100 warns about.
- `cc` 1.11.1, `smallvec` 1.16.5, `uuid` 1.29.1, `toml_datetime` 1.1.3,
  `toml_edit` 0.25.19 and `winnow` 1.0.5 in the lockfile, with their
  `cargo vet` exemptions; `fuzz/Cargo.lock` follows for the three it has.
  This lockfile only builds this repository.
- `cargo vet` imports the audits that Mozilla, Google, the Bytecode
  Alliance, Embark Studios, ISRG and Zcash publish (`[imports]` in
  `supply-chain/config.toml`). An audit now covers 62 of the 269 crate
  versions of the dependency tree, where each one was an exemption; 207
  exemptions remain (`quick-xml` is one of them). CI still reads no network: `cargo vet --locked` checks
  against `supply-chain/imports.lock`.
- `release.toml` (`cargo-release`) and `cliff.toml` (`git-cliff`) are
  removed: the release procedure uses neither tool (CONTRIBUTING.md,
  "Releasing"), and `release.toml` asked for a publish and a push from the
  maintainer's machine, which that procedure forbids. Neither file was in
  the published crate.
- The unit tests of eighteen more modules move to a file of their own, as
  those of `src/transport.rs` and `src/client.rs` did in 2.1.0
  (`src/soap/parser.rs` to `src/soap/parser/tests.rs`, `src/ntlm/mod.rs` to
  `src/ntlm/tests.rs`, the `layout_tests` of `src/auth/kerberos.rs` to
  `src/auth/kerberos/layout_tests.rs`, and so on): every test module of
  more than 150 lines. Same tests, same names, no API change.
  `sonar-project.properties` leaves these files, and
  `src/auth/credssp/test_server.rs`, out of main-code analysis.
- The coverage gate of CI (95 % of lines) counts less test code. The test
  modules written in a source file counted in that figure, and they are
  covered at nearly 100 %: once the long ones were moved out, the gate read
  94.48 %. The `#[cfg(test)]` helper modules (`src/test_*.rs`,
  `src/auth/credssp/test_server.rs`) now leave the report as well; the
  short test modules that stay in their source file still count.
  Eighteen tests cover library code that no test ran, which brings the
  figure to 96.23 %: the SOCKS5 and `CONNECT` tunnel of CredSSP (each form
  of target and of reply, what SOCKS5 cannot carry, a proxy that closes or
  is absent, an answer that ends past its size cap), a CredSSP round
  answered without a usable token, the answer to the delegation round, the
  query and the server name of the CredSSP endpoint, a Receive on a PSRP
  shell, a refused Disconnect, and malformed `TSRequest`, SPNEGO and
  certificate fields.
- **No `#[allow]` is left in the library but the test exemption at the top
  of `src/lib.rs`, and Clippy now refuses one** (`allow_attributes`,
  `allow_attributes_without_reason`). The two
  module-wide `#![allow(dead_code)]` of `src/asn1.rs` and
  `src/ntlm/crypto.rs` are gone, with what they hid sorted out item by
  item: seven functions that were `pub` in a private module are
  `pub(crate)`; two ASN.1 readers that only the test server and the fuzz
  targets call (`decode_spnego_mech_list_mic`, `extract_subject_public_key`)
  are built for tests and with `__internal` only; two NTLM constants are
  built with `credssp` only; a constant and a helper used by tests alone
  move to the tests. Each exception that remains is an
  `#[expect(..., reason = "...")]`
  under the feature condition where the lint fires, so it warns as soon as
  it is no longer needed. CI lints every combination of the three features
  (`cargo hack clippy --feature-powerset`, 8 runs) instead of two. No API
  change; a build with `credssp` and without `__internal` no longer
  compiles those two readers.
- No function of the library is longer than 100 lines any more, and
  `clippy::too_many_lines` is now a lint of the crate (test code is
  exempt). Six were longer, the longest being the CredSSP handshake (258
  lines). That handshake is now a sequence of named steps: the round that
  posts a token and reads the one that answers, the inner TLS handshake,
  the client proof, the check of the server's, the delegation. The NTLM
  handshake is its negotiate round, the Type 3 that answers the challenge
  and the final request; the Type 3 builder takes a structure instead of
  eleven positional arguments; the CLIXML decoder has one method per mode;
  the transport constructor and the SOCKS5 dial are split the same way.
  The steps that hold the exported session key or the cleartext
  TSCredentials are plain functions, not `async`: the compiler, where a
  comment used to, keeps them out of the state of a future. No behaviour
  change: same requests in the same order, same error messages. The
  debug-only `CREDSSP_DUMP` lines keep their names; `inner_cert_der` now
  comes first.
- `src/auth/credssp.rs` (1 818 lines) is now a module of six files, one per
  part: `endpoint.rs` (the endpoint URL), `tunnel.rs` (the TCP stream,
  direct or through a `CONNECT` or SOCKS5 proxy), `tls.rs` (the TLS
  contexts of a client and the in-memory inner session), `connection.rs`
  (the one HTTPS connection of an exchange), `response.rs` (its HTTP/1.1
  responses) and `handshake.rs` (the handshake, up to the delegation).
  `credssp.rs` keeps `CredSspAuth`. The tests of each part are next to it;
  the exchanges against the in-process acceptor stay in
  `src/auth/credssp/tests.rs`. The code is moved, not rewritten: same
  requests, same error messages, same tests under new paths. Two things
  go: the `#[cfg(feature = "credssp")]` attributes on single items, which
  repeated the gate `src/auth/mod.rs` puts on the module, and the
  `AuthTransport` implementation for a build without the feature, which
  that gate kept from ever being compiled. No API change.
- The NTLM Type 3 builder always exchanges a session key and sets
  `NEGOTIATE_KEY_EXCH` itself. Its branch without a key exchange, where
  the exported key is the session base key, could not be reached (both
  callers set the flag) and is removed. The messages are unchanged.
- **The futures of the client are four times smaller.** With the `credssp`
  feature on, the future of `run_powershell`, `run_command` or
  `download_file` was 30 kB, whatever the authentication method in use: the
  exchange of a request was held in place, sized by its largest route
  (CredSSP), and each wrapper around it (deadline, cleanup) held it once
  more. The exchange is now one heap allocation per request, and the
  largest future of the public API is under 8 kB (x86_64 Linux, every
  feature on). No behaviour change.
- **`clippy::pedantic` is on for the whole crate**, tests included, and CI
  refuses its warnings like the others. What the code does not follow is
  an `#[expect]` with its reason: five, all in the library, two of them
  in the fuzz surface and one that only a build outside Unix needs. Test
  code is exempt from three lints of the group beside `too_many_lines`:
  `similar_names`, `cast_possible_truncation` and `assert_is_empty`. What
  a user of the crate can see of it:
  - `#[must_use]` on two types, `WinrmClientBuilder` (it does nothing
    until `build`) and `Shell` (dropped without `close`, it stays open on
    the server), and on the functions that only return a value:
    `WinrmCredentials::new`, `quote_powershell_string`,
    `encode_powershell_command`, `StderrDecoder::new`, `Shell::shell_id`,
    `Shell::resource_uri` and the accessors of `OutgoingRequest`. Code
    that drops one of these values now gets the compiler's
    `unused_must_use` warning.
  - The library holds no `unwrap`, `expect`, `panic!` or `unreachable!`
    any more. Two were left, on branches nothing can reach: an `expect`
    in `WinrmClientBuilder::build`, now a refusal
    (`WinrmError::Internal`), and an `unreachable!()` after the retry
    loop of the transport, which now ends by its `return`s.
    `clippy::unreachable` joins the lints that keep it so.
  - The proxy route written to the DEBUG log ends with `..`: its `Debug`
    always left the matcher out, and now says so.

### Fixed

- **The reason of a fault is the server's message in two cases where it was
  not.** Windows writes the reason of a fault as
  `<s:Text xml:lang="en-US">`, which the search never matched (it looked for
  a tag without attributes), so the reason came from the `Message` of the
  fault's detail, cut at the first closing tag. A fault whose detail is a
  WMI error (`run_wql` on a class that does not exist) had the reason
  `SOAP fault`: it now has the WMI message. A fault whose message wraps a
  provider fault (`run_wql` with an invalid query) had a reason that began
  with the markup of that provider fault
  (`<f:ProviderFault provider="WMI Provider" ...`): it now has the
  provider's message. The reason is the first message of the fault's detail
  that has text, else the fault's `Reason`, else a SOAP 1.1 `faultstring`.
  The order changes for a server that writes `<s:Text>` without attribute
  and a message in the detail: its reason was the `Text`, it is now the
  message. The faults that read well keep their text (`w:TimedOut`,
  `w:InvalidSelectors`). The parser's tests now read answers captured from
  Windows Server 2012 R2 and 2025 (`src/soap/parser/fixtures/`).
- **An exit code above 2 147 483 647 is no longer reported as `-1`.**
  Windows writes the exit code of a command as an unsigned 32-bit number:
  `3221225477` for a process that ends on an access violation
  (`0xC0000005`), `4294967294` for `exit -2`. Such a number does not fit the
  `i32` of `CommandOutput::exit_code`, so it was dropped with a warning and
  the command reported `-1`, the value of a command whose exit code the
  server did not give. It is now the `i32` with the same bits
  (`-1073741819`, `-2`), which is what `std::process::ExitStatus::code`
  returns on Windows and what `%ERRORLEVEL%` shows.
  `ReceiveOutput::exit_code` follows. Windows Server 2012 R2 and 2025 both
  write it so; the answer of the latter is now a fixture of the parser's
  tests.

### Documentation

- CredSSP is validated on four generations of Windows Server, not one: the
  live tests named `credssp` (the handshake and a command, a large
  response, the `CONNECT` and SOCKS5 tunnels, a request a `before_send`
  hook refuses, a command that prints nothing) pass against Server 2016,
  2019, 2022 and 2025. The README, the crate documentation,
  `AuthMethod::CredSsp` and `Cargo.toml` said "Server 2025; not yet
  exercised on other host generations". Server 2012 R2 stays out: its
  HTTPS listener shares no cipher suite with `rustls`, and those tests skip
  there. The feature keeps its "experimental" label.
- README: the `credssp` section names `openssl-sys` 0.9.118, the version in
  the lockfile since 2.1.0, which builds against LibreSSL up to 4.4. The
  `WinrmConfig` table gains the five fields it left out (`codepage`,
  `working_directory`, `env_vars`, `user_agent`, `idle_timeout_secs`), and
  the feature list names CredSSP, WQL queries and the timeout and
  cancellation variants. The contributing commands are those of
  CONTRIBUTING.md, and the section links it and SECURITY.md.
- README, comparison table: pywinrm encrypts messages with NTLM, Kerberos
  and CredSSP, not only with its `credssp` extra, and the Go library is
  `masterzen/winrm`, which streams the output of a command. The table gains
  a CredSSP row.
- `docs/validation/live-matrix.md` said that `add_root_certificates_pem`,
  `platform_roots` and the terminate that `Shell::run_command` sends when
  it gives up came with 1.5.0, a version that was never published: they
  shipped in 2.0.0. A note at its top says that the document is a snapshot
  from before 2.0.0.
- This file linked 1.0.0 and the 0.x versions to tags that do not exist.
  The 0.x versions were never tagged or published; 1.0.0 now links its tag.
- The bug report form offers CredSSP as an authentication method.
- Every public method that sends a request has an `# Errors` section (32
  of them), and the documentation of `WinrmClient` lists once the errors
  any request can return ("Errors of a request"), which the sections link
  to.
- The description and the example of `Shell::start_command` were attached
  to `start_command_with_id` by mistake: they are back on their method.
- Identifiers are in code font throughout the documentation.

## [2.1.0] - 2026-11-12

The MSRV moves to 1.99.0, four examples join `examples/basic.rs`, and the
lockfile is refreshed. No API change.

### Changed

- **MSRV raised to 1.99.0** (from 1.98.0). `clippy.toml` and the MSRV job
  follow. CI and the release workflow pin 1.99.1, which fixes a
  miscompilation of FFI `bool` return values on x86_64 in 1.99.0: prefer it
  to build this crate.
- The unit tests of `src/transport.rs` and `src/client.rs` move to
  `src/transport/tests.rs` and `src/client/tests.rs`: same tests, same
  names, no API change.
- Three SOAP envelope builders that only their own tests called are removed
  (`disconnect_shell_request`, `reconnect_shell_request`,
  `send_input_request`). The `_with_uri` builders the client calls stay, and
  the tests now call those: no API change. `__fuzz::send_input_request`
  takes the resource URI, so `fuzz_soap_envelope` checks it too (`__internal`
  surface, not covered by SemVer).
- `uuid` 1.29.0 and `webpki-roots` 1.0.11 in the lockfile (Dependabot #32 and
  #33), with their `cargo vet` exemptions. This lockfile only builds this
  repository: a crate that depends on winrm-rs resolves `webpki-roots`
  (`>= 1.0.6`) in its own. Where that resolves to 1.0.11, two eMudhra roots
  that Mozilla withdrew are gone, "emSign Root CA - C1" and "emSign ECC Root
  CA - C3", and none is added. With `use_tls`, a server whose certificate
  chains only to one of them no longer verifies; trust its CA with
  `WinrmClientBuilder::add_root_certificates_pem`, or use
  `platform_roots(true)`.
- `openssl` 0.10.82 (feature `credssp`) and 29 transitive crates move to
  newer compatible versions in the lockfile, with their `cargo vet`
  exemptions. `utf_types` 1.0.0 comes in through `utf8_iter` 1.1.0, and
  `fuzz/Cargo.lock` follows. As above, this lockfile only builds this
  repository. The memory-safety fixes of `openssl` 0.10.82 are in calls this
  crate does not make, and the two panics `der` 0.8.3 fixes are behind
  features (`real`, `ber`) that are off here. The `icu_*` 2.4.0 data is
  Unicode 18: it is what `idna` reads when a non-ASCII host name is checked.

### Added

- **Four examples**, next to `examples/basic.rs`: `auth_methods` (NTLM,
  Basic, Kerberos, Certificate and CredSSP, with the three ways to trust the
  listener's certificate), `streaming` (`open_shell`, `start_command`,
  `receive_next`), `file_transfer` (upload, a check on the host through
  `quote_powershell_string`, download) and `timeout_cancel`
  (`run_powershell_with_timeout`, and `run_powershell_with_cancel` on
  Ctrl+C). The README lists them under *Runnable examples*.

### Documentation

- The header of `examples/basic.rs` said that a self-signed listener
  certificate can be given to `WINRM_CA` only if it is a CA certificate. It
  is the opposite, as the rustdoc of `add_root_certificates_pem` says: only
  if it is not one.
- SECURITY.md lists 2.1.x as the supported line. Security fixes ship for the
  latest minor only, so 2.0.x gets none from this release on, and 2.1 needs
  Rust 1.99.0 or later.

## [2.0.1] - 2026-11-01

The library code is held to the restriction lints, and `hmac` leaves the
dependency tree. No API change.

### Changed

- **`hmac` is no longer a dependency of the library.** The NTLM code
  computes HMAC-MD5 itself, so that it can wipe the pad blocks; the `hmac`
  crate only served as the reference of its tests. It moves to the
  dev-dependencies, and `hmac`, `ctutils` and `cmov` leave the dependency
  tree of crates that use winrm-rs.
- **The library code is held to the restriction lints.** `unwrap_used`,
  `expect_used`, `panic`, `unimplemented`, `indexing_slicing`,
  `arithmetic_side_effects` and `as_conversions` are now rejected in library
  code by CI (test code is exempt). The NTLM Type 2 parser, RC4, the ASN.1
  decoder behind CredSSP and the SOAP parser's text and attribute helpers
  read server input through checked access instead of indexes and offset
  sums; they accept and reject the same inputs as 2.0.0. Each invariant that
  remains is stated in a reasoned `#[expect]`.

## [2.0.0] - 2026-10-25

HTTPS with a validated certificate becomes the default, and environment
proxies, UNC transfer paths and interactive PowerShell become opt-in;
`NtlmSession` leaves the public API. The release also carries the hardening
and fixes made since 1.4.1. Read *Upgrading from 1.x* first.

### Upgrading from 1.x

Each entry below is a change that can break a program written for 1.x, in
the order most programs meet them. `### Changed` lists every change in
behaviour, these included, each with its migration.

#### HTTPS on port 5986 is the default; `WinrmConfig::port` is `Option<u16>`

Before (1.x): `WinrmConfig::default()` meant plain HTTP on port 5985, and
`port` was a `u16`.

After (2.0): `WinrmConfig::default()` connects over HTTPS (`use_tls = true`)
with the certificate validated. `port` is `Option<u16>`: `None` (the default)
means 5986 with `use_tls` and 5985 without, and
`WinrmConfig::effective_port()` returns the port in use. `WinrmConfig::http()`
and `WinrmConfig::https()` set it to `Some(5985)` and `Some(5986)`. When a
client left on `port: None` cannot connect to 5986 and no proxy applies, a
WARN says that a host with only the stock HTTP listener needs
`WinrmConfig::http()`.

Migration: a host that has only the stock HTTP listener (what
`Enable-PSRemoting` creates) needs `WinrmConfig::http()`, the 1.x default
(plain HTTP on 5985). An explicit port becomes `Some(..)`. A struct literal
on `..WinrmConfig::http()` that sets `use_tls: true` must set `port` too, or
it keeps 5985.

```rust
use winrm_rs::WinrmConfig;

// 1.x
// let config = WinrmConfig::default(); // plain HTTP, 5985
// let config = WinrmConfig {
//     port: 5986,
//     use_tls: true,
//     ..Default::default()
// };

// 2.0: keep plain HTTP on the stock listener
let config = WinrmConfig::http();
// or, in a struct literal
let config = WinrmConfig {
    operation_timeout_secs: 120,
    ..WinrmConfig::http()
};

// 2.0: explicit port
let config = WinrmConfig {
    port: Some(5986),
    ..WinrmConfig::default()
};

// 2.0: read the port in use
let port: u16 = config.effective_port();
```

Plain HTTP does not authenticate the server (see the Security section of
`WinrmConfig`); prefer `WinrmConfig::https()` with a certificate the client
trusts.

#### Environment proxies are opt-in

Before (1.x): `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` were
read for every client whose `WinrmConfig::proxy` was unset, CredSSP aside
(it connected directly).

After (2.0): they are read only by a client built with
`WinrmClientBuilder::use_env_proxy(true)`; CredSSP then follows them too
(`http://` and `socks5://` only). `WinrmConfig::proxy` applies as before, and
CredSSP now goes through it too. `WinrmClientBuilder::ignore_env_proxy`, the
inverse of `use_env_proxy`, is deprecated (`ignore_env_proxy(false)` turns
the environment on).

Migration: a client that must reach WinRM through the environment's proxy
calls `use_env_proxy(true)`, or sets `WinrmConfig::proxy`.

```rust
// 1.x: environment proxies read unless WinrmConfig::proxy was set
// 2.0
let client = WinrmClient::builder(config)
    .credentials(creds)
    .use_env_proxy(true) // only if the host is reached through that proxy
    .build()?;
```

#### `WinrmConfig::proxy` is an `Option<SecretString>`

Before (1.x): `proxy: Option<String>`.

After (2.0): `proxy: Option<SecretString>` (`winrm_rs::SecretString`,
re-exported from `secrecy`). The proxy URL can hold credentials: the copy
held by `WinrmConfig` and by the proxy route is wiped on drop, and `Debug`
shows the URL with its user info redacted.

Migration: wrap the URL with `SecretString::from`.

```rust
use winrm_rs::{SecretString, WinrmConfig};

// 1.x: proxy: Some("http://proxy:8080".to_string()),
let config = WinrmConfig {
    proxy: Some(SecretString::from("http://proxy:8080")),
    ..WinrmConfig::https()
};
```

#### Basic over HTTPS with `accept_invalid_certs = true` is refused

Before (1.x): the client built; only the general `accept_invalid_certs` WARN
was logged.

After (2.0): building the client fails with `WinrmError::AuthFailed`: the
password would go to a server whose certificate is not verified.

Migration: set `accept_invalid_certs = false` and either pin the listener
certificate by SHA-256 fingerprint or trust its CA.

```rust
use winrm_rs::{AuthMethod, WinrmClient, WinrmConfig};

let config = WinrmConfig {
    auth_method: AuthMethod::Basic,
    accept_invalid_certs: false, // was true in 1.x
    ..WinrmConfig::https()
};

// Self-signed listener: pin its certificate
let client = WinrmClient::builder(config.clone())
    .credentials(creds.clone())
    .pin_server_certificate_sha256("<64 hex digits>")
    .build()?;

// Listener signed by an internal CA: trust that CA
let client = WinrmClient::builder(config)
    .credentials(creds)
    .add_root_certificates_pem("ca.pem")
    .build()?;
```

#### Transfers accept only drive-absolute remote paths

Before (1.x): any remote path that passed the length and control-character
checks was accepted, UNC and WebDAV paths included.

After (2.0): the default `RemotePathPolicy::LocalDrive` accepts only a drive
letter, `:`, then `\` or `/` (for example `C:\data\a.txt`), and refuses a
path whose last component, after resolving `.` and `..`, is a DOS device name
(`CON`, `NUL`, `COM1`, `LPT1`, ...). UNC, WebDAV and device paths, `\\?\`
long paths, relative paths and device names fail with `WinrmError::Transfer`
before anything is sent.

Migration: a program that reaches shares on purpose, typically a CredSSP
double-hop, builds the client with `RemotePathPolicy::Any`. Only the builder
can choose: `WinrmClient::new` always uses the default.

```rust
use winrm_rs::{RemotePathPolicy, WinrmClient};

let client = WinrmClient::builder(config)
    .credentials(creds)
    .remote_path_policy(RemotePathPolicy::Any)
    .build()?;
```

#### `run_powershell` starts PowerShell non-interactive

Before (1.x): PowerShell started without `-NoProfile -NonInteractive`.

After (2.0): `WinrmClient::run_powershell`, `run_powershell_with_timeout`
and `run_powershell_with_cancel`, and `Shell::run_powershell` and
`Shell::run_powershell_with_cancel`, start PowerShell with `-NoProfile
-NonInteractive`: profile scripts do not run and a prompt fails at once
instead of waiting for input. The transfer methods now always use these
flags too.

Migration: a script that relies on a profile, or that prompts, needs the
builder switch. `WinrmClient::new` clients always use the flags.

```rust
let client = WinrmClient::builder(config)
    .credentials(creds)
    .non_interactive_powershell(false) // 1.x launch
    .build()?;
```

#### `NtlmSession` is removed

Before (1.x): `NtlmSession`, the NTLM sealing primitive the client uses
internally, was public.

After (2.0): it is gone. The client seals messages itself and no public API
takes or returns it.

Migration: none for `WinrmClient` users. Code that drove `NtlmSession`
directly has no replacement in this crate.

#### Building a client no longer installs ring as the process-wide provider

Before (1.x): building a client installed the `ring` rustls provider as the
process-wide default when none was installed yet.

After (2.0): with no `tls_provider` call, the client uses the provider the
application installed, else a private `ring` provider; it never installs one.
Application code that relied on winrm-rs for the default, such as its own
rustls configs built from the process default, now panics or fails.

Migration: install the provider you want at start-up, or choose the provider
for the client explicitly with `WinrmClientBuilder::tls_provider`.

```rust
use winrm_rs::TlsProvider;

// At start-up, if your own code needs a process-wide default
// (aws_lc_rs or another provider works as well):
let _ = rustls::crypto::ring::default_provider().install_default();

// Or choose per client:
// TlsProvider::Ring: a private ring provider; the process default is neither
//   read nor installed.
// TlsProvider::ProcessDefault: the installed default; build fails with
//   AuthFailed when there is none.
let client = WinrmClient::builder(config)
    .credentials(creds)
    .tls_provider(TlsProvider::ProcessDefault)
    .build()?;
```

### Security

- NTLM: the UTF-16 password copy, the NT and NTLMv2 hashes, the session base
  key and the random session key are now wiped from memory after use. The wire
  output is unchanged.
- CredSSP builds `TSCredentials` in a single buffer that is wiped after sealing
  and is never reallocated. The cleartext `TSCredentials` and the exported
  session key are no longer held across network rounds. The 1.1.1 entry
  overstated what was wiped: the intermediate DER and UTF-16 copies were freed
  without being wiped.
- The `SSLKEYLOGFILE`, `CREDSSP_DUMP`, `CREDSSP_DEBUG`, `CREDSSP_FIXED_CC`,
  `CREDSSP_FIXED_RSK` and `CREDSSP_FIXED_NONCE` environment variables are
  honoured only by debug builds that enable the internal `__internal` feature.
  Since 1.1.1 they depended on debug assertions alone, which follow the build
  profile of the application using winrm-rs, so its debug and test builds
  honoured them. `SSLKEYLOGFILE`, `CREDSSP_DUMP` and `CREDSSP_FIXED_NONCE`
  exist only with the `credssp` feature. The other three are on the default
  NTLM path. The fixed-value parsers no longer panic on odd-length or
  non-ASCII values.
- **Command text no longer reaches debug spans.** The spans of
  `execute_command`, `run_command`, `run_command_with_timeout` and `run_wql`
  recorded the command, its arguments and the WQL query, and
  `run_powershell`'s encoded script appeared through `run_command`'s span.
  They now record `args_len`, `query_len` and, for `run_powershell` and
  `run_powershell_with_timeout`, `script_len`. This replaces the 1.3.0 advice
  to keep `winrm_rs` at `info`: `debug` no longer carries command content,
  and `trace` logs SOAP bodies only when the client opts in (see Changed).
  The crate docs gain a *Logging* section.
- Kerberos: a sealed answer must have a zero extra count (EC) and a security
  header whose length matches its rotation count (RRC), as Windows always
  sends. An unrotated token (RRC 0) in a 60-byte header, which older versions
  accepted, is now refused.

### Changed

- **Downloads create new files owner-only and replace existing ones
  atomically.** On Unix, on filesystems that store Unix modes, a file
  created by `download_file` / `download_file_with_timeout` is now mode 0600
  (it was 0666 minus the umask): `chmod` it if other users or services must
  read it. An existing file is replaced through a temporary file and a
  rename, so a failed local write no longer truncates it, except in the
  cases listed on `download_file` (a hard-linked file, a read-only
  directory, an owner that cannot be kept); it keeps its mode without the
  set-user-ID and set-group-ID bits and, when possible, its owner and group,
  but it gets a new inode and loses ACLs and extended attributes. A symbolic
  link at the destination is now refused instead of written through. In a
  sticky, world-writable directory such as `/tmp`, an existing file owned by
  neither the current user nor the directory's owner is refused, whatever
  the `fs.protected_regular` setting.
- NTLM: the AUTHENTICATE message's workstation name now comes from
  `HOSTNAME`, `/proc/sys/kernel/hostname` (Linux) or `COMPUTERNAME` (Windows):
  its first label, ASCII letters, numbers, `-` and `_` only, upper-cased and
  cut to 15 characters. On other systems it is empty unless `HOSTNAME` is
  exported. The crate no longer runs the `hostname` program.
- Server text quoted in errors (the `code` and `reason` of `SoapError::Fault`,
  quoted HTTP bodies, remote stderr in transfer errors) is trimmed and kept on
  one line. Tabs and line breaks become spaces, and other control and
  bidirectional formatting characters are written as `\u{..}` escapes. The
  `code` and `reason` fields hold the neutralised text.
- Debug logs print shell and command ids quoted and escaped (`shell_id="…"`).
- CredSSP requests wait for a per-host connection slot like the other
  connection-bound methods, so concurrent calls no longer open an unbounded
  number of connections. They count against the same limits (32 per host, 128
  per client), and a CredSSP request holds its slot for its whole exchange.
  A caller that ran more than 32 CredSSP requests at once against one host now
  sees the excess wait for a slot, for at most `operation_timeout_secs + 10`
  seconds before `WinrmError::Timeout`. To migrate, spread the load over
  several hosts or clients, or run fewer requests at once; the `before_send`
  hook now runs after the slot is taken.
- **A WARN for NTLM over plain HTTP.** Building a client with
  `AuthMethod::Ntlm` and `use_tls = false` (`WinrmConfig::http()`, the 1.x
  default) logs one WARN, target `winrm_rs::ntlm_over_http`: over plain HTTP,
  NTLM does not authenticate the server and its handshake can be relayed, or
  recorded to guess the password offline; sealing protects only the SOAP
  bodies. Nothing is refused. To silence it alone, add
  `winrm_rs::ntlm_over_http=error` to the filter.
- Kerberos: the ticket request runs on a thread of tokio's blocking pool, not
  on the thread of the calling task. On a Windows client it therefore uses the
  process's credentials, not an impersonation the caller set on its own
  thread.
- **`upload_file` and `download_file` start Windows PowerShell by its full
  path.** They run `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe
  -NoProfile -NonInteractive`: profile scripts no longer run before each
  chunk, and their output no longer breaks downloads. Only the crate's own
  transfer scripts are affected; they never relied on a profile. A profile
  that customises the remote session no longer applies to `upload_file` or
  `download_file`.
- The plain-HTTP half of the next entry: with `use_tls = false` and
  `accept_invalid_certs`, an `https://` proxy must now prove it holds its
  certificate's key, as the WinRM server must since 1.4.1. The plain-HTTP TLS
  configuration is now built by the crate rather than by reqwest.
- **`accept_invalid_certs` no longer turns off verification of an `https://`
  proxy's certificate.** The proxy leg is verified with the trusted roots,
  including those added with `add_root_certificates_pem` and `platform_roots`.
  For the old behaviour use
  `WinrmClientBuilder::danger_accept_invalid_proxy_certs(true)`.
- **CredSSP needs an authenticated HTTPS server.** CredSSP refuses
  `accept_invalid_certs = true`: building a client with `AuthMethod::CredSsp`
  and that flag now fails with `WinrmError::AuthFailed`. CredSSP delegates
  your password and carries no channel binding to the HTTPS connection.
  Migration: set `accept_invalid_certs = false` and either pin the listener
  certificate with `pin_server_certificate_sha256` or trust its CA with
  `add_root_certificates_pem`. The CredSSP connection now uses the client's
  TLS verifier, custom CA and pin included, instead of its own.
- **A host must be bare.** A host with a scheme, user info, a path or a port
  (`win01:5985`, `http://win01/wsman`, `user@win01`) used to be cut down to the
  bare name with a WARN. It is now refused with `WinrmError::AuthFailed` before
  anything is sent. Migration: pass the host alone, and set the port in
  `WinrmConfig::port`.
- **A host must be in the form the URL parser keeps.** A host the URL parser
  would rewrite is refused with `WinrmError::AuthFailed`, with the form it
  would use: short or octal IPv4 forms (`10.1`, `010.0.0.1`), fullwidth
  characters, an ideographic full stop, decomposed accents, and a bracketed
  IPv6 literal not in its RFC 5952 form (`[0:0::1]`); an IPv4-mapped or
  IPv4-compatible literal (`[::ffff:10.0.0.1]`, `[::10.0.0.1]`) is refused
  with its dotted-quad form. Migration: pass the form in the error.
- **Basic over plain HTTP needs `encryption: EncryptionMode::Never`**, the
  explicit consent that the password and every SOAP body travel in cleartext.
  Without it, building the client fails with `WinrmError::AuthFailed`.
  Migration: set `encryption: EncryptionMode::Never` to keep Basic over HTTP,
  or move to HTTPS.
- **`EncryptionMode::Always` with Basic, Certificate or CredSSP is refused**
  when the client is built. It sealed nothing before. Migration: use
  `EncryptionMode::Auto`.
- **The operating system's proxy settings (Windows registry, macOS
  configuration) are never read**, whatever features other crates enable in
  `reqwest` or `hyper-util`. Environment proxies are read only on request
  (see the `use_env_proxy` entry below). Migration: if your requests reached
  WinRM only through the OS proxy, set `WinrmConfig::proxy`, or set
  `HTTP_PROXY` / `HTTPS_PROXY` and build the client with
  `use_env_proxy(true)`.
- **`WinrmConfig::proxy` with a scheme that no proxy supports (`ftp://`) is
  refused** when the client is built, with `WinrmError::AuthFailed`. It used
  to go direct. Migration: use an `http://`, `https://`, `socks4://`,
  `socks4a://`, `socks5://` or `socks5h://` proxy URL, or leave
  `WinrmConfig::proxy` unset to connect directly.
- On a client that reads the environment (`use_env_proxy(true)`), a proxy
  environment variable whose non-empty value is not a usable proxy URL is
  ignored with a WARN. Migration: none; fix or unset the variable to silence
  the WARN.
- A client for plain HTTP built with `use_env_proxy(true)` that may follow a
  proxy from the environment logs a WARN when it is built, with the proxy's
  credentials redacted. Migration: none; set `WinrmConfig::proxy`, or leave
  `use_env_proxy` off, to silence it.
- `before_send` is consulted once a request holds its connection slot (NTLM
  and Kerberos, except over plain HTTP with `EncryptionMode::Never`, and
  CredSSP), so the slot wait no longer ages an approval (it could add up to
  `operation_timeout_secs + 10` s); on a new connection the handshake still
  runs between the approval and the request. Under saturation a refusal is
  reported only when a slot frees, and a request that gets no slot within
  `operation_timeout_secs + 10` s fails with `WinrmError::Timeout`, not
  `Cancelled`, without calling the hook. A request whose host is invalid no
  longer calls the hook. Migration: where a hook refusal is expected under
  load, handle `WinrmError::Timeout` as well as `Cancelled`; to stop a
  request still waiting for a slot, drop the call's future.
- CredSSP connects through `WinrmConfig::proxy` (HTTP `CONNECT` or SOCKS5
  tunnel) instead of connecting directly. An `https://` or `socks4://` proxy
  is refused for CredSSP when the client is built. The outer TLS still runs
  end-to-end with the host under the client's verifier, and
  `connect_timeout_secs` now covers the proxy handshake too. CredSSP reads
  the proxy environment variables only on a client built with
  `use_env_proxy(true)` (see below). Migration: for CredSSP, use an
  `http://` or `socks5://` proxy, or unset `WinrmConfig::proxy` to keep
  connecting directly.
- NTLM: the client now checks that the server's Type 2 negotiates Unicode,
  NTLMv2 session security and 128-bit (and, when sealing, signing, sealing,
  key exchange and the NetBIOS names), refusing anything weaker and any Type 2
  that sets the anonymous or datagram flag, and no longer echoes server-only
  flag bits into the Type 3. A Type 2 whose TargetInfo lies outside the
  message is refused instead of read as empty. Migration: none for Windows
  servers, which negotiate all of these; a server or proxy that answers with
  fewer flags must be configured to negotiate them (NTLMv2 session security
  with 128-bit keys; signing, sealing and key exchange for sealed traffic).
- `Shell::run_command` (and `Shell::run_powershell`, `upload_file`) now tells
  the command to terminate when it reaches `max_output_bytes` or its
  `2 * operation_timeout_secs` deadline, instead of leaving it running. The
  terminate sent after a completed command is bounded by
  `min(operation_timeout_secs, 10)` s (at least 1 s) and no longer discards
  the output when the deadline passes during it. Migration: a command that must outlive the
  deadline belongs in `Shell::start_command` and `Shell::receive_next`, which
  are not bounded.
- `run_powershell` and `Shell::run_powershell` (and their `_with_timeout` /
  `_with_cancel` forms) start
  `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` instead of
  whatever `powershell.exe` the working directory or `PATH` resolves to.
  Migration: a caller who needs another PowerShell, such as the 32-bit one,
  runs its full path (for example
  `%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`) through
  `run_command` with `-EncodedCommand`.
- **SOAP bodies are no longer logged by default.** At `trace` the transport
  now logs body lengths (`body_len`, `response_len`). This also covers
  psrp-rs payloads (PSRP fragments, `send_input` data including
  `PSCredential` and `SecureString` values), which reached logs only
  through these traces. Migration: a caller who reads the bodies from the
  traces builds the client with `WinrmClientBuilder::log_soap_bodies(true)`.
- Building a client no longer installs ring as the process-wide rustls
  provider. The client uses the application's provider when one is installed,
  else a private ring provider. Migration: an application that relied on
  winrm-rs installing it must now call `CryptoProvider::install_default`
  itself, or its own rustls configs built from the process default panic or
  fail.
- `NtlmSession` is removed from the public API. It was the crate's internal
  NTLM sealing primitive; the client seals messages itself and no public API
  takes or returns it. The sealing session the client keeps per connection
  enforces its call order: `sign_mech_list_mic` resets the client RC4
  keystream only when it is the first client operation; any error, such as a
  failed unseal or mechListMIC check, makes every later call fail; sequence
  numbers no longer wrap: the message that carries `u32::MAX` goes out and
  the call after it fails. Its keys and RC4 state are wiped when it drops.
  Migration: none for `WinrmClient` users; code that drove `NtlmSession`
  directly has no replacement.
- `run_powershell` starts PowerShell with `-NoProfile -NonInteractive` by
  default, so profile scripts do not run and a prompt fails at once. Scripts
  that rely on a profile, or that prompt, call
  `.non_interactive_powershell(false)` on the builder (builder only;
  `WinrmClient::new` clients always use the flags).
- Transfers accept only drive-absolute remote paths by default
  (`RemotePathPolicy::LocalDrive`): UNC, WebDAV and device paths, `\\?\` long
  paths and relative paths are refused before anything is sent. Migration:
  callers that reach shares on purpose, typically a CredSSP double-hop, build
  the client with `.remote_path_policy(RemotePathPolicy::Any)`; the builder
  is the only way to choose, since `WinrmClient::new` has no knob.
- Environment proxies are opt-in. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`
  and `NO_PROXY` are read only by a client built with
  `WinrmClientBuilder::use_env_proxy(true)`, and CredSSP then follows them
  too (`http://` and `socks5://` only). `ignore_env_proxy` is deprecated;
  `ignore_env_proxy(false)` still turns them on. Migration: call
  `use_env_proxy(true)` to keep the 1.x behaviour.
- Basic over HTTPS with `accept_invalid_certs = true` is refused when the
  client is built: the password would go to a server whose certificate is
  not verified (1.x built it with only the general `accept_invalid_certs`
  WARN). Migration: pin the listener certificate
  (`pin_server_certificate_sha256`) or trust its CA
  (`add_root_certificates_pem`) and set `accept_invalid_certs = false`.
- `WinrmConfig::default()` connects over HTTPS to port 5986, certificate
  validated. Migration: a host with only the stock HTTP listener (what
  `Enable-PSRemoting` creates) needs `WinrmConfig::http()`, or
  `..WinrmConfig::http()` in a struct literal; a failed connection to the
  defaulted HTTPS port logs a WARN that says so.
- `WinrmConfig::port` is `Option<u16>`; `None` (the default) means 5986 with
  `use_tls`, 5985 without. Migration: `port: 5986` becomes
  `port: Some(5986)`, and a read of the port in use calls
  `WinrmConfig::effective_port()`.
- `WinrmConfig::proxy` is an `Option<SecretString>`, since the proxy URL
  can hold credentials. Migration: import `winrm_rs::SecretString` and
  build it with `SecretString::from(url)`. The copy held by `WinrmConfig`
  and by the proxy route is wiped on drop.
- `RemotePathPolicy::LocalDrive` also refuses DOS device names (`CON`,
  `NUL`, `COM1`, `LPT1`, ...) as the last path component after resolving
  `.` and `..`, with or without an extension. Migration:
  `RemotePathPolicy::Any` accepts them.
- `EncryptionMode::Auto` seals NTLM and Kerberos messages over HTTPS when
  `accept_invalid_certs` is set, as it does over plain HTTP, so an
  unverified server never receives a request body in clear. Migration: a
  Kerberos realm without AES keys (only RFC 4121 tokens are accepted), or a
  Windows client whose Kerberos sealing fails, sets `EncryptionMode::Never`
  (the 1.x HTTPS behaviour); pinning the listener certificate or trusting
  its CA and leaving `accept_invalid_certs` false relies on TLS alone.

### Added

- CredSSP logs the OpenSSL version used for its inner TLS at `debug` level
  (target `winrm_rs::credssp`); the README documents the host OpenSSL
  dependency.
- **`WinrmClientBuilder::tls_provider`** chooses the rustls crypto provider.
  `TlsProvider::Ring` uses a private ring provider and never reads or installs
  the process-wide default. `TlsProvider::ProcessDefault` uses the provider
  the application installed and fails to build when there is none. Without
  it, the client uses the process-wide provider when one is installed, else
  a private ring provider (see Changed).
- **`WinrmClientBuilder::add_root_certificates_pem` and `platform_roots`**:
  trust an internal CA, or the operating system's certificate store, for the
  HTTPS listener, the CredSSP outer TLS and an `https://` proxy, without
  `accept_invalid_certs`.
- **`WinrmClientBuilder::pin_server_certificate_sha256`**: accept the listener
  only by its certificate's SHA-256 fingerprint (self-signed listeners,
  connections by IP), on the HTTPS transport and the CredSSP outer TLS,
  without `accept_invalid_certs`. With `use_tls = true`, a host that has the
  name of an `https://` proxy is refused while a pin is set.
- `WinrmClientBuilder::danger_accept_invalid_proxy_certs` turns off
  verification of an `https://` proxy's certificate; the WinRM server stays
  verified. Building a client with it set logs a WARN when an `https://`
  proxy applies to its endpoints. With `use_tls = true`, a host that has the
  name of an `https://` proxy is refused while it is set.
- `WinrmClientBuilder::ignore_env_proxy(bool)`, deprecated from the start:
  the inverse of `use_env_proxy`, which replaces it (`ignore_env_proxy(false)`
  reads the environment).
- `ProxySessionAuth` and `WinrmClientBuilder::proxy_session_auth`.
- `ProxySessionAuth::Require` refuses NTLM or Kerberos to an `http://`
  endpoint through a forwarding `http://` or `https://` proxy that does not
  announce `Proxy-Support: Session-Based-Authentication` (RFC 4559 section
  6); `ProxySessionAuth::RequireWhenUnsealed` refuses only
  `EncryptionMode::Never` there and logs a WARN for sealed requests. Kerberos
  reads the header from an unauthenticated request per endpoint, repeated
  until the server answers it with 401. The default, `Allow`, checks nothing
  and keeps the 1.x behaviour.
- **`WinrmClientBuilder::before_send_with`**, with `OutgoingRequest` and
  `RequestKind`: a `before_send` hook that sees each request's host (as the
  URL uses it), WS-Management action, kind and attempt number, for per-host
  quotas and kill switches. `before_send` is unchanged; the last of the two
  calls wins.
- `WinrmClientBuilder::ntlm_workstation` sets the workstation name sent in the
  NTLM `AUTHENTICATE` message, for accounts restricted to named workstations.
  The name is reduced as the detected one is (first label, ASCII letters,
  digits, `-` and `_`, upper-cased, 15 characters at most). It applies to
  `AuthMethod::Ntlm`; without it, the detected name is sent as before.
- `WinrmClient::run_wql_with_timeout` and `WinrmClient::run_wql_with_cancel`
  bound or stop a WQL enumeration.
- `RemotePathPolicy` and `WinrmClientBuilder::remote_path_policy`. With
  `RemotePathPolicy::LocalDrive`, the transfer methods accept only
  drive-absolute remote paths and refuse UNC, WebDAV and `\\.\` / `\\?\`
  device paths before anything is sent. `LocalDrive` is the default (see
  Changed); `Any` keeps the 1.x behaviour.
- `quote_powershell_string`: quote a value as a PowerShell single-quoted
  literal, for passing untrusted values to `run_powershell` scripts.
- `WinrmClientBuilder::non_interactive_powershell(bool)`: whether
  `run_powershell` scripts start with `-NoProfile -NonInteractive`. On by
  default (see Changed); `false` restores the 1.x launch.
- `WinrmClientBuilder::log_soap_bodies(true)` logs every SOAP body at
  `trace`, target `winrm_rs::wire`, in plaintext. For debugging only.
  Clients built with `WinrmClient::new` cannot turn it on; use the builder.
- `WinrmConfig::https()` (HTTPS on 5986, NTLM, certificate validated) and
  `WinrmConfig::http()` (plain HTTP on 5985, the 1.x default).
  `WinrmConfig::default()` is now HTTPS on 5986 (see Changed).
- `WinrmClientBuilder::use_env_proxy(bool)`.
- `WinrmConfig::effective_port()`: the port a configuration connects to.

### Fixed

- NTLM: the AUTHENTICATE message now builds its own `TargetInfo` AV list
  (channel binding, target name, flags, single EOL) instead of copying the
  server's bytes. For a conformant Windows challenge the bytes are unchanged.
- NTLM over HTTPS now sends a MIC, `MsvAvFlags`, the target name, this
  machine's workstation name and a zero LM response, as NTLM over HTTP
  already did.
- A sealed or Kerberos-over-TLS request now stays on its authenticated
  connection instead of occasionally racing onto a fresh one and failing with
  401: once the handshake has completed, the dedicated client opens no new
  connection (it may during the handshake). A connection the server closed
  while idle is now re-authenticated once, when the closure is seen before
  the request is sent, instead of failing.
- Parsing a Receive response takes time linear in its size.
- Decoding PowerShell CLIXML on stderr takes time linear in the record size,
  however the server slices it.
- An unparseable `ExitCode` is logged as a 32-character excerpt.
- `run_wql` reads the end of the enumeration, and every response is checked
  for a SOAP fault, from elements rather than from text: item text that
  mentions `EndOfSequence` or `Fault>` no longer ends a query early or turns
  a page into an error.
- A very large `operation_timeout_secs` no longer panics, or wraps to a short
  timeout, when the client is built or in `Shell::run_command`.
- `run_command` and `run_powershell` (with their `_with_timeout` and
  `_with_cancel` forms), `Shell::run_command`, the file transfers and
  `run_wql` wait before polling again when the server answers three or more times in a row, at
  once, with nothing (50 ms doubling to 1 s). An exit code without the Done
  state counts as nothing.
- CredSSP now requires the server's final SPNEGO token to carry
  `accept-completed` and a `mechListMIC`, as RFC 4178 §5 requires once the
  client has sent one. Windows sends both on every version after Server 2003.
  A malformed `negoTokens` field is now an error instead of being read as
  absent.
- CredSSP works with a host given as a bracketed IPv6 literal or an
  internationalised name: the TLS server name, the TCP connection and the SPN
  now come from the endpoint URL, parsed as for the other methods.
- CredSSP applies `connect_timeout_secs` (TCP connect and TLS handshake) and
  `operation_timeout_secs` (+ 10 s per HTTP exchange) like the other methods;
  a deadline is `WinrmError::Timeout`.
- CredSSP builds its TLS configuration and its OpenSSL context once per client
  instead of once per request, so the system CA bundle is no longer read for
  every request. An OpenSSL setup error now fails `WinrmClient::new` instead of
  the first request.
- CredSSP reads each response strictly by its `Content-Length`: a chunked,
  compressed or unframed response, or a short body, is now an error instead
  of being misread. CredSSP requests send `Accept-Encoding: identity`, and
  send `WinrmConfig::user_agent` (default `winrm-rs/<version>`) like the
  other methods.
- **`client_cert_pem` / `client_key_pem` values that look like key material
  are never printed.** These fields take file paths. A value holding PEM text
  or a long base64 string was echoed in full by `WinrmConfig`'s `Debug` output
  and by the construction error. Both now show a placeholder. Real paths are
  still shown.
- Host strings are escaped in log fields. A control character in a host passed
  to the client (a line break, an ANSI sequence) can no longer start a new log
  line or recolour one.
- A client that talks to several hosts no longer lets one host's slow requests
  hold up another's. Dedicated connections (sealed NTLM/Kerberos, NTLM and
  Kerberos over HTTPS) allow 32 exchanges in flight per host and 128 per
  client, instead of 32 per client. Signal and Delete requests get 8 more per
  host of their own, so clean-up never waits behind data requests. For fleets,
  one client per host is still the recommendation.
- Opening an authenticated connection (the NTLM or Kerberos handshake before a
  sealed request, or before Kerberos over HTTPS) is bounded as a whole by
  `operation_timeout_secs + 10` seconds, not per round trip. A slower
  handshake fails with `WinrmError::Timeout`, and nothing has been sent at
  that point.
- Idle authenticated connections are kept per host: up to 8 per host and 32
  per client. Traffic to one host no longer closes another host's connections,
  which would then have to authenticate again.
- Kerberos: the ticket request to the KDC runs on tokio's blocking pool, at
  most 32 at a time per client, and fails with `WinrmError::Timeout` after
  `operation_timeout_secs + 10` seconds. It no longer blocks an async worker
  thread.
- Kerberos: the service principal now names the host the connection goes to
  (IDN, short or octal IPv4 and IPv6-literal endpoints). ASCII host names are
  unchanged.
- `upload_file` to a long remote path no longer fails with a command line over
  the Windows limit: the chunk size now shrinks to fit the path.
- `upload_file` of an empty local file now creates or truncates the remote
  file. It used to send nothing and return `Ok(0)`, leaving any previous
  remote content in place.
- `upload_file` deletes its shell when a chunk fails or times out. It used to
  return without deleting it, so failed uploads used up `MaxShellsPerUser`
  until the server's idle timeout. The Delete is bounded by
  `operation_timeout_secs` (at most 10 s).
- File transfers no longer block the async runtime on local file I/O. The read
  of `upload_file`'s local file and the downloads' local write ran on the
  async worker thread; they now run on tokio's blocking pool, so a slow disk
  or a FIFO no longer stalls other tasks and a deadline around `upload_file`
  fires.
- `open_psrp_shell` XML-escapes `creation_xml_b64` like every other value it
  puts in the envelope (valid base64 is unchanged).
- A shell opened with `open_psrp_shell` is handled as a PowerShell shell
  whatever its resource URI; `reconnect_shell` treats a resource URI as
  PowerShell when it has a `/powershell` path segment, in any case (a URI that
  only contains `powershell` elsewhere now gives a `cmd` shell).
- NTLM sealing no longer panics in debug builds after 2^32 messages on one
  connection; the call after the message that carries `u32::MAX` fails (see
  the `NtlmSession` entry under Changed).
- `NtlmError::InvalidMessage` is also returned for NTLM messages with
  oversized or out-of-range fields: a Type 3 field longer than a 16-bit
  length can hold is refused instead of being truncated.
- `WinrmConfig::proxy` is checked when the client is built. A value that lost
  a slash (`socks5h:/proxy:1080`, `socks5h//proxy:1080`) used to become an
  `http://` proxy on a host named after the scheme. It is now refused, with an
  error that does not repeat the credentials, and so is a scheme that no
  proxy supports (see Changed).
- **A plain-HTTP client builds on a host without a system CA bundle.**
  reqwest loaded the operating system's roots for plain-HTTP clients (they
  are used only for an `https://` proxy) and failed to build when that store
  was empty. The client now falls back to the built-in Mozilla roots.
- Decoding PowerShell CLIXML on stderr now finds the document when raw stderr
  text arrives between the `#< CLIXML` marker and `<Objs`; error records were
  returned as raw XML. A `#< CLIXML` line alone on its line, with no document
  after it, is now returned after the text that follows it.

### Documentation

- The README quick start and `examples/basic.rs` now use HTTPS (`WinrmConfig::https()`).
- The `AuthMethod::CredSsp` documentation, `Shell::disconnect`,
  `idle_timeout_secs`, the `credssp` feature description and the README now
  say that the target receives the delegated password, and what to do to
  limit how long it keeps it.
- `WinrmConfig` gains a Security section on the default transport.
  `EncryptionMode` states what sealing does not protect, and why the server
  must keep `AllowUnencrypted = false`. The README gains *Choosing a
  transport*.
- Proxies: which environment variables and OS settings apply, what a
  forwarding proxy means for NTLM and Kerberos over plain HTTP, how proxy
  credentials travel, and which proxy CredSSP uses. `WinrmClient`: one
  `wsmv:SessionId` per client, sent to every host.
- `AuthMethod::Kerberos`, the README and SECURITY.md say that over plain HTTP
  the authentication is not bound to the connection and can be relayed, and
  what prevents it (HTTPS, `AllowUnencrypted = false`).
- Transfer docs say what the paths reach. `upload_file` and `download_file*`
  gain a `# Security` section: under `RemotePathPolicy::Any` the remote path
  may be a UNC, WebDAV or `\\.\` / `\\?\` device path reached with delegated
  credentials under CredSSP or Basic, upload content is on the remote command
  line, and
  `upload_file` reads through a symbolic link while `download_file` refuses
  one (see Changed). `run_powershell` says that its script text is on the
  command line.
- The command-running methods say how `args` reach the host (one `cmd.exe`
  command line, unquoted), and `working_directory` and `env_vars` say how
  they affect which program runs. `run_powershell` says when the host's
  PowerShell profile scripts run.
- `AuthMethod::Certificate` and the README say that the client's private key
  stays in process memory, unwiped, inside `rustls` and `ring`.
  `CommandOutput` says that `stdout` and `stderr` are returned as the command
  wrote them, and `Shell::receive_next` how to pace a polling loop.
- `before_send_with` documents a kill switch that still lets `Signal` and
  `Delete` through, so running commands and PSRP pipelines can be stopped,
  and `Shell::disconnect` documents its Delete fallback under a refusing hook.
- `WinrmClientBuilder::build` and `WinrmClient::new` gain an `# Errors`
  section listing the configurations refused when the client is built, and
  the *Host strings* section of `WinrmClient` says which host forms are
  accepted. The crate-level *Logging* section lists the WARNs the client
  logs.

## [1.4.1] - 2026-10-24

Security fixes for `accept_invalid_certs` and for remote file paths; PSRP
callers can now stop a running pipeline.

### Security

- **`accept_invalid_certs` still requires the server to hold its
  certificate's key.** `NoVerifier`, the verifier used with
  `accept_invalid_certs = true`, accepted the TLS 1.2 / 1.3 handshake
  signature without checking it. A party in the middle could therefore
  present the real server's (public) certificate without its private key.
  NTLM and Kerberos channel binding, computed from that certificate, then
  matched the real server, and the authentication could be relayed to it.
  The signatures are now verified on the HTTPS transport, on the Kerberos
  pinned connections and on the CredSSP outer TLS. NTLM and Kerberos channel
  binding therefore hold under `accept_invalid_certs`. CredSSP has no channel
  binding (see the `AuthMethod::CredSsp` documentation). Reported and fixed by
  Etienne Saimond.
- **Remote file paths are quoted with every PowerShell single quote.**
  `upload_file`, `download_file` and `download_file_with_timeout` now also
  double U+2018, U+2019, U+201A and U+201B, which PowerShell treats as single
  quotes too. Before this, a remote path containing one could end the quoted
  literal early.

### Changed

- **With `accept_invalid_certs`, listener certificates the verifier cannot
  use are refused.** Checking the handshake signature parses the
  certificate, which refuses X.509 v1 and v2, an unknown critical extension,
  RSA keys under 2048 or over 8192 bits, P-521 keys, and differing inner and
  outer signature algorithms. These were accepted before. Re-issue such a
  certificate (`New-SelfSignedCertificate` creates X.509 v3 RSA-2048 by
  default).
- The crate tarball no longer includes `tests/vagrant/`.

### Fixed

- **`Shell::signal_ctrl_c` stops a PSRP pipeline.** On a PSRP shell the Signal
  carried the `cmd` `ResourceURI` and the `cmd` Ctrl+C code, so the server
  answered `InvalidSelectors` ("the shell was not found") and the pipeline
  went on running. It now goes to the shell's PowerShell `ResourceURI` with
  the PSRP code of MS-PSRP 3.1.5.3.9 (`.../powershell/signal/crtl_c`, spelled
  that way by the protocol), the only one for which PowerShell's WSMan plugin
  stops a command instead of closing it. A `cmd` shell is unchanged. Checked
  live against Windows Server 2025: the signal is accepted and the pipeline
  stops. Found from psrp-rs (muchiny/psrp-rs#35). Like every request, the
  signal goes through a `before_send` hook; a hook that refuses it leaves the
  pipeline running.

### Documentation

- **`WinrmClientBuilder::before_send`** now states what the hook counts (SOAP
  messages, and the HTTP requests behind each one for every authentication
  method), that a refusal also blocks the Signal and Delete that would stop a
  running command, how long an approval may precede its request, and that one
  hook covers every host of the client. Its example quota no longer re-opens
  after 2^32 refused calls, and is now a tested doctest.
- `Shell` rustdoc says that dropping a shell does not delete it on the server;
  call `Shell::close`.
- `WinrmConfig::max_output_bytes` says what each API does when the cap is
  reached: `Shell::run_command` returns the error and leaves the command
  running.
- `AuthMethod::CredSsp` lists the `WinrmConfig` settings CredSSP does not apply
  yet (timeouts, proxy, user agent, retries); the docs of those fields, and the
  README proxy lines, say so too.
- `WinrmConfig::port` no longer claims to follow `use_tls` (it never did):
  set the HTTPS port, usually 5986, together with `use_tls = true`.
- `AuthMethod::Ntlm` states that over plain HTTP NTLM does not authenticate
  the server and its handshake can be relayed.
- SECURITY.md: supported versions, and a scope that covers every security
  property the documentation promises.

## [1.4.0] - 2026-10-22

Adds a hook to meter or refuse each request before it is sent.

### Added

- **`WinrmClientBuilder::before_send`**: a hook called before every SOAP
  request the client sends, and before each retry, for every authentication
  method. Returning `false` refuses the request: nothing is sent and the call
  fails with `WinrmError::Cancelled`. Lets a caller meter or stop the
  requests a high-level call issues. Based on a proposal by @mwd102 (#4).

## [1.3.0] - 2026-10-22

Every public feature run against live Windows hosts (Server 2025, Server
2012 R2, and a Server 2025 domain controller for Kerberos), and the defects
that turned up, fixed. `docs/validation/live-matrix.md` names the live test
behind each result.

### Upgrading from 1.2.x

The public API only grows (no item removed or changed in signature), but
behaviour changes in ways callers can see, so this is a minor release, not
a patch. One line each; the sections below give
the details.

- A `w:TimedOut` fault on Receive is now an empty poll, not
  `WinrmError::Soap`: silent commands keep running instead of failing.
- `WinrmClient::run_command`, `run_powershell` and `download_file` have no
  overall time limit any more; bound them with `run_command_with_timeout`,
  `run_powershell_with_timeout`, `download_file_with_timeout`, or stop them
  with `run_command_with_cancel` / `run_powershell_with_cancel`.
- `Shell::run_command` on a silent command ends in
  `WinrmError::Timeout(2 * operation_timeout_secs)` (it used to fail with the
  `TimedOut` fault after one `operation_timeout_secs`).
- An HTTP 500 carrying a SOAP fault is `WinrmError::Soap` for Certificate,
  Kerberos and CredSSP too (it was `AuthFailed`).
- NTLM over HTTP now really seals (`EncryptionMode::Auto`): one handshake
  per connection, at most 32 exchanges in flight per client, up to 8 idle
  connections kept 60 s; it fails closed and never re-sends a request, and
  several failures that were `AuthFailed` are now `WinrmError::Ntlm`.
- NTLM over HTTPS runs on dedicated connections (TLS session resumption
  off; more than 32 at once wait, then `Timeout(operation_timeout_secs +
  10)`); its channel binding follows RFC 5929, so a server certificate
  signed with Ed25519 or an unknown algorithm is now refused.
- Kerberos (`--features kerberos`): `Auto` seals over HTTP (an RC4-only
  realm needs `EncryptionMode::Never`), `Always` seals inside HTTPS too;
  over HTTPS each connection is authenticated once after an unauthenticated
  probe, with the server's AP-REP required, the certificate pinned and a
  channel binding; a sealed answer must name its request in `RelatesTo`.
- `AuthMethod::Certificate` really authenticates now; `use_tls = false` is
  `AuthFailed` at construction, and a bad certificate or key file (not a
  regular file, over 1 MiB, bad PEM, mismatched key) is `AuthFailed` there
  too (it was `Http`, or no error).
- `max_retries` retries connection errors only (before anything was sent),
  for every method.
- Response bodies are capped at `4 * max(max_envelope_size, 512 KiB)`
  (2 MiB by default); a larger one is `SoapError::ParseError`.
- A host that is not a host name (`win01?x`, `win 01`, `win01\x`) is
  refused with `AuthFailed("invalid host ...")` before anything is sent.
- PowerShell stderr: warning, verbose and debug records now come through
  (`WARNING: `, `VERBOSE: `, `DEBUG: `), every XML entity and `_xHHHH_`
  escape is decoded (control characters included), records stream as they
  complete, and `max_output_bytes` counts stderr bytes as received, before
  decoding.
- `run_command_with_cancel` / `run_powershell_with_cancel` now terminate
  the command and delete the shell on cancellation.
- `WinrmConfig`'s `Debug` output redacts the proxy userinfo and the
  `env_vars` values.
- New public API: `StderrDecoder`, `WinrmClient::receive_output_raw`,
  `WinrmClient::run_command_with_timeout`, `run_powershell_with_timeout`,
  `download_file_with_timeout`.

### Added

- **`StderrDecoder`**, re-exported from the crate root: the stateful
  PowerShell CLIXML stderr decoder that `run_command`, `run_powershell`,
  `Shell::run_command` and `Shell::receive_next` use, for callers that poll
  Receive themselves. Keep one per command, `push` each poll's raw stderr,
  `finish` after the last one. It implements `Debug` (buffered length only)
  and `Default`.
- **`WinrmClient::receive_output_raw`** (was crate-private): `receive_output`
  with stderr exactly as the server sent it, to feed a `StderrDecoder`.
  `receive_output` itself still decodes each response on its own, so a
  CLIXML document split across responses comes back partly raw there.
  Asked for in #1.

- **Total deadline for the one-shot calls:**
  `WinrmClient::run_command_with_timeout`, `run_powershell_with_timeout` and
  `download_file_with_timeout`, each taking a `timeout: Duration`. When it
  elapses (shell creation and polling included; empty `TimedOut` polls do not
  extend it) the command gets a terminate signal and the remote shell is
  deleted, both best effort, and the call returns `WinrmError::Timeout(secs)`
  with `timeout` rounded up to whole seconds (at least 1; `Duration::ZERO`
  returns at once and sends nothing). A deadline that passes while the shell
  is being created waits for Create's answer and deletes that shell. Every
  clean-up request is bounded to `operation_timeout_secs` (at most 10 s). A
  deadline that passes after the command has finished is ignored and its
  output returned. The shell is released on success, error and expiry;
  dropping the future cannot delete it, as for `run_command`. Additive: no
  `WinrmConfig` field was added.
- **Kerberos message encryption** (`--features kerberos`, MS-WSMV 2.2.9.1).
  Under `EncryptionMode::Auto` over HTTP, or `Always`, every SOAP body is
  wrapped with the Kerberos context of its connection (`gss_wrap_iov`,
  confidentiality on) and sent as `multipart/encrypted`, so a server with
  `AllowUnencrypted = false` is reachable over HTTP. The context is set up on
  a dedicated connection by a request with an empty body carrying the
  AP-REQ; its answer must carry the server's AP-REP (mutual
  authentication), which completes the context. The wrap token is sent in
  the layout Windows SSPI uses (the 28-byte trailer rotated into the 60-byte
  header, RRC = 28), the buffers pyspnego 0.12.1 sends with MIT krb5
  (`_gss.py` `wrap_winrm`: `wrap_iov` with header, data and padding, no
  trailer buffer); the MIME protocol is
  `application/HTTP-SPNEGO-session-encrypted`, since the tokens go under the
  `Negotiate` HTTP scheme (`HTTP-Kerberos-session-encrypted` gets HTTP 415).
  Only RFC 4121 (CFX) sealed wrap tokens are accepted, which in practice
  means AES session keys: an RC4 context produces RFC 4757 tokens and fails
  the call (a realm that only has RC4 worked before under `Auto` over HTTP
  and now needs `EncryptionMode::Never`). Fail-closed rules as for
  NTLM sealing: no plaintext fallback, a sealed request is never resent (a
  401 included), the answer must be a sealed wrap token from the server that
  unwraps and has the announced length, the response size cap applies, and a
  failure discards the connection. WinRM sends every Kerberos answer with
  sequence number 0, and cross-krb5 negotiates no replay or sequence
  detection, so the Kerberos session itself detects no replay: a sealed
  answer must name the request's `MessageID` in `RelatesTo` (a request
  without one is not sent), and a sealed request replayed on the same
  authenticated connection by an active attacker is not detected.
  Validated live against a Server 2025 domain controller with `AllowUnencrypted = false`
  (`kerberos_sealed_with_allow_unencrypted_false`: `whoami`, a 200 KB upload
  and download round trip with 322 sealed requests on one connection and one
  authentication, a silent command whose `TimedOut` faults come back sealed),
  and inside HTTPS with `Always`: a TLS-terminating relay in
  `always_seals_inside_tls_seen_by_a_relay_with_dc_cbt_none` sees every SOAP
  body sealed (5 of 5, Kerberos and NTLM), and none under `Auto`.
  Windows clients: the SSPI branch of cross-krb5 (`cfg(windows)`) is not
  compiled locally nor tested live; the `kerberos-windows` CI job builds and
  lints it on Windows; a Windows client using `--features kerberos` with `Auto` now
  seals over HTTP, and `EncryptionMode::Never` is the way back if that fails.
- **Kerberos channel binding over HTTPS** (RFC 5929 `tls-server-end-point`).
  Kerberos over HTTPS now runs on dedicated connections authenticated once:
  an unauthenticated request with an empty body (the probe) learns the
  endpoint's certificate (Windows answers 401 and closes that connection),
  the binding is computed for that certificate, and the certificate is then
  pinned in the dedicated client's verifier for the client's whole life:
  the connection that carries the AP-REQ, and every later one, must present
  that same certificate or its TLS handshake fails before any HTTP byte is
  written; once pinned, a handshake for any other server name is refused
  too, except the configured `https://` proxy's own leg. The pin applies to
  the server name `reqwest` actually uses: the host of the parsed endpoint
  URL (IDN as punycode, `10.1` as `10.0.0.1`, `win01?x` as `win01`); a host
  that yields no valid TLS server name cannot be pinned and is refused
  before the AP-REQ. Every answer on such a connection is also checked
  against the pinned certificate.
  The server's AP-REP is required; later requests on the connection carry
  no `Authorization` header. A server whose certificate defines no channel
  binding hash (Ed25519, unknown signature algorithm) is refused (fail
  closed), as NTLM over TLS already did. Not protected:
  `EncryptionMode::Never` over plain HTTP (no TLS, no binding, AP-REP
  optional). Validated live: `CbtHardeningLevel = Strict` accepts it
  (`kerberos_over_https_with_dc_cbt_strict`, `Auto` and `Always`); a
  TLS-terminating relay is refused by the server under `Relaxed` and
  `Strict` (`kerberos_channel_binding_through_a_tls_relay_is_refused`); and
  a relay that passes the probe through and terminates the next connection
  fails at the client's TLS handshake, nothing sent
  (`kerberos_channel_binding_split_relay_fails_at_the_handshake`, also under
  `Strict`).

### Fixed

- **A host such as `win01?x`, `win01\x`, `win 01` or `win01#x` was accepted
  and mis-routed.** The endpoint URL is `scheme://HOST:PORT/wsman`, so the
  host ended the authority early: the configured port landed in the query
  and the request went to the scheme's default port. Every request now
  refuses a host that is still not a host name once the scheme, userinfo,
  path and port have been stripped (as before) with `WinrmError::AuthFailed`
  ("invalid host ..."), before anything is sent. Accepted: ASCII letters,
  digits, `-`, `_` and `.`, non-ASCII names (punycode), and bracketed IPv6
  literals. A port after a bracketed literal (`[::1]:5985`) is now stripped
  like any other instead of producing a broken URL. (No dedicated error
  variant: `WinrmError` is not `#[non_exhaustive]`.)
- **An unencrypted Kerberos request refused for lack of encryption gave an
  opaque `AuthFailed("HTTP 500 Internal Server Error: ")`.** Windows answers
  an HTTP 500 with an empty body when it requires encrypted messages
  (`AllowUnencrypted = false`). Over HTTP, that answer to an unsealed
  Kerberos request (`EncryptionMode::Never`) now says so and points at
  `EncryptionMode::Auto`/`Always` or HTTPS
  (`kerberos_unsealed_with_allow_unencrypted_false_is_a_clear_error`).
- **`EncryptionMode::Always` with Kerberos silently sent plaintext.** The
  mode applied to NTLM only; it now seals Kerberos too (see `### Added`).
- **Retry backoff overflowed for `max_retries >= 58`** (`100 * 2^attempt`
  ms): it now saturates.
- **`WinrmClient::run_command_with_cancel` / `run_powershell_with_cancel`
  leaked the remote shell on cancellation.** They only dropped the call in
  flight, so the command kept running and the shell stayed on the host until
  its idle timeout (7200 s by default). They now share the lifecycle of the
  `*_with_timeout` calls: on cancellation the command is told to terminate,
  the shell is deleted (both best effort, bounded to `operation_timeout_secs`,
  at most 10 s each) and `WinrmError::Cancelled` is returned, as before. A
  cancellation during shell creation waits for Create's answer and deletes
  that shell; one that arrives after the command has finished is ignored and
  the output is returned. Dropping the future still cannot delete the shell.
  Validated live against Server 2025 (`Start-Sleep 600` cancelled after 3 s
  leaves no shell).
- **`AuthMethod::Certificate` never authenticated (always HTTP 401).** Two
  defects, both on the path: the transport installed its rustls config with
  `with_no_client_auth()`, which made `reqwest` drop the client identity, so
  no certificate was presented in the TLS handshake; and requests carried no
  `Authorization` header, while WinRM only maps the client certificate when
  it gets `Authorization:
  http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual`
  (MS-WSMV). Over HTTPS the rustls config is now built with the certificate
  chain from `client_cert_pem` and the key from `client_key_pem`
  (`PRIVATE KEY` / PKCS#8, `RSA PRIVATE KEY` / PKCS#1 or `EC PRIVATE KEY` /
  SEC1; unencrypted keys only), and every Certificate request sends that
  header. Server-certificate verification and channel binding are unchanged.
  A path that is not a regular file or is over 1 MiB, a file with no
  certificate or no key, an encrypted key, malformed PEM, or a key rustls
  rejects (unsupported, or not matching the certificate) is now a
  `WinrmError::AuthFailed` at construction that names the file and never
  quotes its contents (it used to be a `WinrmError::Http` builder error, or
  no error at all for a mismatched key). The PEM text buffers are wiped after
  parsing. Validated live against Server 2025 with a mapped certificate
  (whoami returns the mapped account) and an untrusted one (401).
- **A command silent for longer than `operation_timeout_secs` failed with a
  `TimedOut` fault.** The server answers a Receive that finds no output within
  `OperationTimeout` with the WS-Management fault `w:TimedOut`, which means
  "nothing yet, poll again". It was returned as `WinrmError::Soap`, so
  `run_command`, `run_powershell` and `Shell::run_command` failed on any
  command quiet for 60 s (the default), such as `Start-Sleep 75`. Measured on
  Server 2025. `WinrmClient::receive_output` and `Shell::receive_next` now
  return an empty, not-done `ReceiveOutput` for that fault, and every polling
  loop carries on; the fault is matched on its local part, whatever namespace
  prefix the server uses. Any other fault is still an error, and so is a
  `TimedOut` fault on a request other than Receive. `Shell::run_command` still
  ends in `WinrmError::Timeout(2 * operation_timeout_secs)` once its total
  deadline is reached, whether or not the command was chatty. Callers that
  already treated the fault as "poll again" (psrp-rs) keep working.
  Every auth method now hands an HTTP 500 that carries a SOAP fault back as
  `WinrmError::Soap` (Certificate, Kerberos and CredSSP returned it as
  `WinrmError::AuthFailed`, so the fault never reached this handling), and
  the NTLM-sealed path unseals the fault first (see the next entry).
  Validated live against Server 2025 (`operation_timeout_secs = 15`, a
  command silent for 20 s completes) over Basic (HTTP), NTLM over HTTP with
  the default sealing, Certificate (HTTPS) and CredSSP (HTTPS), and Kerberos
  (HTTP) against a `winrm.test` domain controller
  (`silent_command_completes_over_kerberos`, 22 s).
- **NTLM message sealing never worked: with the default
  `EncryptionMode::Auto` over HTTP, and with `EncryptionMode::Always`, every
  request after the first went out in plaintext.** `seal_body` put a CRLF
  between the sealed payload and the closing `--Encrypted Boundary--`;
  Server 2025 answers such a request with HTTP 400, which the transport took
  for an expired session: it re-authenticated on a new connection and
  replayed the request unsealed. The framing now follows what Windows sends
  and pypsrp builds (closing boundary right after the payload), and
  `unseal_body` reads it the same way (it expected a CRLF Windows does not
  send). Windows also seals the HTTP 500 fault of a sealed request; the
  transport now unseals it before looking for the fault, so a `TimedOut`
  fault is an empty poll on the same sealed session instead of a
  re-authentication and a plaintext replay of the Receive. Measured on
  Server 2025 through a recording forwarder: a silent 20 s command made 14
  `Negotiate` requests before (every sealed request rejected), 2 now (one
  handshake), with every later request sealed. The bench allows unencrypted
  traffic (`AllowUnencrypted = true`), which is why the plaintext fallback
  went unnoticed. See also the `### Security` entry: the remaining plaintext
  paths are gone too.
- **PowerShell stderr lost text or leaked raw CLIXML.** Measured on Server
  2025: a large stderr arrives as the `#< CLIXML` marker alone in one Receive
  response, then the `<Objs>` document cut mid-tag, even mid-escape, across
  the next ones. Each slice was decoded on its own, so the marker slice
  decoded to nothing and the rest came through as raw XML. `run_command`,
  `run_powershell`, `Shell::run_command` and `Shell::receive_next` now keep
  one decoder per command across polls. It decodes each record (`<S>`
  element) as soon as it is complete and buffers only the record still
  arriving, so a document of any size decodes and `Shell::receive_next`
  returns records while the command runs, although powershell.exe closes its
  `<Objs>` document only when it exits. powershell.exe buffers its stderr
  itself (measured on Server 2025: blocks of about 6 KiB, the rest at exit),
  so a few small errors still arrive only when the command ends. A single
  record longer than 16 MiB is given up on and released raw, and so is the
  rest of that document (it is no longer decoded; a later marker at the
  start of a line opens a new one). `Shell::receive_next` keeps at most 32
  such decoders, so a `Shell` holds at most 32 x 16 MiB of undecoded stderr
  in the worst case. Several documents after one marker, and a marker
  doubled by nested PowerShell, all decode. `WinrmClient::receive_output`
  decodes each response on its own; use `receive_output_raw` with a
  `StderrDecoder` to decode across polls. Reported, with the analysis of
  both failure modes, by @ol-etienne-saimond in #1.
- **Warning, verbose and debug records were dropped** from CLIXML stderr; only
  error records were kept. They now come through with the console prefixes
  `WARNING: `, `VERBOSE: ` and `DEBUG: `. Progress and information records
  are still skipped (`Write-Host` text already reaches stdout).
- **XML entities were left encoded** in decoded stderr (`2&gt;$null`), and
  only four `_xHHHH_` escapes were understood. All entities, numeric
  references and `_xHHHH_` escapes, surrogate pairs included, are decoded.
  A signed (`&#+65;`) or NUL (`&#0;`) numeric reference stays as written.
- **Server text in error messages is bounded.** `download failed: …` and
  `upload chunk N failed: …` quoted the whole remote stderr, and a CredSSP
  answer with a bad status line quoted that line (up to 1 MiB): they now
  quote at most 512 characters and give the full size, like the other
  errors that quote a server body.
- **A CredSSP `WWW-Authenticate` header with a non-ASCII character before
  the `CredSSP` scheme panicked** (`ɐ CredSSP …`): the scheme was found in
  an uppercased copy whose byte offsets differ. It is now found with ASCII
  case folding.
- **Parsing an element out of a response was quadratic** in the number of
  opening tags without a closing tag (20 000 in 1 MiB took over 20 s in a
  debug build); it is now linear.

### Changed

- **Behaviour change: `EncryptionMode` applies to Kerberos**
  (`--features kerberos`). `Auto` (the default) now seals Kerberos over HTTP,
  where SOAP bodies used to cross in plaintext; `Always` seals inside HTTPS
  too; `Never` keeps the old plaintext behaviour over HTTP. Sealed Kerberos
  runs on the dedicated connections NTLM sealing uses (one context per
  connection instead of one per request; at most 32 exchanges in flight, 8
  idle connections kept 60 s). Kerberos-sealing errors are
  `WinrmError::AuthFailed("Kerberos message encryption: ...")` (the error
  enum has no Kerberos variant). A context whose session key is not an AES
  one (RC4) cannot seal and fails the call. Unsealed Kerberos (HTTPS under
  `Auto`, or `Never`) is unchanged.
- **`EncryptionMode::Always` with Basic, Certificate or CredSSP is now
  stated to do nothing, and logged.** Those methods never seal: `Always`
  is accepted (as before) and Basic over plain HTTP still sends the
  credentials and the bodies in plaintext. The client now logs a WARN at
  construction when `Always` is set with one of them, and the
  `EncryptionMode::Always` rustdoc and the README say so.
- **Sealed-request error texts name the method**: "HTTP 401 to a sealed
  NTLM request on an authenticated connection ...", "server answered a
  sealed NTLM request without sealing ...", "the server closes the
  connection right after NTLM authentication ..." (same variants as
  before). The 401 text now names both causes: the server closed an idle
  connection, or the client's pool sent the request on a fresh,
  unauthenticated connection.
- **Kerberos over HTTPS authenticates once per connection** instead of once
  per request (see channel binding under `### Added`), one extra
  unauthenticated request per new connection, and now requires the
  server's AP-REP. Later requests depend on staying on the authenticated
  connection (a lost one fails the request with a 401 error, not resent);
  measured with a 20 KB upload then a 200 KB download over HTTPS, 10 runs
  per cell: 10 of 10 on current-thread and multi-thread runtimes with 0 or
  4 yields, always exactly 2 TCP connections (probe and authenticated
  one). Only `EncryptionMode::Never` over plain HTTP keeps a
  context per request (AP-REP checked when present, not required).
- **Pool race on dedicated connections: mitigated, not closed.** `hyper`
  hands a connection back to its client's pool from a task of its own; a
  sealed request sent before that task ran went out on a new,
  unauthenticated TCP connection and failed with an HTTP 401 (fail-closed:
  error, not resent). Measured against the DC with `AllowUnencrypted =
  false`, a 20 KB upload then a 200 KB download, 10 runs per cell: on a
  current-thread runtime 0 of 10 passed without yields and 10 of 10 with 4,
  for Kerberos and NTLM alike; on a multi-thread runtime 10 of 10 with 0 or
  4. With `AllowUnencrypted = true` no run failed (5 Kerberos and 2 NTLM
  download runs, and 80 large-output runs over every method, runtime and
  yield count), which is why NTLM, always measured against the 2025 bench
  (`true`), never showed it: the trigger is the server's timing, not the
  method. New live test
  `sealed_download_after_upload_stays_on_its_connection_allow_unencrypted_false`.
  A dedicated exchange now yields to the runtime 4 times before sending (the
  number is empirical); pinning one `hyper` connection per dedicated
  connection would close the race and is not done (it needs a Cargo change).
- **Behaviour change: NTLM-sealed requests fail closed** (see `### Security`).
  A server that answers sealed requests with an error used to get the
  request again in plaintext after a fresh handshake, which worked when it
  allowed unencrypted traffic; the call now fails instead. What you see: an
  HTTP error answer that is not sealed gives `WinrmError::Ntlm(..)` ("server
  answered a sealed NTLM request without sealing: HTTP <status> (<n>
  bytes)"); a sealed answer that does not unseal (framing, signature,
  sequence) gives `WinrmError::Ntlm(..)` (it was `AuthFailed`); a sealed
  4xx/5xx other than a SOAP fault gives `AuthFailed("HTTP <status>:
  <excerpt>")`; an HTTP 401 on a sealed request gives `WinrmError::Ntlm(..)`
  ("... session is no longer valid (usually the server closed an idle
  connection); the request was NOT resent ... retry the call if it is safe
  to run again"), not `AuthFailed`: it is not a credentials error (bad
  credentials fail the handshake). The next request authenticates a new
  connection; an answer with `Connection: close` already makes the client
  drop that connection, so it does not get to the 401.
  Use HTTPS (sealing is then off under `EncryptionMode::Auto`), or
  `EncryptionMode::Never` for debugging against a server that does not seal.
- **Behaviour change: `max_retries` retries only connection errors**, for
  every auth method: a `WinrmError::Http` raised before anything was sent.
  A timeout, a reset or a dropped connection after the request went out is
  returned, since the request may have run on the server (a command, a
  stdin write, an upload chunk would run twice). The default,
  `max_retries = 0`, is unaffected.
- **NTLM over HTTPS uses dedicated connections.** Each NTLM exchange over
  TLS (sealed with `EncryptionMode::Always`, or unsealed) runs on a pooled
  client that keeps one connection, so its channel binding token is tied to
  that connection (see `### Security`). At most 32 NTLM exchanges run at
  once on such connections per client; a further request waits for a free
  one, at most `operation_timeout_secs + 10` s (then
  `WinrmError::Timeout`), and a cancelled wait takes nothing. Performance:
  TLS session resumption is off for these clients (direct connections
  included), and each new connection comes with its own `reqwest::Client`,
  so every new NTLM-over-HTTPS connection costs a full TLS handshake and a
  client build; idle connections (up to 8, 60 s) are reused. Unsealed NTLM
  over HTTPS used to share the transport's connection pool. A failure to
  bind the channel (no certificate, an ambiguous one, an unsupported
  signature algorithm) is `WinrmError::Ntlm(..)`.
- **NTLM-sealed requests of one client no longer wait for each other.** The
  sealing session was held under one lock for the whole HTTP exchange, so a
  Receive long-poll on one shell held up every other request of the same
  `WinrmClient` (measured on Server 2025: a quick `echo` took 10.3 s during
  another shell's 10 s Receive, 0.15 s over Basic). Sealed requests now use
  a pool of authenticated connections (one TCP connection and NTLM session
  each, at most 8 kept idle, none reused after 60 s idle): concurrent
  requests run on separate connections, each with its own handshake
  (measured: 0.16 to 0.19 s for the same `echo`).
- **Response bodies are capped** at `4 * max(max_envelope_size, 512 KiB)`
  bytes (2 MiB by default) for every auth method, before unsealing or
  parsing; a larger body is `WinrmError::Soap(SoapError::ParseError("response
  body exceeds <n> bytes"))`. `MaxEnvelopeSize` bounds what the server sends;
  the factor covers UTF-16 encoding and sealing framing, and the floor keeps
  small `max_envelope_size` settings from rejecting legitimate faults. Error
  messages quote at most 512 characters of a server body, and a SOAP fault's
  code and reason are kept to 256 and 2048 characters.
- **Behaviour change: `WinrmClient::run_command` and `run_powershell` have no
  overall time limit any more** (nor `download_file`, which runs through
  `run_powershell`), a consequence of the `TimedOut` fix above.
  `operation_timeout_secs` bounds each Receive poll, not the command: a
  command that hangs silently (`Read-Host`, `pause`, a blocked process) used
  to fail with the `TimedOut` fault after about `operation_timeout_secs` and
  now blocks the call until it ends. Bound it with the new
  `run_command_with_timeout` / `run_powershell_with_timeout` /
  `download_file_with_timeout`, or stop it from elsewhere with
  `run_command_with_cancel` / `run_powershell_with_cancel`; all of them
  terminate the command and delete the shell. A plain `tokio::time::timeout`
  drops the call and leaves the remote shell to the server's idle timeout.
  `Shell::run_command` keeps its total
  deadline of `2 * operation_timeout_secs`. `run_wql` does not poll Receive
  and is unchanged.
- **Behaviour change: `AuthMethod::Certificate` with `use_tls = false` now
  fails at construction** with `WinrmError::AuthFailed("Certificate auth
  requires HTTPS (set use_tls = true)")`, before any file is read, like
  CredSSP over HTTP. Such a configuration used to build but could never
  authenticate: without TLS there is no handshake to present the certificate
  in.
- **Behaviour change: PowerShell warning, verbose and debug records now
  reach stderr** (prefixed `WARNING: `, `VERBOSE: `, `DEBUG: `; see Fixed),
  so a command that only warns, which used to return an empty stderr, now
  returns a non-empty one. Callers that treat any stderr as failure should
  check the exit code instead, or ignore those prefixes.
- **Decoded stderr can hold any control character.** Every `_xHHHH_`
  escape is decoded, so BEL, backspace, NUL and the like written by the
  remote command come through as is (only CR, LF, tab and ESC used to).
  Sanitise stderr before writing it to a terminal or a log viewer.
- **`max_output_bytes` counts stderr bytes as received**, before CLIXML
  decoding, so it also bounds a record still being buffered. CLIXML is
  several times larger than the text it decodes to, so a cap tuned to
  decoded output trips sooner on PowerShell stderr.
- **A `#< CLIXML` marker only opens a document at the start of a line and
  when `<Objs` follows it.** A native tool that prints the marker in the
  middle of its output keeps that output as plain text.
- **TLS now uses `ring` only.** `reqwest` is built with `rustls-no-provider`
  and `rustls` with `default-features = false`, dropping `aws-lc-rs`,
  `aws-lc-sys`, `cmake` and `quinn` from the dependency tree (no C toolchain
  needed). The `ring` crypto provider is installed in `HttpTransport::new`.

### Security

- **Kerberos channel binding could be split across connections** (found in
  review before release, never shipped): the binding was computed from the
  probe connection's certificate while the AP-REQ went on a new connection
  checked only on its answer, so an attacker holding a certificate the
  client accepts (`accept_invalid_certs`) could pass the probe through,
  terminate the AP-REQ connection and relay the AP-REQ, bound to the real
  certificate, to the server. The bound certificate is now pinned in the
  dedicated client's verifier before the AP-REQ (see `### Added`); measured
  live with a split relay before (the AP-REQ reached the relay) and after
  (handshake refused, no request). A second review found the pin could
  still be skipped when the verifier's target name differed from the name
  the handshake carried (raw caller host versus parsed URL host: IDN,
  short or octal IPv4, `win01?x`): the target now comes from the parsed
  URL, a pin without a target is refused, and a pinned verifier refuses
  any other server name except the proxy's own leg: `WinrmConfig::proxy`,
  or when it is `None`, any `https://` proxy named in `HTTPS_PROXY` /
  `ALL_PROXY` (and their lowercase forms), which reqwest uses then and
  which the first version refused. A proxy reqwest takes from system
  settings (its `system-proxy` feature, off in this crate) stays refused,
  with an error naming that cause.
- **NTLM message sealing no longer falls back to plaintext, and the client
  sends each sealed request once.** With `EncryptionMode::Auto` over HTTP or
  `Always`: the handshake that sets up sealing ends with an empty Type 3
  body (the SOAP body used to ride on it in plaintext); every SOAP request
  after it is sealed. A sealed request that fails is no longer re-sent in
  plaintext after a new handshake (an active attacker on plain HTTP could
  force that with any non-fault error answer, and a request the server had
  already executed ran twice: a command, a stdin write, an upload chunk). It
  is not re-sent at all, an HTTP 401 included: an attacker can forward the
  sealed request to the server, let it run, and answer 401 itself, and no
  client-side check (such as seeing that a new TCP connection was used)
  rules that out, since the attacker holds the server side of the
  authenticated connection. A body
  labelled sealed that does not unseal is an error instead of being parsed
  as a plaintext fault (a forged fault would have been accepted and the RC4
  keystream desynchronised), and a failed exchange discards its connection
  and session. `unseal_body` checks the whole MS-WSMV frame (signature
  length 16, `OriginalContent` `Length` with checked arithmetic, payload of
  exactly that length followed by the closing boundary, decrypted length)
  and never quotes the body in its errors. It is strict on purpose: the
  first part must carry exactly `Content-Type:
  application/HTTP-SPNEGO-session-encrypted` (no trailing whitespace) and
  `Length=` is read only from the `OriginalContent:` line; any other
  framing is refused (fail closed). Server 2025 and Server 2012 R2 answers
  pass. Verified on Server 2025 through a
  recording relay: no request body crossed unsealed, one handshake per
  connection; also with psrp-rs and bridge-mcp over NTLM on HTTP, and on
  Server 2012 R2. New fuzz target `fuzz_ntlm_unseal_body` and proptests for
  the framing.
- **NTLM channel binding is computed from the right certificate.** The
  channel binding token (CBT) of an NTLM handshake over TLS was computed
  from the last certificate any connection of the client had verified; a
  reused or resumed TLS connection is not verified again, so with two hosts
  (or another connection's certificate accepted under
  `accept_invalid_certs`) the token could bind the wrong certificate, which
  weakens the relay protection CBT exists for. It now comes from the
  connection that carried the challenge: the TLS details `reqwest` reports
  on that response, or, through a proxy where it reports none, the
  verifier of a dedicated client that keeps one connection with TLS session
  resumption off, provided that verifier has seen a single certificate for
  the WinRM host's server name (a background connection presenting another
  one makes it ambiguous, and the handshake fails; the certificate of an
  `https://` proxy, which `reqwest` verifies with a copy of the same
  configuration, does not count). It records a certificate only once the
  certificate is verified. Without a certain certificate, the handshake
  fails instead of authenticating unbound. Tested with two TLS servers with
  different certificates and through an in-process `https://` proxy with a
  certificate of its own.
- **NTLM channel binding uses the certificate's own hash (RFC 5929).** The
  token hashed the certificate with SHA-256 whatever its signature
  algorithm, so NTLM over HTTPS failed against a host whose certificate is
  signed with SHA-384 or SHA-512 (P-384 keys, AD CS templates). The hash now
  follows the signature algorithm, as pyspnego and pypsrp do: SHA-224/256/
  384/512, MD5 and SHA-1 upgraded to SHA-256, RSASSA-PSS by its hash
  parameter (absent parameters or an omitted hash: the RFC 4055 default,
  SHA-1, so SHA-256; malformed parameters fail). An algorithm without a
  single hash (Ed25519) or an unknown one has no defined channel binding
  and fails the handshake, where pypsrp falls back to SHA-256. Checked
  against known answers computed with Python `cryptography` for sixteen
  certificates.
- **A sealing handshake whose answer closes the connection is redone.** A
  Type 3 answered with `Connection: close` ends the connection the session
  is bound to; the client now authenticates a new connection (once, then
  reports `WinrmError::Ntlm`) instead of sending the first sealed request
  on a socket without a session.
- **Secrets kept out of logs.** The WARN about a host string that carried
  `user:password@` logged the original string, and the debug spans of
  `WinrmClient` and of the transport recorded the raw `host` argument: both
  now show `<redacted>@host`. `WinrmClient::new` no longer records the
  configuration in its span, and `WinrmConfig`'s `Debug` (hand-written,
  every field still listed) redacts the proxy URL's userinfo and shows only
  the names of `env_vars`. Not changed: the debug spans of `run_command`,
  `run_command_with_timeout`, `execute_command` and the other command
  methods record the command and its arguments, and `trace!` logs SOAP
  bodies, so command text (an encoded `run_powershell` script included)
  reaches logs at `debug` level and below; keep `winrm_rs` at `info` where
  commands carry secrets.
- **`Authorization` headers are marked sensitive.** The Basic, NTLM
  (Type 1 and Type 3) and Kerberos (`Negotiate`) header values are built
  with `HeaderValue::set_sensitive(true)`, so their `Debug` form shows
  `Sensitive` and HTTP/2 never indexes them. CredSSP writes its own HTTP
  request inside its TLS tunnel and never logs the header; Certificate auth
  sends a fixed, public value.

### Documentation

- **`AuthMethod::CredSsp` and the `credssp` feature are documented as
  validated live.** The `AuthMethod::CredSsp` rustdoc said "Not yet
  implemented — will return an error at runtime" and the `Cargo.toml`
  comment on `credssp` said "not yet end-to-end validated", both wrong since
  `credssp_run_command_whoami` passes against Server 2025. They now state
  that, and that Server 2012 R2 is skipped (its SCHANNEL pairs GCM only with
  static-RSA key exchange, which rustls does not support) and was not
  measured in the latest round.
- **Added the live validation matrix**, `docs/validation/live-matrix.md`: one
  row per feature with the test that proves it, the commits tested
  (`winrm-rs`, `psrp-rs`, `bridge-mcp`), the three defects the live tests
  found (a `TimedOut` fault on Receive, `AuthMethod::Certificate`, NTLM
  sealing) and the known limits.
- **`AuthMethod::Kerberos` validated live for the first time**, against a
  Windows Server 2025 domain controller (`winrm.test`, bench described in
  `tests/vagrant/dc/README.md`): `kerberos_run_command_whoami` (runs as
  `winrm\vagrant`), `kerberos_two_commands_on_one_client` and
  `silent_command_completes_over_kerberos` pass over HTTP with a TGT from
  `kinit`. The server's
  mutual-authentication token (AP-REP) was observed being verified with
  `KRB5_TRACE` (no test asserts it). At that point Kerberos SOAP bodies
  were not encrypted (with `AllowUnencrypted = false` every request ended in
  `AuthFailed("HTTP 500 Internal Server Error: ")`); Kerberos sealing and the
  clear error are listed under `### Added` and `### Fixed`.
- **Kerberos over HTTPS validated live** (`kerberos_over_https_whoami`,
  DC HTTPS listener from `setup_dc_https_listener`, self-signed certificate
  with `accept_invalid_certs`): it first worked without code change (no
  channel binding, `CbtHardeningLevel = Relaxed`), and now with channel
  binding under `Relaxed` and `Strict`.
- **`AuthMethod::Kerberos` documentation corrected.** It said "SPNEGO
  Negotiate tokens"; the tokens are raw Kerberos GSS-API tokens (mechanism
  krb5) sent under the `Negotiate` HTTP scheme, whose Windows acceptor takes
  them. The rustdoc, the crate-level table and the README now state what
  Kerberos guarantees: authentication (mutual when the server answers with
  its token, required for sealing and HTTPS), and message confidentiality
  only through HTTPS or Kerberos sealing. Sealing protects the messages of
  a client that seals; a server with `AllowUnencrypted = true` still runs
  unencrypted, unprotected requests (from a client with
  `EncryptionMode::Never`, or Basic), so integrity on plain HTTP against an
  active network attacker, server side, also needs `AllowUnencrypted =
  false` (NTLM as Kerberos).

## [1.2.2] - 2026-09-04

CredSSP shipped in 1.2.1; this one makes PSRP shells disconnectable. Found by
driving `psrp-rs` disconnect/reconnect against a live Server 2025 and diffing
the WS-Management traffic against pypsrp on the same host.

### Fixed

- **Shells were created without a `wsmv:SessionId`, so Windows refused to
  disconnect them.** Server 2025 answered every Disconnect with
  `InternalError: This WinRS shell instance does not support disconnect and
  reconnect operations because it was created by an older WinRS client`.
  Windows binds a shell to the session that created it: strip the SessionId
  from the Create alone (measured against a pypsrp reference on the same host)
  and Disconnect is refused exactly this way; keep it on the Create but drop
  it from the follow-ups and every follow-up is refused with 0x8033810F
  (`does not contain a valid SessionID element`). The transport now stamps one
  `wsmv:SessionId` per client on **every** request, injected at the send
  chokepoint rather than threaded through the 19 envelope builders. Verified
  live: all 51 integration tests still pass with the header on every request.
  (`src/transport.rs`, `src/soap/envelope.rs`)

- **Disconnect recycled the operation timeout as the shell idle timeout, which
  Windows rejects.** The body sent `<rsp:IdleTimeOut>PT20S</rsp:IdleTimeOut>`,
  and the server answered `The requested IdleTimeout of 20000 is outside the
  allowed range. Specify an IdleTimeout value between 60000 and 2147483647`.
  The Disconnect body is now the bare `<rsp:Disconnect/>` — the shell keeps the
  idle timeout it was created with, matching pypsrp. (`src/soap/envelope.rs`)

## [1.2.1] - 2026-09-04

Three fixes, all found by running the crate against live Windows hosts —
Server 2012 R2 and Server 2025 — rather than by reading it. Two are
shell-lifecycle leaks: each one leaks a server-side shell per occurrence, and
they accumulate silently against `MaxShellsPerUser` (30 by default). Past that
ceiling every `Create` fails with `InternalError`, which reads like a broken
host: the symptom appears long after the cause, on an operation that is not at
fault. The third is the bug that kept CredSSP from ever completing.

### Fixed

- **Delete addressed a shell under the wrong ResourceURI, so PSRP shells were
  never released.** `soap::envelope::delete_shell_request` built its header
  with `build_header`, which hardcodes `RESOURCE_URI_CMD`. Create, Receive,
  Send and Signal all carry the shell's own ResourceURI; Delete was the one
  operation that did not. A PSRP shell deleted under the `cmd` URI makes the
  server answer `InvalidSelectors: the shell was not found on the server` —
  and leave the PowerShell shell running. Measured on a live host: 28 orphans
  after one test campaign, at which point the server refused every new shell.
  `Shell::close` now passes the URI the shell was created with, through the
  new `WinrmClient::delete_shell_with_resource_uri`. (`src/soap/envelope.rs`,
  `src/client.rs`, `src/shell.rs`)

- **A failed `Shell::disconnect` abandoned the shell.** `disconnect` takes
  `self` and set `closed = true` before sending the request, so an error
  destroyed the only handle to a shell that was still running — and `Drop`
  cannot delete it, being synchronous. The WinRS PowerShell plugin rejects
  Disconnect on both Server 2012 R2 and Server 2025, so this leaked on every
  attempt. The shell is now deleted before the original error is surfaced.
  (`src/shell.rs`)

- **CredSSP: `pubKeyAuth` was sealed at the wrong RC4 keystream position, so
  every handshake died at step 6 with a bare 401.** Windows SPNEGO computes
  the NTLM `mechListMIC` with GSS_GetMIC — 8 bytes of keystream, one sequence
  number — and then re-initialises the RC4 sealing handle, keeping only the
  sequence number; pyspnego mirrors this (`_reset_ntlm_crypto_state`). Our
  `NtlmSession` kept the keystream running, so `pubKeyAuth` went out at
  offset 8 with seq 1: the server decrypted garbage, dropped the context and
  answered `401` with a token-less `WWW-Authenticate: CredSSP`. Found with a
  byte-for-byte differential against pyspnego 0.12.1 on identical inputs
  (fixed client challenge, session key and nonce): Type 1/2/3, mechListMIC,
  SubjectPublicKey and the client hash all matched; only the sealed
  `pubKeyAuth` differed. `NtlmSession::sign_mech_list_mic` now resets the
  client handle after signing; `verify_mech_list_mic` checks the server's
  mechListMIC (previously ignored) and resets the server handle, so the
  `pubKeyAuth` echo unseals at server seq 1. The plain NTLM-over-HTTP sealing
  path is untouched. `credssp_run_command_whoami` passes against Server 2025
  and no longer needs `WINRM_TEST_CREDSSP=1`.
  (`src/ntlm/mod.rs`, `src/asn1.rs`, `src/auth/credssp.rs`)

- **`__internal` builds (fuzz targets, `tests/proptest_wire_format.rs`) did not
  compile.** The `delete_shell_request` rename above left the `__fuzz` wrapper
  behind. It now forwards to `delete_shell_request_for`, and the fuzzed
  ResourceURI is part of `fuzz_soap_envelope`'s injection invariant, since it
  is caller-supplied from this release on. (`src/__fuzz.rs`,
  `fuzz/fuzz_targets/fuzz_soap_envelope.rs`)

### Testing

- The live suite now runs against a Windows Server 2025 bench as well as the
  2012 R2 one. That second bench is what the HTTPS and CBT tests need:
  Server 2012 R2 pairs GCM only with static-RSA key exchange and offers CBC
  with ECDHE, so rustls has no cipher suite in common with a default 2012 R2
  listener and the handshake ends in EOF there. (The `Vagrantfile`s and
  `vm-*.sh` helpers stay untracked, as they have been since `b342a7c`.)
- Four tests in `tests/integration_real.rs` now skip with an explicit reason
  rather than failing: three HTTPS ones and `run_powershell_unicode` on
  Server 2012 R2 (PowerShell 4.0 ignores `[Console]::OutputEncoding` under
  `-EncodedCommand`, so non-ASCII returns in the OEM code page).
- `credssp_run_command_whoami` runs unconditionally against Server 2025 and
  passes; `fuzz_asn1_spnego` also covers `decode_spnego_mech_list_mic`.

## [1.2.0] - 2026-09-03

### Security

- **XML injection via `ResourceURI`** — `soap::envelope::build_header_for`
  interpolated the resource URI into `<wsman:ResourceURI>` without escaping.
  The URI is caller-influenced: `run_wql` splices the WMI namespace into it
  and the PSRP builders take a configuration name, so a namespace containing
  markup could add elements to the outgoing SOAP header. Now escaped like
  every other interpolated value. Found while auditing the interpolation
  sites to write the `fuzz_soap_envelope` invariant, which now guards it.
  (`src/soap/envelope.rs`)

### Fixed

- **DER length truncation** — `asn1::encode_length` fell back to the 3-byte
  form for any length, silently dropping the high bits above 16 MiB and
  emitting a TLV whose declared length was wrong. It now emits the 4-byte
  form. `decode_length` deliberately keeps its 3-byte cap, which bounds what
  a hostile CredSSP server can declare. (`src/asn1.rs`)
- **CredSSP `TSRequest` carrying an NTSTATUS error code failed to decode** —
  `asn1::decode_integer` rejected any DER INTEGER longer than 4 bytes,
  including the 5-byte sign-padded form a value with the high bit set must
  use. NTSTATUS codes are exactly that shape, so a `TSRequest` whose
  `errorCode` was, say, `0xC000006A` (`STATUS_LOGON_FAILURE`) — the response
  a Windows CredSSP server sends on a rejected logon — failed to parse
  outright, and the real failure reason surfaced as an ASN.1 decode error
  instead. The same asymmetry meant the codec could not read back its own
  output for any `version` or `errorCode` at or above `0x8000_0000`. A single
  leading `0x00` sign pad is now stripped before the 4-byte magnitude cap is
  applied; the `u32` overflow guard is unchanged. (`src/asn1.rs`)

### Changed

- **MSRV raised to 1.98.0** (from 1.94.0). CI toolchain pins, the MSRV job and
  `clippy.toml` follow.
- Dependencies refreshed: `base64` 0.22 → 0.23, `x509-cert` 0.2 → 0.3
  (`der` 0.7 → 0.8, `spki` 0.7 → 0.8), plus `tokio` 1.53.1, `hyper` 1.11.1,
  `rustls` 0.23.43, `uuid` 1.26, `http` 1.5, `thiserror` 2.0.20 and the rest
  of the lockfile.
- **Fuzzing expanded from 5 to 18 libFuzzer targets**, now covering the
  CredSSP DER decoder, SPNEGO token unwrapping, X.509 public-key extraction,
  `AV_PAIR` parsing, the `WWW-Authenticate` header path, Type 3 construction,
  multi-message sealing, envelope construction, `xml_escape`, host
  sanitisation and remote-path quoting. Targets assert protocol invariants
  rather than only absence of panics. Adds per-surface dictionaries, a
  committed seed corpus, `scripts/fuzz.sh`, and a nightly campaign workflow.
  See [`fuzz/README.md`](fuzz/README.md).
- Crate internals reach the fuzz targets through a new `#[doc(hidden)]`
  `winrm_rs::__fuzz` module behind the existing `__internal` feature, instead
  of ad-hoc re-exports at the crate root. Not part of the public API.

## [1.1.2] - 2026-05-10

### Fixed

- **macOS test flake** — `run_command_with_cancel` /
  `run_powershell_with_cancel` on both `WinrmClient` and `Shell` now
  short-circuit with `WinrmError::Cancelled` when entered with a
  pre-cancelled token. Previously the `tokio::select!` arm order was
  non-deterministic across platforms; on macOS the inner request
  future could surface a transport error before the cancel arm ran.
  Wire semantics unchanged. (`src/client.rs`, `src/shell.rs`)

## [1.1.1] - 2026-05-10

### Security

- **CRITICAL** — Three NTLM/CredSSP RNG-override env-var test backdoors
  (`CREDSSP_FIXED_CC`, `CREDSSP_FIXED_RSK`, `CREDSSP_FIXED_NONCE`) are
  now gated behind `cfg(debug_assertions)`. Release binaries always use
  the CSPRNG, so a hostile environment can no longer collapse the NTLMv2
  client challenge, the random session key, or the CredSSP-v6 pubKeyAuth
  nonce to deterministic values. (`src/ntlm/messages.rs`,
  `src/auth/credssp.rs`)
- **CRITICAL** — Three secret-dumping env-var debug backdoors
  (`CREDSSP_DEBUG`, `CREDSSP_DUMP`, `SSLKEYLOGFILE`) are now gated
  behind `cfg(debug_assertions)`. Release binaries strip the
  `eprintln!` / `KeyLogFile` paths entirely, so support tickets and
  rogue env vars can no longer exfiltrate `nt_proof_str`,
  `session_base_key`, `exported_session_key`, MIC, or the outer-TLS
  master secret. (`src/ntlm/messages.rs`, `src/auth/credssp.rs`)
- **CRITICAL** — `NtlmSession` and `Rc4State` now derive
  `Zeroize + ZeroizeOnDrop`. Sealing/signing keys and the 256-byte RC4
  S-box are wiped from memory when the session drops, closing the
  compiler-confirmed gap (5 OPTIMIZED_AWAY_ZEROIZE / 1 STACK_RETENTION /
  9 REGISTER_SPILL findings at -O2). (`src/ntlm/mod.rs`,
  `src/ntlm/crypto.rs`)
- **HIGH** — `create_authenticate_message_*` now return
  `Zeroizing<[u8; 16]>` for the exported session key, so the caller's
  stack slot is wiped on drop instead of surviving compiler
  optimisation. Wire bytes unchanged; only the Rust return type
  changes. (`src/ntlm/messages.rs`, `src/auth/ntlm.rs`,
  `src/auth/credssp.rs`)
- **MEDIUM** — `compute_ntlmv2_hash` wraps the `format!`-built identity
  string and its UTF-16-LE encoding in `Zeroizing`, removing two
  un-zeroed heap allocations of (uppercase) username + domain.
  (`src/ntlm/crypto.rs`)
- **MEDIUM** — Type-3 `target_info` clone is now `Zeroizing<Vec<u8>>`;
  the buffer feeds into the NTLMv2 transcript HMAC and so is part of
  the cryptographic state. (`src/ntlm/messages.rs`)
- **LOW** — Unconditional `eprintln!` of the negotiated CredSSP
  version replaced with `tracing::debug!`. (`src/auth/credssp.rs`)
- **LOW** — `parse_receive_response` now emits `tracing::warn` when
  the server returns an `<ExitCode>` element with unparseable text,
  surfacing a previously silent fail-soft branch that callers gating
  on exit code could not distinguish from "command still running".
  (`src/soap/parser.rs`)
- **CRITICAL** — CredSSP outer TLS now validates the server certificate
  chain by default. Previously the outer HTTPS leg used a hardcoded
  `NoVerifier`, making the channel that carries CredSSP TSRequests
  vulnerable to MITM. The inner CredSSP TLS continues to use
  `SslVerifyMode::NONE` because authentication is provided by
  `pubKeyAuth` (MS-CSSP §3.1.5.1), which the client now also documents
  inline. (`src/auth/credssp.rs`)
- **HIGH** — Kerberos mutual authentication failures are now propagated.
  Previously `ctx.step(server_token)` was assigned to `_`, so a forged
  or missing server token silently passed. (`src/auth/kerberos.rs`)
- **HIGH** — Basic auth credentials are now stored in `SecretString` and
  built inside a `Zeroizing` buffer, ensuring the cleartext is wiped
  from heap memory immediately after base64-encoding. (`src/auth/basic.rs`)
- **HIGH** — NTLM CBT fallback (cert capture None while TLS active) now
  emits a `tracing::warn` so operators can detect silent regression to
  non-CBT auth. (`src/auth/ntlm.rs`)
- **MEDIUM** — `WinrmConfig.max_output_bytes` (new field, default 64
  MiB) caps cumulative stdout+stderr per command, preventing OOM via a
  malicious server streaming an unbounded base64 chunk sequence. Set to
  `None` to restore unbounded behaviour. (`src/config.rs`, `src/shell.rs`,
  `src/client.rs`)
- **MEDIUM** — NTLM unseal HMAC-MD5 comparison switched to
  `subtle::ConstantTimeEq`. (`src/ntlm/mod.rs`)
- **MEDIUM** — ASN.1 `decode_integer` rejects DER INTEGER payloads of
  length 0 or > 4 bytes, preventing silent u32 overflow on hostile
  TSRequests. (`src/asn1.rs`)
- **MEDIUM** — Type 2 NTLM challenge `target_info` parse now uses
  `checked_add` for offset+length bounds (32-bit safety).
  (`src/ntlm/messages.rs`)
- **MEDIUM** — HTTP redirects are no longer followed
  (`Policy::none()`); a 30x from the WinRM endpoint surfaces as an
  error rather than risking Authorization-header forwarding.
  Construction also emits `tracing::warn` when
  `accept_invalid_certs=true`. (`src/transport.rs`)
- **MEDIUM** — `encode_ts_credentials` returns `Zeroizing<Vec<u8>>`;
  intermediate plaintext credential buffers are wiped after CredSSP
  seal. (`src/asn1.rs`)
- **MEDIUM** — `endpoint()` sanitises the host argument (strips
  scheme / userinfo / path / port; preserves IPv6 literals) and logs a
  WARN when it had to clean anything. (`src/transport.rs`)
- **LOW** — PSRP Create envelope now `xml_escape`s the ShellId
  defensively. (`src/soap/envelope.rs`)
- **LOW** — `CertCapturingVerifier` logs an error when the mutex is
  poisoned, instead of silently dropping the captured cert.
  (`src/tls.rs`)
- **DEPS** — `cargo update -p rustls-webpki` (0.103.10 → 0.103.13)
  closes RUSTSEC-2026-0098, -0099, -0104.

### Added

- New dev-test `tests/security_regression.rs` pins HTTP redirect
  refusal as a public-API behaviour.
- New dev-test `tests/proptest_wire_format.rs` (gated on the
  `__internal` feature) anchors NTLM signature, base64 PowerShell
  encoding, and SOAP-fault detector invariants with `proptest`.
- `subtle 2.6` dependency (already present transitively through
  rustls/ring; promoted to a direct dep for the constant-time HMAC
  compare).
- `proptest 1` dev-dependency.
- `zeroize` direct dep now uses the `derive` feature for
  `#[derive(ZeroizeOnDrop)]` on `NtlmSession` and `Rc4State`.

### Changed

- `WinrmConfig.accept_invalid_certs` doc comment now includes a
  `# Security` section explicitly stating the flag also disables CredSSP
  outer-TLS verification.

## [1.0.0] - 2026-04-12

### Highlights

First stable release. The public API (`WinrmClient`, `WinrmConfig`,
`WinrmCredentials`, `Shell`, `CommandOutput`, `WinrmError`) is now
considered stable and covered by SemVer guarantees.

### Breaking (relative to 0.5.0)

- Public surface reduced. The following items are no longer re-exported
  from the crate root and are now crate-internal:
  `create_authenticate_message_with_key`, `parse_challenge`,
  `parse_shell_id`, `parse_command_id`, `parse_receive_output`,
  `check_soap_fault`. They remain accessible to fuzz targets via the
  internal-only `__internal` feature (not part of the SemVer contract).

### Changed

- CredSSP (`--features credssp`) is now explicitly marked **experimental**
  in the crate docs and README. The handshake is not yet validated
  end-to-end; do not rely on it in production.

### Documentation

- `lib.rs` now documents the purpose of the `secrecy::SecretString` /
  `ExposeSecret` and `tokio_util::sync::CancellationToken` re-exports.
- README documents integration-test environment variables
  (`WINRM_TEST_HOST`, `WINRM_TEST_USER`, `WINRM_TEST_PASS`,
  `WINRM_TEST_PORT`) and how to invoke them.
- `Cargo.toml` now explains why `credssp` needs `openssl` (Microsoft
  CredSSP server incompatibility with `rustls` in-memory TLS).

## [0.5.0] - 2026-03-29

Versions 0.1.0 to 0.5.0 were development milestones: none was tagged or
published to crates.io, where 1.0.0 is the first release.

### Added

- File transfer: upload/download via PowerShell base64 chunking
- Streaming output: `start_command` + `receive_next` for incremental polling
- HTTP proxy support for all WinRM requests
- CI pipeline with fmt, clippy, test (Linux/macOS/Windows), coverage, doc, MSRV, audit, deny, fuzz, semver checks
- Integration tests for real WinRM endpoints
- Fuzz targets for NTLM, SOAP, and PowerShell encoding
- Release automation via GitHub Actions

## [0.4.0]

### Added

- Kerberos authentication via `cross-krb5` (feature-gated with `--features kerberos`)
- Certificate authentication (TLS client certificate)

## [0.3.0]

### Added

- NTLM sealing (message encryption)
- Credential security with `secrecy` and `zeroize`
- Retry with exponential backoff for transient HTTP errors

## [0.2.0]

### Added

- Shell reuse across multiple commands
- Stdin piping support

## [0.1.0]

### Added

- NTLMv2 authentication (pure Rust, no OpenSSL)
- Basic authentication
- PowerShell command execution (UTF-16LE Base64 encoded)
- Raw command execution (`cmd.exe` or any executable)
- Full shell lifecycle: create, execute, receive, signal, delete

[Unreleased]: https://github.com/muchiny/winrm-rs/compare/v3.1.0...HEAD
[3.1.0]: https://github.com/muchiny/winrm-rs/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/muchiny/winrm-rs/compare/v2.1.0...v3.0.0
[2.1.0]: https://github.com/muchiny/winrm-rs/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/muchiny/winrm-rs/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/muchiny/winrm-rs/compare/v1.4.1...v2.0.0
[1.4.1]: https://github.com/muchiny/winrm-rs/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/muchiny/winrm-rs/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/muchiny/winrm-rs/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/muchiny/winrm-rs/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/muchiny/winrm-rs/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/muchiny/winrm-rs/compare/v1.1.2...v1.2.0
[1.1.2]: https://github.com/muchiny/winrm-rs/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/muchiny/winrm-rs/compare/v1.0.0...v1.1.1
[1.0.0]: https://github.com/muchiny/winrm-rs/releases/tag/v1.0.0
