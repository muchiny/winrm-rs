# winrm-rs

Async WinRM (WS-Management) client for Rust.

[![Crates.io](https://img.shields.io/crates/v/winrm-rs.svg)](https://crates.io/crates/winrm-rs)
[![docs.rs](https://img.shields.io/docsrs/winrm-rs)](https://docs.rs/winrm-rs)
[![CI](https://github.com/muchiny/winrm-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/muchiny/winrm-rs/actions)
[![License](https://img.shields.io/crates/l/winrm-rs.svg)](LICENSE-MIT)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-blue.svg)](https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/)

```rust
use winrm_rs::{WinrmClient, WinrmConfig, WinrmCredentials};

#[tokio::main]
async fn main() -> Result<(), winrm_rs::WinrmError> {
    let client = WinrmClient::new(
        WinrmConfig::https(), // HTTPS on 5986, certificate validated
        WinrmCredentials::new("administrator", "secret", ""),
    )?;

    let output = client
        .run_powershell("win-server", "Get-Service | ConvertTo-Json")
        .await?;
    println!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}
```

A listener whose certificate comes from an internal CA: build the client with
`WinrmClient::builder(WinrmConfig::https()).credentials(..).add_root_certificates_pem("ca.pem").build()`.
For a self-signed listener, see
[Trusting an internal CA or pinning the certificate](#trusting-an-internal-ca-or-pinning-the-certificate).
Plain HTTP on 5985 (`WinrmConfig::http()`) does not authenticate the server:
see [Choosing a transport](#choosing-a-transport).

## Features

- **NTLMv2 authentication** -- pure Rust, no OpenSSL or system SSPI required
- **Basic authentication** -- over HTTPS; over plain HTTP only with `EncryptionMode::Never`, the explicit plaintext opt-in
- **Kerberos authentication** -- via `cross-krb5`, feature-gated (`--features kerberos`); raw Kerberos GSS-API tokens under the `Negotiate` scheme, messages sealed with the Kerberos context over HTTP, and over HTTPS with `accept_invalid_certs`
- **Negotiate authentication** -- `AuthMethod::Negotiate` selects Kerberos when `--features kerberos` is enabled and a service ticket is available locally, otherwise falls back to NTLMv2 (no post-wire downgrade)
- **Certificate authentication** -- TLS client certificate auth
- **CredSSP authentication** -- double-hop delegation (NTLMv2 and Kerberos-inside-CredSSP), feature-gated (`--features credssp`); see [Cargo features](#cargo-features)
- **PowerShell execution** -- scripts auto-encoded as UTF-16LE Base64 (`-EncodedCommand`)
- **Raw command execution** -- `cmd.exe` command lines (the host runs every command through `cmd.exe /C`; arguments are not quoted)
- **Full shell lifecycle** -- create, execute, receive, signal, delete
- **Streaming output** -- `Shell::stream_command` / `Shell::stream_powershell` (`CommandStream` + `StreamEvent`) for incremental UTF-8 / CLIXML output, plus low-level `start_command` + `receive_next`
- **File transfer** -- upload/download files via PowerShell base64 chunking
- **WQL queries** -- `run_wql` runs a WMI query through WS-Enumeration and returns the items as XML
- **Timeouts and cancellation** -- `*_with_timeout` variants bound a whole call, `*_with_cancel` variants stop it on a `CancellationToken`
- **Proxy support** -- HTTP(S) and SOCKS proxies (`WinrmConfig::proxy`, or the environment once opted in with `WinrmClientBuilder::use_env_proxy(true)`); CredSSP is tunnelled through `http://` and `socks5://` proxies
- **Async/await + optional blocking API** -- built on `tokio` and `reqwest`, with an opt-in synchronous facade (`winrm_rs::blocking`, feature `blocking`)
- **TLS support** -- `rustls` backend, optional invalid cert acceptance
- **Cross-platform** -- runs from Linux, macOS, or Windows

## Installation

```sh
cargo add winrm-rs
# For Kerberos support:
cargo add winrm-rs --features kerberos
```

**Upgrading from 2.x: 3.0 breaks the error types.** `WinrmError` now says
what failed by its variant: `AuthFailed` and `NtlmError::InvalidMessage` are
gone (refused credentials are `AuthRejected`, a configuration that cannot
work is `Config`, and so on), `Transfer` holds a `TransferError`, and the
error enums, `AuthMethod` and `EncryptionMode` are `#[non_exhaustive]`. A
program that matches on these types has to be adapted; one that only shows
an error or passes it on with `?` compiles as it is. See *Upgrading from
2.x* in the [CHANGELOG](CHANGELOG.md) for the table of variants and the
migration, and [Handling errors](#handling-errors) below.

Upgrading from 1.x: 2.0 changes defaults (HTTPS on 5986, proxy environment
variables read only on request, drive-absolute transfer paths only,
non-interactive PowerShell) and the types of `WinrmConfig::port` and
`WinrmConfig::proxy`, among other changes. See *Upgrading from 1.x* in the
[CHANGELOG](CHANGELOG.md) for each one and its migration.

## Choosing a transport

| Setting | Server authenticated | Authentication bound to the connection | SOAP bodies | Use |
|---|---|---|---|---|
| HTTPS + NTLM, certificate validated (the default) | yes (certificate) | yes (channel binding) | TLS | untrusted networks, hosts outside a domain |
| HTTPS + Kerberos, certificate validated | yes (certificate, AP-REP) | yes (channel binding, certificate pin) | TLS | domain members, connected to by name |
| HTTPS + Certificate | yes (certificate) | yes (client certificate in the TLS handshake) | TLS | certificate-mapped accounts |
| HTTPS + CredSSP, certificate validated or pinned (required) | yes (certificate) | inner TLS only | TLS | when the host must reach other machines with your credentials |
| HTTP + Kerberos | yes (AP-REP) | no: a party on the path, or one controlling DNS, can relay the AP-REQ | sealed (`EncryptionMode::Auto`) | trusted networks |
| HTTP + NTLM (`WinrmConfig::http()`, the 1.x default) | no | no: the handshake can be relayed, or recorded to guess the password offline | sealed (`EncryptionMode::Auto`) | trusted networks only |
| Basic | over HTTPS only, certificate verified (`accept_invalid_certs` is refused) | n/a | TLS; over HTTP only with `EncryptionMode::Never`, in plaintext (a WARN is logged) | HTTPS only |
| any method with `accept_invalid_certs` | no | channel binding stops a relay to the real WinRM server only; CredSSP and Basic over HTTPS refuse this flag | NTLM and Kerberos: sealed (`EncryptionMode::Auto`); Certificate: TLS to whoever answers | test environments |

Sealing starts once the authentication is done: it protects this client's
SOAP bodies, not the authentication. Two server-side settings matter as
much as the client's:

- `AllowUnencrypted = false`, the Windows default. NTLM and Kerberos
  authenticate the TCP connection, not each request, so a server with
  `AllowUnencrypted = true` runs any unencrypted request on an
  authenticated connection. That includes requests a party on the
  network path writes on this client's own sealed connection, which then
  run as this client's user. Over plain HTTP that party does not even
  need that connection: it can relay this client's NTLM handshake or
  Kerberos AP-REQ onto a connection of its own. Only HTTPS or
  `AllowUnencrypted = false` prevents this. Over HTTPS with certificate
  validation no other party can write on the connection. With
  `accept_invalid_certs` it can: with NTLM and Kerberos unless the
  server checks channel binding (`CbtHardeningLevel = Relaxed` or
  `Strict`); CredSSP and Basic over HTTPS refuse `accept_invalid_certs`.
- Signing and channel-binding enforcement on the network's other
  services (SMB signing, LDAP channel binding, Extended Protection on
  AD CS web enrollment) decide where a relayed NTLM handshake is
  accepted.

## Usage

Hosts are bare names or addresses (`win01`, `10.0.0.5`, `[fe80::1]`); the port is `WinrmConfig::port`. A host with a scheme, user info, path or port is refused. So is a host the URL parser would write differently, such as `10.1` or `[0:0::1]`; the error names the form to use. Write an IPv4 address in dotted-quad decimal and an IPv6 literal in brackets, in its compressed form; an IPv6 literal that stands for an IPv4 address (`[::ffff:10.0.0.1]`) is refused: pass the dotted quad.

### Basic authentication

```rust
use winrm_rs::{AuthMethod, WinrmClient, WinrmConfig, WinrmCredentials};

let client = WinrmClient::new(
    WinrmConfig {
        auth_method: AuthMethod::Basic,
        ..WinrmConfig::https()
    },
    WinrmCredentials::new("admin", "password", ""),
)?;
```

Over plain HTTP, building a Basic client fails unless `encryption` is
`EncryptionMode::Never`, the explicit consent that the password and every
body travel in cleartext.

### NTLM authentication (default)

```rust
// Plain HTTP on 5985 (the 1.x default): see "Choosing a transport".
let client = WinrmClient::new(
    WinrmConfig::http(),
    WinrmCredentials::new("admin", "password", "MYDOMAIN"),
)?;

// HTTPS on 5986 (the default): the certificate authenticates the server,
// and NTLM carries a channel binding to it.
let client = WinrmClient::new(
    WinrmConfig::https(),
    WinrmCredentials::new("admin", "password", "MYDOMAIN"),
)?;
```

Over plain HTTP the client logs a WARN with target `winrm_rs::ntlm_over_http` at construction; see [Choosing a transport](#choosing-a-transport).

### Kerberos authentication

```rust
// Requires: cargo add winrm-rs --features kerberos
// Requires: kinit user@REALM has been run (or use kerberos_password_auth(true) on Unix)
let client = WinrmClient::new(
    WinrmConfig {
        auth_method: AuthMethod::Kerberos,
        ..WinrmConfig::http()
    },
    WinrmCredentials::new("user", "", ""),
)?;
// Connect by host name: the service principal is HTTP/<host>.
let out = client.run_command("server.corp.example", "whoami", &[]).await?;
```

To select a specific principal from a credential cache collection (or SSPI on Windows), call `WinrmClientBuilder::kerberos_principal("alice@CORP.LOCAL")`. On Unix, `WinrmClientBuilder::kerberos_password_auth(true)` acquires a TGT directly from the KDC via GSS-API RFC 5588 (`gss_acquire_cred_with_password`) using `WinrmCredentials` without running external `kinit` or modifying `KRB5CCNAME`.

Kerberos authenticates the client and, through its AP-REP, the server
(required for sealing and over HTTPS; only `EncryptionMode::Never` over
plain HTTP accepts an answer without it). Message confidentiality comes from
HTTPS (`use_tls = true`) or, over HTTP and over HTTPS with
`accept_invalid_certs`, from Kerberos sealing, which `EncryptionMode::Auto`
(the default) applies: each SOAP body is wrapped with the connection's
Kerberos context (GSS-API wrap with confidentiality; only RFC 4121 tokens, so
AES session keys: an RC4-only realm needs `EncryptionMode::Never`), so the
server can keep `AllowUnencrypted = false`.
`EncryptionMode::Never` sends the bodies in plaintext over HTTP. Over HTTPS
the AP-REQ carries a channel binding (RFC 5929 `tls-server-end-point`)
computed for the certificate learnt on an unauthenticated probe request;
that certificate is then pinned in the connection's verifier, so the
AP-REQ's connection, and every later one, presents that same certificate or
fails at its TLS handshake (any other server name than the endpoint's, the
`https://` proxy's own leg aside, is refused too: the proxy of
`WinrmConfig::proxy`, or else the `https://` proxy the environment gives for
`https://` endpoints; the operating system's proxy is never used; a host that is no valid
TLS server name once the URL is parsed is refused before the AP-REQ). Accepted by `CbtHardeningLevel = Strict`; a
server certificate with no binding hash (Ed25519, unknown algorithm) is
refused. `EncryptionMode::Never` over plain HTTP has none of this.

The KDC exchange runs on a bounded blocking pool (at most 32 concurrent per
client); a ticket request longer than `operation_timeout_secs + 10` seconds
fails with `WinrmError::Timeout`. The OS thread inside libkrb5 cannot be
cancelled, so set `[libdefaults] request_timeout` in `krb5.conf` to cap
libkrb5's own retries. On a Windows client the KDC call runs on a pool thread, which drops
any per-thread SSPI impersonation a caller set on the tokio worker.

Requirements: use a system MIT krb5 1.21.3 or later, or a vendor build with
the CVE-2024-37370 and CVE-2024-37371 fixes. `cargo audit` cannot see the
system library. The crate refuses a sealed answer with a non-zero extra count
(EC) whatever the library version.

Limits: WinRM sends its sealed Kerberos answers with sequence number 0, so
the Kerberos session detects no replay; each sealed answer is bound to its
request through `RelatesTo`, and a sealed request replayed by an active
attacker on the same authenticated connection is not detected. Sealing
protects this client's messages, not its authentication; see
[Choosing a transport](#choosing-a-transport) for the server settings it
relies on (`AllowUnencrypted = false`). On a Windows client the SSPI path of `cross-krb5` is built and
linted by the `kerberos-windows` CI job and not tested live: with
`--features kerberos`, `Auto` now seals over HTTP, and
`EncryptionMode::Never` is the way back if that fails. Over plain HTTP neither
NTLM nor Kerberos binds the authentication to the connection, so it can be
relayed onto another one: see [Choosing a transport](#choosing-a-transport).

### Certificate authentication

```rust
let client = WinrmClient::new(
    WinrmConfig {
        auth_method: AuthMethod::Certificate,
        client_cert_pem: Some("/path/to/cert.pem".into()),
        client_key_pem: Some("/path/to/key.pem".into()),
        ..WinrmConfig::https()
    },
    WinrmCredentials::new("admin", "", ""),
)?;
```

The private key stays in process memory for the client's lifetime, inside
`rustls` and `ring`, which do not wipe it on drop. The crate wipes the PEM text
it reads; the decoded key it hands to `rustls`, and the copies made while
decoding it, are not wiped. Protect core dumps, swap and hibernation files on
hosts that hold the key.

### Trusting an internal CA or pinning the certificate

By default the HTTPS listener must chain to the built-in Mozilla roots. For a
private CA, add its certificate; `platform_roots(true)` trusts the operating
system's certificate store instead.

```rust
let client = WinrmClient::builder(WinrmConfig::https())
    .add_root_certificates_pem("/etc/winrm/corp-ca.pem")
    .credentials(WinrmCredentials::new("admin", "pass", ""))
    .build()?;
```

The listener certificate must still name the host in its Subject Alternative
Name, and an intermediate CA the listener does not send must be added too; see
the rustdoc of `WinrmClientBuilder::add_root_certificates_pem`.

For a self-signed listener, or a connection by IP address, pin the listener
certificate by its SHA-256 fingerprint instead. The pin is then the whole trust
decision for the WinRM server: chain, dates and host name are not checked, and
the pin must be updated when the certificate is renewed (pin both fingerprints
during the switch). The leg to an `https://` proxy is verified with the trusted
roots, not with the pin, so a host that has the name of such a proxy is refused
while a pin is set.

```rust
let client = WinrmClient::builder(WinrmConfig::https())
    .pin_server_certificate_sha256("3f:a1:...:9c") // 64 hex digits, `:` optional
    .credentials(WinrmCredentials::new("admin", "pass", ""))
    .build()?;
```

`openssl s_client -connect <host>:5986 -servername <host> </dev/null | openssl
x509 -noout -fingerprint -sha256` prints the fingerprint; the rustdoc of
`WinrmClientBuilder::pin_server_certificate_sha256` shows how to compute it on
the server.

### PowerShell execution

```rust
let output = client.run_powershell("win-server", "$PSVersionTable | ConvertTo-Json").await?;
assert_eq!(output.exit_code, 0);
println!("{}", String::from_utf8_lossy(&output.stdout));
```

### Bounding a call with a total timeout

`run_command` and `run_powershell` wait as long as the command runs, so a
script that hangs silently (`pause`, a blocked process) blocks them. The
`*_with_timeout` variants give up after a total time: the command is
terminated, the remote shell is deleted, and the call returns
`WinrmError::Timeout(secs)` (the timeout rounded up to whole seconds).

```rust
use std::time::Duration;

match client
    .run_powershell_with_timeout("win-server", "Get-Service", Duration::from_secs(30))
    .await
{
    Ok(output) => println!("{}", String::from_utf8_lossy(&output.stdout)),
    Err(WinrmError::Timeout(secs)) => eprintln!("no answer after {secs}s"),
    Err(e) => return Err(e.into()),
}
```

`run_command_with_timeout` and `download_file_with_timeout` work the same way.

### Raw command execution

```rust
let output = client.run_command("win-server", "ipconfig", &["/all"]).await?;
println!("{}", String::from_utf8_lossy(&output.stdout));
```

`args` are joined into one `cmd.exe` command line on the host: never put untrusted text in them. See `WinrmClient::run_command`.

To pass an untrusted value to the host, put it in a `run_powershell` script as a literal built with `winrm_rs::quote_powershell_string`: the script reaches PowerShell unchanged (via `-EncodedCommand`, or streamed as UTF-8 over `stdin` with `-Command -` when longer than `cmd.exe`'s 8,191-character limit), and the quoted value is one verbatim string whatever it holds.

```rust
let script = format!("Get-Item -LiteralPath {}", winrm_rs::quote_powershell_string(user_path));
let output = client.run_powershell("win-server", &script).await?;
```

### Streaming output

```rust
use winrm_rs::StreamEvent;

let shell = client.open_shell("win-server").await?;
let mut stream = shell.stream_command("ping", &["-n", "4", "127.0.0.1"]).await?;
while let Some(event) = stream.next().await? {
    match event {
        StreamEvent::Stdout(chunk) => print!("{chunk}"),
        StreamEvent::Stderr(chunk) => eprint!("{chunk}"),
        StreamEvent::Exited(code) => eprintln!("exited: {code:?}"),
        _ => {}
    }
}
shell.close().await?;
```

`Shell::stream_powershell` works the same way (including streaming scripts larger than 8,100 characters over `stdin` and decoding PowerShell CLIXML on `stderr`). Attach per-stream `.with_timeout(...)`, `.with_cancel(...)`, or `.with_max_output_bytes(...)` before polling, or call `start_command` + `receive_next` directly for raw byte chunks.

### File transfer

```rust
use std::path::Path;

// Upload
let bytes = client.upload_file("win-server", Path::new("local.bin"), "C:\\remote\\file.bin").await?;

// Download
let bytes = client.download_file("win-server", "C:\\remote\\file.bin", Path::new("local.bin")).await?;
```

`remote_path` is opened as the remote account. Since 2.0 the client accepts
only drive-absolute remote paths (`C:\...`) and refuses UNC, WebDAV and
device paths, `\\?\` long paths and relative paths before anything is sent
(`RemotePathPolicy::LocalDrive`, the default). It also refuses a path whose
last component, after resolving `.` and `..`, is a DOS device name (`CON`,
`NUL`, `COM1`, `LPT1`, ...): Windows opens the device instead of a file, and
a printer port may be redirected to a network printer. A path with a
component made only of dots and blanks, other than `.` and `..`, is refused
as well (`C:\x\LPT1\. `): Windows does not read such a component the same
way everywhere. The host checks too, before it resolves or opens the path:
a drive letter that is a mapped network drive, or a `subst` drive on a
share, is refused there, and the error quotes the host
(`RemotePathPolicy::LocalDrive refuses 'T:\f.bin' (drive type 'Network')`).
That keeps a transfer from reading or writing a file on such a drive. It
does not keep Windows PowerShell from connecting to the network drives the
session sees when it starts, as the user of the session (with its
credentials under CredSSP or Basic): it does so whatever the path and the
policy.
With the `Any`
policy, a path may name a UNC share or a device path, and under CredSSP or
Basic a UNC path is reached with your credentials: never pass an untrusted
path. On the host, blocking outbound SMB (445) and WebDAV, the "Network
security: Restrict NTLM: Outgoing NTLM traffic to remote servers" policy, a
disabled WebClient service and Kerberos constrained delegation instead of
CredSSP all limit what such a path can reach. Uploads stream the file content
over `stdin` inside sealed/TLS WinRM `Send` envelopes (not on the
`powershell.exe` command line); downloads stream base64 on `stdout`, which
PowerShell transcription on the host records if enabled. Use
`upload_file_with_options` / `download_file_with_options` (and `TransferOptions`)
for progress callbacks, per-transfer download limits, or end-to-end SHA-256
verification.

To reach shares on purpose, typically a CredSSP double-hop, build the client
with `RemotePathPolicy::Any`. Only the builder chooses the policy:
`WinrmClient::new` always uses `LocalDrive`.

```rust
use winrm_rs::{RemotePathPolicy, WinrmClient};

let client = WinrmClient::builder(config)
    .credentials(credentials)
    .remote_path_policy(RemotePathPolicy::Any)
    .build()?;
```

Leave the default when remote paths come from anyone but you. Neither the
client's check nor the host's sees a symbolic link or a junction on the
host, which can still lead to a share, and the policy does not limit which
local files a path names.

### Handling errors

`WinrmError` says what failed by its variant, so a program decides without
reading a message:

```rust
use winrm_rs::WinrmError;

match client.run_powershell("win-server", "Get-Service").await {
    Ok(output) => println!("{}", String::from_utf8_lossy(&output.stdout)),
    // The server refuses the credentials, or the method: ask for them again.
    Err(WinrmError::AuthRejected(why)) => eprintln!("refused: {why}"),
    // Nothing was sent: the configuration cannot work as written.
    Err(WinrmError::Config(why)) => eprintln!("fix the configuration: {why}"),
    // The network path (connection, TLS) or a deadline. When the failure
    // came after the request was sent, the command may have run.
    Err(e @ (WinrmError::Http(_) | WinrmError::Connection(_) | WinrmError::Timeout(_))) => {
        eprintln!("no answer: {e}");
    }
    // An HTTP status that ends the exchange. The request was sent and may
    // have run: retry on a 503 only what is safe to run twice.
    Err(WinrmError::HttpStatus { status, message, .. }) => eprintln!("HTTP {status}: {message}"),
    // A SOAP fault, with its code.
    Err(WinrmError::Soap(fault)) => eprintln!("WinRM fault: {fault}"),
    Err(e) => return Err(e.into()),
}
```

The enum is `#[non_exhaustive]`, so the last arm stays, and a pattern on a
variant with named fields ends with `..`. The other variants are
`Authentication` (the authentication failed for another reason than the
server's refusal: a Kerberos ticket, a pinned certificate that does not
match), `Protocol`, `Ntlm` and `CredSsp` (an answer that does not follow the
protocol or does not verify), `OutputLimit` (`max_output_bytes`), `Transfer`
(a `TransferError`: the remote path, the local file, the host's refusal),
`Cancelled` and `Internal`. The messages are for people: their wording can
change between releases.

### Runnable examples

The [`examples/`](examples) directory holds complete programs, configured
through environment variables (`WINRM_HOST`, `WINRM_USER`, `WINRM_PASS`, ...;
the header of each file lists its own):

| Example | Shows |
|---|---|
| [`basic`](examples/basic.rs) | one PowerShell script over HTTPS, an internal CA, or plain HTTP |
| [`auth_methods`](examples/auth_methods.rs) | NTLM, Basic, Kerberos, Certificate and CredSSP; trusting a CA, a pinned certificate or the system store |
| [`streaming`](examples/streaming.rs) | reading a command's output while it runs (`open_shell`, `stream_command`, `StreamEvent`) |
| [`file_transfer`](examples/file_transfer.rs) | upload, a check on the host with `quote_powershell_string`, download |
| [`timeout_cancel`](examples/timeout_cancel.rs) | a total timeout, and cancellation on Ctrl+C, which also asks the host to end the command |

```sh
WINRM_HOST=win-server WINRM_USER=admin WINRM_PASS=password cargo run --example streaming
# Kerberos and CredSSP need their feature:
WINRM_HOST=server.corp.example WINRM_AUTH=kerberos cargo run --example auth_methods --features kerberos
```

## Configuration

`WinrmConfig` fields:

| Field | Default | Description |
|---|---|---|
| `port` | `None` | Listener port; `None` is 5986 with `use_tls`, 5985 without (`effective_port()`) |
| `use_tls` | `true` | Use HTTPS instead of HTTP (`WinrmConfig::http()` turns it off) |
| `accept_invalid_certs` | `false` | Skip certificate chain and host-name checks (test only; see its rustdoc) |
| `connect_timeout_secs` | `30` | TCP connection timeout |
| `operation_timeout_secs` | `60` | WinRM operation timeout (SOAP-level) |
| `auth_method` | `Ntlm` | `Basic`, `Ntlm`, `Kerberos`, `Certificate`, `CredSsp`, or `Negotiate` |
| `max_envelope_size` | `153600` | Maximum SOAP envelope size in bytes |
| `max_retries` | `0` | Retries for pre-send connect failures (`WinrmError::Http` with `is_connect()`, exponential backoff); never retries after sending or for CredSSP |
| `client_cert_pem` | `None` | Path to client cert PEM (Certificate auth) |
| `client_key_pem` | `None` | Path to client key PEM (Certificate auth) |
| `proxy` | `None` | Proxy URL as a `SecretString` (e.g. `SecretString::from("http://proxy:8080")`), wiped on drop; CredSSP takes `http://` and `socks5://` only |
| `codepage` | `65001` | Console output code page of the remote shell (65001 is UTF-8) |
| `working_directory` | `None` | Initial working directory of the remote shell; `None` is the user profile directory (see its rustdoc before naming a directory that others can write to) |
| `env_vars` | empty | Environment variables set in the remote shell when it is created |
| `encryption` | `Auto` | Message sealing for NTLM, Kerberos and Negotiate: `Auto` (over HTTP, and over HTTPS with `accept_invalid_certs`), `Always`, `Never`. Basic over plain HTTP requires `Never`; `Always` with Basic, Certificate or CredSSP is refused |
| `user_agent` | `None` | Custom HTTP `User-Agent` header; `None` sends `winrm-rs/<version>` |
| `idle_timeout_secs` | `None` | Shell idle timeout in seconds; `None` leaves the server's default |
| `max_output_bytes` | `Some(64 MiB)` | Cap on a command's stdout+stderr; `None` removes it |

### Proxies

- `proxy` takes `http://`, `https://`, `socks4://`, `socks4a://`, `socks5://` or `socks5h://` URLs; one without a scheme is taken as `http://`, and any other scheme is refused when the client is built. CredSSP is tunnelled through `http://` (`CONNECT`) and `socks5://` / `socks5h://` proxies, with TLS end-to-end to the host; it refuses an `https://` or `socks4://` proxy: one set in `proxy` when the client is built, one from the environment for the requests it applies to.
- With `proxy` unset, every request goes direct unless the client was built with `WinrmClientBuilder::use_env_proxy(true)` (off by default since 2.0; `WinrmClient::new` never reads the environment). Then the environment applies, CredSSP included (per request): `HTTP_PROXY` for `http://` endpoints, `HTTPS_PROXY` for `https://` endpoints, `ALL_PROXY` for both when the specific one is unset or unusable, and `NO_PROXY` for exclusions (names, domain suffixes, IP addresses, CIDR ranges, and `*` for every host name but no IP address; list `0.0.0.0/0,::/0` to leave every address out). Upper case is read before lower case, and a set but empty value counts as set; none applies when `REQUEST_METHOD` is set (CGI). A non-empty value that is not a usable proxy URL is ignored with a WARN. The operating system's proxy settings are never read. For such a client, `NO_PROXY=*` leaves every host name out of the proxy (not IP addresses). A client for plain HTTP that reads the environment may follow an environment proxy for every host not in `NO_PROXY` unless `proxy` is set; building it logs a WARN when one applies.
- Over plain HTTP, an `http://` or `https://` proxy forwards each request and keeps the server connection that NTLM or Kerberos authenticated; WinRM then sends sealed requests on it without credentials. A proxy that shares those server connections between its clients (RFC 4559 section 6 forbids it) lets its other users send requests that run as you, whenever the server accepts unencrypted messages. Keep `AllowUnencrypted = false` on the server, and prefer HTTPS or a SOCKS proxy. See [Choosing a transport](#choosing-a-transport). With `WinrmClientBuilder::proxy_session_auth(ProxySessionAuth::RequireWhenUnsealed)` or `Require`, the client needs `Proxy-Support: Session-Based-Authentication` on the server's 401 through such a proxy before it authenticates: `RequireWhenUnsealed` refuses `EncryptionMode::Never` without it and logs a WARN in sealed modes, `Require` refuses both. The default, `ProxySessionAuth::Allow`, does not check, so that deployments through proxies that do not send the header keep working.
- Credentials in a proxy URL reach `http://` and `socks5://` proxies in cleartext (`socks4://` ignores them); an `https://` proxy receives them inside TLS.

## Logging

winrm-rs logs through `tracing`. Below `trace` it logs no command text, arguments, scripts or WQL queries; `debug` adds the host (userinfo redacted), ids and argument counts. `trace` logs body lengths; the bodies, in plaintext, only on a client built with `WinrmClientBuilder::log_soap_bodies(true)` (target `winrm_rs::wire`), for debugging. The WARN about NTLM over plain HTTP has its own target, so it can be silenced alone: `RUST_LOG=info,winrm_rs::ntlm_over_http=error`.

## Roadmap

| Version | Milestone | Status |
|---|---|---|
| **v0.1** | NTLMv2 + Basic auth, command execution | Done |
| **v0.2** | Shell reuse + stdin piping | Done |
| **v0.3** | NTLM sealing, credentials security, retry | Done |
| **v0.4** | Kerberos + Certificate auth | Done |
| **v0.5** | File transfer, streaming output, proxy | Done |
| **v1.0** | Stable public API, TLS channel binding, CI/CD | Done |
| **v1.4** | `before_send` request hook | Done |
| **v2.0** | HTTPS on 5986 by default, `WinrmConfig::https()` / `http()` presets, opt-in environment proxies and SOAP body logging | Done |
| **v2.1** | MSRV 1.99, four more runnable examples | Done |
| **v3.0** | Errors typed by cause (breaking), server answers read with an XML parser, host-side check of transfer paths, MSRV 1.100 | Done |
| **v3.1** | Protocol, ASN.1 DER, NTLM-over-TLS and CredSSP hardening, relaxed builder typestate, transfer timeout/cancel | Done |
| **v3.2** | Streaming file transfers, `CommandStream` API, modular transport, Kerberos-in-CredSSP, `AuthMethod::Negotiate`, CredSSP stabilization | **Current** |

## Comparison

| | **winrm-rs** | **pywinrm** (Python) | **masterzen/winrm** (Go) |
|---|---|---|---|
| Async | native async/await | no | no |
| NTLM | pure Rust (NTLMv2) | via requests-ntlm | built-in |
| Kerberos | via cross-krb5 (v0.4) | via requests-kerberos | built-in |
| Certificate | built-in (v0.4) | yes | yes |
| CredSSP | feature `credssp` (NTLM & Kerberos) | via pywinrm[credssp] | built-in |
| Message encryption | NTLM sealing (v0.3), Kerberos sealing | NTLM, Kerberos, CredSSP | NTLM and Kerberos (opt-in) |
| TLS backend | rustls | OpenSSL | Go stdlib |
| PowerShell encoding | built-in | built-in | built-in |
| Shell reuse | yes (v0.2) | yes | yes |
| File transfer | base64 chunked (v0.5) | yes | yes |
| Streaming | poll-based (v0.5) | low-level API only (`get_command_output_raw`) | yes (`io.Reader` / `io.Writer`) |
| Binary size | single static binary | interpreter | single binary |

## Contributing

Contributions are welcome. Please open an issue to discuss larger changes before submitting a PR.
[CONTRIBUTING.md](CONTRIBUTING.md) lists every check CI runs; the short loop is:

```sh
cargo nextest run                           # run tests
cargo clippy --all-targets -- -D warnings   # lint
cargo +nightly fmt --check                  # format check
```

To report a vulnerability, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## Fuzzing

Everything the crate parses off the network — NTLM messages, WS-Management
SOAP responses, CredSSP DER and HTTP heads — and everything it splices into an
outgoing request is covered by 22 libFuzzer targets. They assert protocol invariants
(no input can inject XML markup into an envelope, no Type 3 security buffer
escapes its message, `encode`/`decode` roundtrip) rather than only the absence
of panics.

```sh
scripts/fuzz.sh list                          # targets and dictionaries
scripts/fuzz.sh smoke                         # replay the committed seeds
scripts/fuzz.sh run                           # 60s per target
scripts/fuzz.sh run fuzz_asn1_ts_request 900  # one target, 15 minutes
```

Requires the nightly toolchain and `cargo-fuzz`. See
[`fuzz/README.md`](fuzz/README.md) for the full target table. Every PR runs a
short pass; a longer campaign runs nightly in CI.

## Integration tests

Most tests run against `wiremock` and need no external setup. The suite under
[`tests/integration_real/`](tests/integration_real/main.rs) targets a real
Windows host and is ignored by default (and excluded from the crates.io
tarball). To run it, set the following
environment variables and use `--ignored`:

| Variable | Required | Default | Description |
|---|---|---|---|
| `WINRM_TEST_HOST` | yes | — | Hostname or IP of the target Windows box |
| `WINRM_TEST_PASS` | yes | — | Password for the test account |
| `WINRM_TEST_USER` | no | `vagrant` | Username |
| `WINRM_TEST_PORT` | no | `5985` | Port of the plain-HTTP listener: the tests build their HTTP clients on `WinrmConfig::http()` with this port |
| `WINRM_TEST_HTTPS_PORT` | for the HTTPS legs | `55986` | Port of the HTTPS listener the HTTPS legs connect to |
| `WINRM_TEST_HTTPS_CERT_SHA256` | for the HTTPS legs | — | SHA-256 fingerprint of the HTTPS listener certificate, pinned by the tests that verify it; required for the HTTPS legs (`basic_over_https_works`, `http_proxy_connect_carries_https`, the CredSSP tests) |

```sh
WINRM_TEST_HOST=192.0.2.10 \
WINRM_TEST_USER=Administrator \
WINRM_TEST_PASS='secret' \
cargo test --test integration_real -- --ignored
```

## Cargo features

| Feature | Status | Notes |
|---|---|---|
| *(default)* | stable | NTLMv2, Basic, Certificate auth; no optional deps |
| `blocking` | stable | Synchronous wrapper (`winrm_rs::blocking::BlockingClient`, `BlockingShell`, `BlockingCommandStream`) backed by an internal single-threaded Tokio runtime |
| `kerberos` | stable | Pulls `cross-krb5` (and `libgssapi` on Unix); supports default ticket cache (`kinit`), explicit client principal (`kerberos_principal`), and `kinit`-free password acquisition on Unix (`kerberos_password_auth`) |
| `credssp` | stable | Double-hop delegation (negotiates Kerberos inside SPNEGO when combined with `--features kerberos` and a local ticket is available, otherwise NTLMv2). Needs `use_tls = true` with a verified certificate: it refuses `accept_invalid_certs = true`, so pin the listener certificate with `pin_server_certificate_sha256` or trust its CA with `add_root_certificates_pem`. Reaches the host through no proxy, or an `http://` or `socks5://` one set in `WinrmConfig::proxy` or, with `use_env_proxy(true)`, taken from the environment per request (an `https://` or `socks4://` proxy is refused). It does not apply `max_retries` (see `AuthMethod::CredSsp`). Each request holds one of the connection slots shared with the other connection-bound methods for its whole exchange (32 per host, 128 per client). Validated end-to-end against Windows Server 2016, 2019, 2022 and 2025 (workgroup and Active Directory domain controller, both NTLMv2 and Kerberos-in-CredSSP); not against Server 2012 R2, whose HTTPS listener shares no cipher suite with `rustls`. Delegates your cleartext password to the target: use it only toward hosts you trust as much as the account. Transfers refuse UNC paths by default since 2.0, so a double-hop to a share needs `.remote_path_policy(RemotePathPolicy::Any)` on the builder. Links the host OpenSSL; see below. |

### `credssp` and the host OpenSSL

The `credssp` feature links the host's OpenSSL (libssl) through `openssl-sys`: dynamically by default, statically with `OPENSSL_STATIC=1`, from a chosen install with `OPENSSL_DIR`. Building needs the headers and `pkg-config` (`libssl-dev pkg-config` on Debian and Ubuntu, `openssl-devel` on Fedora and RHEL).

The inner CredSSP TLS client runs on that library. It parses records the server controls, including the server certificate, before any Kerberos or NTLM authentication and with certificate verification off (the inner channel is bound by `pubKeyAuth` instead). Keep that library on a branch that still receives security fixes, from OpenSSL upstream or from your distribution's backports. As of `openssl-sys` 0.9.118 it builds against OpenSSL 1.1.0, 1.1.1, 3.x and 4.x and LibreSSL 3.5 to 4.4. This crate is interop-tested only with OpenSSL 3.5 against Windows Server 2016, 2019, 2022, and 2025. LibreSSL builds but has never been tested against SChannel. Each CredSSP handshake logs the OpenSSL version loaded at run time (`debug` level, target `winrm_rs::credssp`).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT) at your option.
