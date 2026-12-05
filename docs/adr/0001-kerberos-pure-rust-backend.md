# ADR 0001: Per-client Kerberos Auth and Pure-Rust Backend Evaluation

- **Status**: Accepted (3.x series)
- **Date**: 2026-12-05
- **Scope**: `kerberos` feature (`src/auth/kerberos.rs`, `src/builder.rs`, `Cargo.toml`)

## Context

`winrm-rs` implements Kerberos authentication (over HTTP Negotiate, HTTPS with
channel binding + pinning, MS-WSMV message sealing, `AuthMethod::Negotiate`, and
Kerberos-inside-CredSSP) using `cross-krb5` (`0.5.0`), which delegates to
`libgssapi` (`0.11.0`, linking system MIT krb5 / Heimdal) on Unix and Win32 SSPI
on Windows.

Two operational pain points arise in automated and containerized deployments:

1. **Per-client identities without process-global environment variables**:
   Callers running multi-tenant or unattended jobs want to authenticate without
   a prior external `kinit` or mutating `KRB5CCNAME` / `KRB5_KTNAME` (which is
   process-global, racy across threads, and `unsafe` in Rust 2024).
2. **Build-time C toolchain dependencies**: Enabling `kerberos` on Linux or
   macOS requires system Kerberos development headers (`libkrb5-dev` /
   Homebrew `krb5`) and `libclang` (via `bindgen` in `libgssapi-sys`), which
   complicates minimal container builds and cross-compilation.

`winrm-rs` enforces `#![forbid(unsafe_code)]` crate-wide (`Cargo.toml`
`[lints.rust]`), `multiple-versions = "deny"` (`deny.toml`), and `cargo vet`
supply-chain verification.

## Findings

### 1. What `cross-krb5 0.5.0` and `libgssapi 0.11.0` support safely

Auditing `cross-krb5 0.5.0` and `libgssapi 0.11.0` (the latest crates.io
releases as of December 2026) shows:

| Capability | `cross-krb5 0.5.0` / `libgssapi 0.11.0` | Safe under `unsafe_code = "forbid"`? |
|---|---|---|
| Select explicit client principal (`principal: Option<&str>`) | Supported on Unix (`gss_acquire_cred` with `Name`) and Windows (`AcquireCredentialsHandleW`) | Yes |
| Acquire TGT directly with `(principal, password)` (`gss_acquire_cred_with_password`, RFC 5588) | Supported on Unix (`libgssapi::credential::Cred::acquire_with_password`, converts via `cross_krb5::Cred::from`); not exposed on Windows SSPI in `cross-krb5` | Yes (Unix) |
| Explicit `ccache` or `client_keytab` per call (`gss_acquire_cred_from` + `gss_key_value_set_desc`) | **Not wrapped** by `libgssapi 0.11.0` (only `gss_store_cred_into` exists behind `s4u`); raw symbol is `unsafe extern "C"` in `libgssapi-sys` | **No** |

Mutating `KRB5CCNAME` / `KRB5_KTNAME` around a mutex is rejected: `std::env::set_var`
is `unsafe` in Rust 2024 and unsound whenever another thread reads environment
variables (including `libc` / `libkrb5` / DNS resolvers).

Relaxing `unsafe_code = "forbid"` in `winrm-rs` solely to call
`libgssapi_sys::gss_acquire_cred_from` is also rejected: it would weaken a
crate-wide safety invariant for an MIT-krb5-only C extension (unavailable on
Heimdal and Apple GSS) that belongs upstream in `libgssapi`.

### 2. Evaluation of pure-Rust Kerberos backends

#### Option A: `sspi` (`Devolutions/sspi-rs`, 0.23.x)

- **Strengths**:
  - Pure-Rust Kerberos 5, NTLM, Negotiate, and CredSSP (`tsssp`) with RFC 4120
    AS/TGS exchanges, RFC 2782 DNS SRV KDC discovery (`dns_resolver`),
    `EncryptMessage`/`DecryptMessage`, and programmatic keytab/ccache support
    (paired with `ccache-io` / keytab parsing).
  - Eliminates `libkrb5-dev` and `libclang`/`bindgen` on Linux and macOS.
  - Actively maintained by Devolutions for IronRDP.
- **Risks and costs**:
  - **Dependency and supply-chain footprint**: pulls a substantial tree
    (`picky-asn1*`, `picky-krb`, crypto crates, optional `hickory-resolver` /
    `reqwest`), colliding with `deny.toml`'s `multiple-versions = "deny"` and
    adding dozens of crypto/ASN.1 crates to audit under `cargo vet`.
  - **OS ticket cache parity**: on Linux enterprise hosts using `KCM:` (SSSD),
    `KEYRING:`, PKINIT smartcards, or `krb5.conf` plugins (`canonicalize`,
    `includedir`, `dns_canonicalize_hostname`), a pure-Rust engine does not
    automatically match the host's `libkrb5` configuration. On Windows, native
    LSASS SSO / Credential Guard requires Win32 SSPI anyway.
  - **WinRM wire-level sealing & CBT verification**: WinRM sealing requires
    exact RFC 4121 wrap token formatting with Windows SSPI right-rotation
    (`RRC = 28`, `EC = 0`, 60-byte security header for AES-SHA1), mutual
    authentication (`AP-REP`), `tls-server-end-point` channel bindings
    (`CbtHardeningLevel = Strict`), and CredSSP-over-Kerberos interop across
    Windows Server 2016–2025. Every invariant currently proven against real
    MIT KDC and Server 2025 AD DC would need full re-validation.

#### Option B: `krb5` / `rskrb5-ng` / `krb5-gss`

- **Strengths**: narrower scope than `sspi-rs`, pure-Rust `FILE`/`DIR` ccache
  and keytab handling without C headers.
- **Risks and costs**: lower ecosystem adoption and security-audit maturity than
  MIT krb5 or `sspi-rs`; same OS ticket cache (`KCM:` / `KEYRING:` / Windows
  SSPI) gap and full `cargo vet` + live WinRM sealing validation required.

#### Option C: Upstream `Cred::acquire_from` in `libgssapi` + `cross-krb5`

- **Strengths**: ~80 lines of isolated FFI inside `libgssapi` (behind an
  MIT-only feature alongside `s4u`), forwarded through `cross-krb5::Cred`.
  Preserves `#![forbid(unsafe_code)]` in `winrm-rs`, keeps OS `KCM:`/`KEYRING:`/
  `krb5.conf` and Windows SSPI compatibility, and adds zero crypto or ASN.1
  dependencies.
- **Limitation**: does not remove `libkrb5-dev` / `libclang` in minimal Linux
  containers.

## Decision

1. **In 3.x (implemented now)**:
   - Keep `cross-krb5` as the `kerberos` backend and keep `#![forbid(unsafe_code)]`.
   - Ship `WinrmClientBuilder::kerberos_principal` (Unix + Windows) so callers
     can pick a specific identity from a `DIR:`/`KCM:`/`KEYRING:` collection or
     SSPI without mutating `KRB5CCNAME`.
   - Ship `WinrmClientBuilder::kerberos_password_auth` (Unix, via
     `libgssapi::credential::Cred::acquire_with_password`, already in
     `Cargo.lock`) so unattended Linux/macOS callers can authenticate via
     Kerberos directly from `WinrmCredentials` without an external `kinit`.
2. **Per-client `ccache` / `client_keytab` paths**:
   - Track as an upstream contribution to `estokes/libgssapi`
     (`Cred::acquire_from` wrapping `gss_acquire_cred_from`) and `cross-krb5`,
     rather than introducing `unsafe` FFI inside `winrm-rs`.
3. **Pure-Rust Kerberos (`sspi-rs`)**:
   - Defer to a dedicated opt-in feature (e.g. `kerberos-pure-rust`, target
     4.0 or later) rather than replacing `cross-krb5`, gated on:
     - passing `cargo deny` without version-duplication regressions;
     - `cargo vet` audit coverage of its ASN.1 and Kerberos crypto crates;
     - end-to-end verification of MS-WSMV RFC 4121 sealing, HTTPS CBT
       (`Strict`), and Kerberos-in-CredSSP against the Windows Server 2016–2025
       AD DC bench and MIT KDC CI job.

## Consequences

- Zero new crates added to `Cargo.lock`; `#![forbid(unsafe_code)]` remains intact.
- Unix callers gain `kinit`-free Kerberos authentication (`kerberos_password_auth`)
  and multi-principal selection (`kerberos_principal`) immediately.
- Container users wanting zero C headers continue using NTLMv2 over HTTPS with
  certificate verification (or wait for an audited opt-in pure-Rust Kerberos
  feature), while Kerberos users needing explicit per-client `ccache`/`keytab`
  files have a documented upstream path instead of unsafe workarounds.
