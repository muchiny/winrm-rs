// Kerberos authentication for WinRM.
//
// Requires the `kerberos` feature. Uses `cross-krb5` which leverages
// the system Kerberos library (libkrb5 on Linux, SSPI on Windows).
//
// Prerequisites: either a local Kerberos ticket cache (`kinit user@REALM` /
// SSPI, optionally selecting a principal via
// `WinrmClientBuilder::kerberos_principal`) or direct password acquisition on
// Unix via `WinrmClientBuilder::kerberos_password_auth(true)`.
//
// The tokens are raw Kerberos GSS-API tokens (mechanism krb5, RFC 4121), not
// SPNEGO: they ride on the `Negotiate` HTTP scheme, whose Windows acceptor
// takes a bare Kerberos token as well as a SPNEGO one.
//
// Message encryption (MS-WSMV 2.2.9.1) wraps each SOAP body with the GSS-API
// context established on the connection (`gss_wrap`, confidentiality on) and
// frames it like NTLM sealing (`auth/sealed.rs`), with the security header in
// the layout Windows SSPI uses (see `windows_layout`).

use crate::auth::AuthTransport;
use crate::error::WinrmError;

#[cfg_attr(
    not(feature = "kerberos"),
    expect(
        dead_code,
        reason = "without the feature, `send_authenticated` fails before reading a field"
    )
)]
pub(crate) struct KerberosAuth {
    /// The SPN the ticket is asked for, e.g. `HTTP/win-server.corp.local`.
    pub(crate) service_principal: String,
    /// Optional explicit client principal (e.g. `alice@CORP.LOCAL`) selected
    /// from the credential cache or SSPI, or used with password-based
    /// acquisition.
    #[cfg(feature = "kerberos")]
    pub(crate) client_principal: Option<String>,
    /// Optional client password for direct KDC acquisition via RFC 5588
    /// `gss_acquire_cred_with_password` (Unix only, shared via `Arc` so no
    /// per-request heap copy is made).
    #[cfg(all(feature = "kerberos", unix))]
    pub(crate) client_password: Option<std::sync::Arc<zeroize::Zeroizing<String>>>,
    /// Largest response body read (see `transport::max_response_bytes`).
    pub(crate) max_response_bytes: usize,
    /// Budget of one ticket request: the request budget of the client
    /// (`operation_timeout_secs + 10` seconds).
    pub(crate) kdc_timeout: std::time::Duration,
    /// Ticket requests in flight for the client (see [`run_blocking_bounded`]).
    pub(crate) kdc_slots: std::sync::Arc<tokio::sync::Semaphore>,
}

/// Run `f`, a blocking library call (the KDC exchange of libkrb5 or SSPI),
/// on tokio's blocking pool instead of an async worker, within `budget`.
///
/// `f` starts once a slot of `slots` is free, and the wait for it counts in
/// `budget`. The slot stays held until `f` returns: a call that outlives its
/// budget cannot be cancelled, so it keeps its slot (and its pool thread) and
/// the number of such calls is at most the size of `slots`. A call that
/// exceeds `budget` gives `WinrmError::Timeout` (in whole seconds, at least
/// 1); one that panics gives `WinrmError::Internal`.
#[cfg(any(feature = "kerberos", test))]
async fn run_blocking_bounded<T: Send + 'static>(
    budget: std::time::Duration,
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    f: impl FnOnce() -> Result<T, WinrmError> + Send + 'static,
) -> Result<T, WinrmError> {
    let run = async {
        let permit = slots
            .acquire_owned()
            .await
            .map_err(|_| WinrmError::Internal("Kerberos: KDC slot semaphore closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|e| WinrmError::Internal(format!("Kerberos: library call failed: {e}")))?
    };
    tokio::time::timeout(budget, run)
        .await
        .unwrap_or_else(|_| Err(WinrmError::Timeout(budget.as_secs().max(1))))
}

/// The pure parts of Kerberos message encryption (no GSS-API call): wrap
/// token checks, the Windows layout, the sealed-answer framing. Built with
/// the `kerberos` feature, and for tests and the fuzz targets (`__internal`)
/// without it. `check_bound_certificate`, `StepOutcome`, `PendingStep` and
/// `finish_mutual` are the exception: they are built with the `kerberos`
/// feature and for tests, not for the fuzz targets.
#[cfg(any(feature = "kerberos", feature = "__internal", test))]
mod wire {
    use crate::auth::sealed;
    use crate::error::WinrmError;

    /// MIME protocol of a Kerberos-sealed body. The tokens go under the
    /// `Negotiate` HTTP scheme, so Windows expects the SPNEGO protocol name even
    /// though the context is a raw Kerberos one; `HTTP-Kerberos-session-encrypted`
    /// gets HTTP 415 (measured on Server 2025). pypsrp likewise sends the Kerberos
    /// name only after the `Kerberos` scheme.
    pub(super) const SEALING_PROTOCOL: &str = sealed::SPNEGO_PROTOCOL;

    // --- RFC 4121 wrap tokens (section 4.2.6.2) ---

    /// Token identifier of a wrap token.
    pub(super) const TOK_ID_WRAP: [u8; 2] = [0x05, 0x04];
    /// Flags (octet 2): sent by the context acceptor.
    pub(super) const FLAG_SENT_BY_ACCEPTOR: u8 = 0x01;
    /// Flags (octet 2): the data is encrypted.
    pub(super) const FLAG_SEALED: u8 = 0x02;
    /// Length of the wrap token header (`TOK_ID` .. `SND_SEQ`).
    pub(super) const TOKEN_HEADER_LEN: usize = 16;
    /// Length of the confounder that follows the token header in the
    /// security header of an AES wrap token.
    pub(super) const CONFOUNDER_LEN: usize = 16;
    /// Largest security header accepted in a sealed answer: an AES wrap token
    /// header is 60 bytes (16-byte token header, 16-byte confounder, 16-byte
    /// encrypted header copy, 12-byte checksum).
    pub(super) const MAX_SEALED_HEADER_LEN: usize = 1024;

    /// Error for a sealed answer that is not what MS-WSMV and RFC 4121 ask
    /// for, or that does not unseal: what the server sent.
    pub(super) fn sealing_error(what: impl std::fmt::Display) -> WinrmError {
        WinrmError::Protocol(format!("Kerberos message encryption: {what}"))
    }

    /// Error for a request the Kerberos library of this machine could not
    /// seal, or sealed in a layout Windows does not read. Nothing was sent.
    pub(super) fn wrap_error(what: impl std::fmt::Display) -> WinrmError {
        WinrmError::Authentication(format!("Kerberos message encryption: {what}"))
    }

    /// Turn a wrap token produced by `gss_wrap_iov` with separate header, data,
    /// padding and trailer buffers (rotation count 0) into the layout Windows
    /// SSPI produces and expects: security header = token header with RRC set
    /// to the trailer length, then the trailer, then the rest of the header
    /// (RFC 4121 4.2.5 "right rotation"); data = encrypted data then padding.
    /// This is byte for byte what MIT `gss_wrap_iov` gives without a trailer
    /// buffer, the buffers pyspnego sends to WinRM.
    ///
    /// A header that is not an RFC 4121 sealed wrap token from the initiator,
    /// or already rotated, is refused (RC4 contexts use another token format).
    /// With no trailer (SSPI on Windows), the header is already in that layout.
    pub(crate) fn windows_layout(
        header: &[u8],
        data: &[u8],
        padding: &[u8],
        trailer: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), WinrmError> {
        let mut out_data = Vec::with_capacity(data.len().saturating_add(padding.len()));
        out_data.extend_from_slice(data);
        out_data.extend_from_slice(padding);
        if trailer.is_empty() {
            // SSPI's header is already rotated. An empty or foreign header means
            // the library emulated the IOV call (whole token in `data`): refuse.
            if header.len() < TOKEN_HEADER_LEN || header.get(..2) != Some(&TOK_ID_WRAP[..]) {
                return Err(wrap_error(
                    "the Kerberos library returned no separate wrap token header",
                ));
            }
            let flags = header.get(2).copied().unwrap_or_default();
            if flags & FLAG_SEALED == 0 || flags & FLAG_SENT_BY_ACCEPTOR != 0 {
                return Err(wrap_error(
                    "the session key does not produce RFC 4121 sealed wrap tokens (AES enctypes \
                     are required)",
                ));
            }
            return Ok((header.to_vec(), out_data));
        }
        let (token_header, confounder) = header
            .split_at_checked(TOKEN_HEADER_LEN)
            .ok_or_else(|| wrap_error("wrap token header too short"))?;
        let flags = token_header.get(2).copied().unwrap_or_default();
        if token_header.get(..2) != Some(&TOK_ID_WRAP[..])
            || flags & FLAG_SEALED == 0
            || flags & FLAG_SENT_BY_ACCEPTOR != 0
        {
            return Err(wrap_error(
                "the session key does not produce RFC 4121 sealed wrap tokens (AES enctypes \
                 are required)",
            ));
        }
        if token_header.get(6..8) != Some(&[0, 0][..]) {
            return Err(wrap_error("wrap token already rotated"));
        }
        let rrc = u16::try_from(trailer.len()).map_err(|_| wrap_error("wrap trailer too long"))?;
        let mut out_header = Vec::with_capacity(header.len().saturating_add(trailer.len()));
        out_header.extend_from_slice(token_header.get(..6).unwrap_or_default());
        out_header.extend_from_slice(&rrc.to_be_bytes());
        out_header.extend_from_slice(token_header.get(8..).unwrap_or_default());
        out_header.extend_from_slice(trailer);
        out_header.extend_from_slice(confounder);
        Ok((out_header, out_data))
    }

    /// Verify the RFC 4121 wrap token header of an acceptor-sealed token:
    /// at least `TOKEN_HEADER_LEN` bytes, `TOK_ID_WRAP`, `FLAG_SENT_BY_ACCEPTOR`,
    /// `FLAG_SEALED`, and zero extra count (`EC == 0`, defense in depth against
    /// CVE-2024-37370/37371 on older system MIT krb5).
    pub(crate) fn check_acceptor_wrap_header(token: &[u8]) -> Result<&[u8], WinrmError> {
        let header = token
            .get(..TOKEN_HEADER_LEN)
            .ok_or_else(|| sealing_error("sealed answer shorter than a wrap token header"))?;
        let flags = header.get(2).copied().unwrap_or_default();
        if header.get(..2) != Some(&TOK_ID_WRAP[..]) {
            return Err(sealing_error("sealed answer is not an RFC 4121 wrap token"));
        }
        if flags & FLAG_SENT_BY_ACCEPTOR == 0 {
            return Err(sealing_error("sealed answer was not sent by the server"));
        }
        if flags & FLAG_SEALED == 0 {
            return Err(sealing_error("answer is signed but not encrypted"));
        }
        if header.get(4..6) != Some(&[0, 0][..]) {
            return Err(sealing_error(
                "sealed answer has a non-zero extra count (EC): a DCE-style or EC != 0 server, \
                 which this client does not accept",
            ));
        }
        Ok(header)
    }

    /// Check that `frame.sealed` (security header then data of a sealed
    /// answer) is an RFC 4121 wrap token sent by the acceptor with its data
    /// encrypted, framed the way Windows frames it: a zero extra count (EC),
    /// and a security header of `TOKEN_HEADER_LEN + RRC + CONFOUNDER_LEN`
    /// bytes (60 for the rotation count of 28 that Windows sends), where the
    /// header length is what the framing leaves besides `frame.length` bytes
    /// of data. The token's integrity is checked by unwrap.
    ///
    /// Its sequence number is not checked: WinRM sends `SND_SEQ` 0 in every
    /// answer (measured on Server 2025), so it cannot detect a replay. The
    /// transport binds each sealed answer to its request through `RelatesTo`
    /// instead (see `soap::parser::check_relates_to`).
    pub(crate) fn check_acceptor_sealed(frame: &sealed::Frame<'_>) -> Result<(), WinrmError> {
        let token = frame.sealed;
        let header = check_acceptor_wrap_header(token)?;
        let header_len = token
            .len()
            .checked_sub(frame.length)
            .ok_or_else(|| sealing_error("sealed answer shorter than its plaintext length"))?;
        let Some(rrc) = header
            .get(6..8)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_be_bytes)
        else {
            return Err(sealing_error(
                "sealed answer shorter than a wrap token header",
            ));
        };
        tracing::trace!(
            target: "winrm_rs::kerberos::sealed",
            ec = 0u16,
            rrc,
            header_len,
            "sealed answer framing"
        );
        let expected = TOKEN_HEADER_LEN
            .checked_add(usize::from(rrc))
            .and_then(|n| n.checked_add(CONFOUNDER_LEN));
        if expected != Some(header_len) {
            return Err(sealing_error(
                "security header length does not match the token's rotation count (RRC)",
            ));
        }
        Ok(())
    }

    /// Parse a sealed answer: the exact MS-WSMV framing ([`sealed::parse`]) with
    /// the SPNEGO protocol and a Kerberos security header of
    /// `TOKEN_HEADER_LEN..=MAX_SEALED_HEADER_LEN` bytes.
    pub(crate) fn parse_sealed_answer(data: &[u8]) -> Result<sealed::Frame<'_>, WinrmError> {
        sealed::parse(
            data,
            SEALING_PROTOCOL,
            |len| {
                if (TOKEN_HEADER_LEN..=MAX_SEALED_HEADER_LEN).contains(&len) {
                    Ok(())
                } else {
                    Err("Kerberos header length out of range")
                }
            },
            |what| sealing_error(format!("sealed answer: {what} ({} bytes)", data.len())),
        )
    }

    /// Check that the connection which carried the AP-REQ presented the
    /// certificate the channel binding was computed for. Without a bound
    /// certificate (plain HTTP) there is nothing to check; with one, only the
    /// very same, certainly known certificate passes.
    #[cfg(any(feature = "kerberos", test))]
    pub(crate) fn check_bound_certificate(
        bound: Option<&[u8]>,
        peer: &crate::auth::PeerCertificate,
    ) -> Result<(), WinrmError> {
        let Some(bound) = bound else {
            return Ok(());
        };
        match peer {
            crate::auth::PeerCertificate::Known(der) if der.as_slice() == bound => Ok(()),
            _ => Err(WinrmError::Authentication(
                "Kerberos over TLS: the connection that carried the AP-REQ did not present the \
                 certificate its channel binding was computed for; refusing the context"
                    .into(),
            )),
        }
    }

    /// What one step of a pending security context gave.
    #[cfg(any(feature = "kerberos", test))]
    pub(crate) enum StepOutcome<C> {
        /// The context is established; `extra_token` tells whether the library
        /// also produced a final token to send to the server.
        Finished { ctx: C, extra_token: bool },
        /// The context needs another round trip.
        Continue,
    }

    /// A security context that is not yet established, behind the library
    /// that implements it (so the decisions on its outcome can be tested).
    #[cfg(any(feature = "kerberos", test))]
    pub(crate) trait PendingStep: Sized {
        /// The established context.
        type Ctx;

        /// Feed the server's token to the pending context.
        fn step(self, token: &[u8]) -> Result<StepOutcome<Self::Ctx>, String>;
    }

    /// Complete a context with the server's AP-REP (mutual authentication):
    /// the token must be there, and a single step must finish the context
    /// with nothing more to send, which is all WinRM supports.
    #[cfg(any(feature = "kerberos", test))]
    pub(crate) fn finish_mutual<P: PendingStep>(
        pending: P,
        server_token: Option<Vec<u8>>,
    ) -> Result<P::Ctx, WinrmError> {
        let server_token = server_token.ok_or_else(|| {
            WinrmError::Authentication(
                "Kerberos: the server sent no mutual authentication token, so no context \
                 for message encryption"
                    .into(),
            )
        })?;
        match pending.step(&server_token) {
            Ok(StepOutcome::Finished {
                ctx,
                extra_token: false,
            }) => Ok(ctx),
            Ok(StepOutcome::Finished { .. } | StepOutcome::Continue) => Err(WinrmError::Protocol(
                "Kerberos: the context needs another round trip, which WinRM does not \
                     support"
                    .into(),
            )),
            Err(e) => Err(WinrmError::Authentication(format!(
                "Kerberos mutual authentication failed: {e}"
            ))),
        }
    }
}

#[cfg(any(all(feature = "credssp", feature = "kerberos"), test))]
use wire::check_acceptor_wrap_header;
#[cfg(feature = "kerberos")]
use wire::{SEALING_PROTOCOL, check_bound_certificate, finish_mutual, sealing_error};
#[cfg(any(feature = "kerberos", feature = "__internal", test))]
pub(crate) use wire::{check_acceptor_sealed, parse_sealed_answer, windows_layout};

/// Error for a non-2xx answer to an unsealed Kerberos request. Over plain
/// HTTP, a bare HTTP 500 (no SOAP fault, empty body) is what Windows answers
/// when it requires message encryption (`AllowUnencrypted = false`): say so.
#[cfg(any(feature = "kerberos", test))]
fn unsealed_error(status: reqwest::StatusCode, body: &str, over_http: bool) -> WinrmError {
    crate::auth::error_for_status(status.as_u16(), body, || {
        if over_http && status.as_u16() == 500 && body.trim().is_empty() {
            format!(
                "HTTP {status} with an empty body to an unencrypted Kerberos request over \
                 HTTP: the server most likely requires message encryption \
                 (AllowUnencrypted = false); use EncryptionMode::Auto or Always (Kerberos \
                 sealing) or HTTPS (use_tls = true)"
            )
        } else {
            format!("HTTP {status}: {}", crate::auth::excerpt(body))
        }
    })
}

/// Output buffers of an encrypting wrap: header, data, padding, trailer.
#[cfg(feature = "kerberos")]
type WrapParts = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// A Kerberos security context established on one connection, used to seal
/// that connection's messages.
#[cfg(feature = "kerberos")]
pub(crate) struct KerberosSession {
    ctx: cross_krb5::ClientCtx,
}

#[cfg(feature = "kerberos")]
impl KerberosSession {
    /// Wrap a SOAP body (confidentiality on) and frame it (MS-WSMV 2.2.9.1).
    pub(crate) fn seal_body(&mut self, body: &str) -> Result<(String, Vec<u8>), WinrmError> {
        let (header, data, padding, trailer) = self.wrap_parts(body.as_bytes())?;
        let (header, data) = windows_layout(&header, &data, &padding, &trailer)?;
        // As pypsrp: the announced length counts the padding (none with AES).
        let original_len = body.len().saturating_add(padding.len());
        Ok(crate::auth::sealed::frame(
            SEALING_PROTOCOL,
            original_len,
            &header,
            &data,
        ))
    }

    /// `gss_wrap_iov` of `plaintext`, encrypted: (header, data, padding,
    /// trailer).
    #[cfg(not(windows))]
    fn wrap_parts(&mut self, plaintext: &[u8]) -> Result<WrapParts, WinrmError> {
        use cross_krb5::K5Ctx;
        let iov = self
            .ctx
            .wrap_iov(true, plaintext.into())
            .map_err(|e| wire::wrap_error(format!("wrap failed: {e}")))?;
        let (header, rest) = iov.into_inner();
        let (data, rest) = rest.into_inner();
        let (padding, trailer) = rest.into_inner();
        Ok((
            header.to_vec(),
            data.to_vec(),
            padding.to_vec(),
            trailer.to_vec(),
        ))
    }

    /// `EncryptMessage` of `plaintext` (SSPI): (header, data, padding, no
    /// trailer), the header already in the Windows layout.
    #[cfg(windows)]
    fn wrap_parts(&mut self, plaintext: &[u8]) -> Result<WrapParts, WinrmError> {
        use cross_krb5::K5Ctx;
        let iov = self
            .ctx
            .wrap_iov(true, plaintext.into())
            .map_err(|e| wire::wrap_error(format!("wrap failed: {e}")))?;
        let (header, rest) = iov.into_inner();
        let (data, padding) = rest.into_inner();
        Ok((header.to_vec(), data.to_vec(), padding.to_vec(), Vec::new()))
    }

    /// Parse and unwrap a sealed answer. The framing must be exact (see
    /// [`crate::auth::sealed::parse`]), the token an encrypted wrap token from
    /// the server that unwraps with this context, and the plaintext as long
    /// as announced.
    pub(crate) fn unseal_body(&mut self, data: &[u8]) -> Result<String, WinrmError> {
        use cross_krb5::K5Ctx;
        let bad =
            |what: &str| sealing_error(format!("sealed answer: {what} ({} bytes)", data.len()));
        let frame = parse_sealed_answer(data)?;
        // The rotated header followed by the data is a complete RFC 4121
        // token; the library undoes the rotation (RRC).
        check_acceptor_sealed(&frame)?;
        let plaintext = self
            .ctx
            .unwrap(frame.sealed)
            .map_err(|e| sealing_error(format!("unwrap failed: {e}")))?;
        if plaintext.len() != frame.length {
            return Err(bad("plaintext length differs from OriginalContent Length"));
        }
        String::from_utf8(plaintext.to_vec()).map_err(|_| bad("plaintext is not UTF-8"))
    }

    /// Wrap `plaintext` as an encrypted RFC 4121 GSS-API wrap token for
    /// CredSSP (`pubKeyAuth` and `authInfo`).
    #[cfg(feature = "credssp")]
    pub(crate) fn wrap_raw(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WinrmError> {
        use cross_krb5::K5Ctx;
        let wrapped = self
            .ctx
            .wrap(true, plaintext)
            .map_err(|e| wire::wrap_error(format!("wrap failed: {e}")))?;
        Ok(wrapped.to_vec())
    }

    /// Verify and unwrap an acceptor-sealed RFC 4121 GSS-API wrap token from
    /// CredSSP (`pubKeyAuth`). Refuses unsealed or initiator-flagged tokens
    /// before invoking `gss_unwrap`.
    #[cfg(feature = "credssp")]
    pub(crate) fn unwrap_raw(&mut self, token: &[u8]) -> Result<Vec<u8>, WinrmError> {
        use cross_krb5::K5Ctx;
        check_acceptor_wrap_header(token)?;
        let plaintext = self
            .ctx
            .unwrap(token)
            .map_err(|e| sealing_error(format!("unwrap failed: {e}")))?;
        Ok(plaintext.to_vec())
    }
}

/// Complete a pending CredSSP Kerberos context with the server's AP-REP.
#[cfg(all(feature = "credssp", feature = "kerberos"))]
pub(crate) fn finish_credssp_mutual(
    pending: cross_krb5::PendingClientCtx,
    server_token: &[u8],
) -> Result<KerberosSession, WinrmError> {
    let ctx = finish_mutual(pending, Some(server_token.to_vec()))?;
    Ok(KerberosSession { ctx })
}

/// Pre-initiated Kerberos client context and initial AP-REQ token.
#[cfg(feature = "kerberos")]
pub(crate) struct KerberosInitial {
    pub(crate) pending: cross_krb5::PendingClientCtx,
    pub(crate) token: Vec<u8>,
    /// Reusable password-acquired GSS-API initiator credential (Unix only) so
    /// an HTTPS `Negotiate` probe does not trigger a second KDC AS-REQ when
    /// re-binding the AP-REQ with TLS channel bindings.
    #[cfg(unix)]
    pub(crate) cred: Option<libgssapi::credential::Cred>,
}

/// Outcome of attempting to initiate a Kerberos client context locally.
#[cfg(feature = "kerberos")]
pub(crate) enum KerberosInit {
    /// A valid service ticket was acquired and the initial AP-REQ token built.
    Ready(KerberosInitial),
    /// Local Kerberos initiation could not acquire a ticket for this target
    /// (e.g., no TGT, unknown realm, or SPN not in KDC). Safe to fall back
    /// before anything is sent on the wire.
    Unavailable(String),
}

/// The library's pending client context, seen through the testable seam.
#[cfg(feature = "kerberos")]
impl wire::PendingStep for cross_krb5::PendingClientCtx {
    type Ctx = cross_krb5::ClientCtx;

    fn step(self, token: &[u8]) -> Result<wire::StepOutcome<Self::Ctx>, String> {
        use cross_krb5::Step;
        match cross_krb5::PendingClientCtx::step(self, token) {
            Ok(Step::Finished((ctx, extra))) => Ok(wire::StepOutcome::Finished {
                ctx,
                extra_token: extra.is_some(),
            }),
            Ok(Step::Continue(_)) => Ok(wire::StepOutcome::Continue),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Acquire a fresh Kerberos initiator credential directly from the KDC using
/// `principal` and `password` via GSS-API `gss_acquire_cred_with_password`
/// (RFC 5588), without requiring an external `kinit` or touching `KRB5CCNAME`.
#[cfg(all(feature = "kerberos", unix))]
fn acquire_cred_with_password(
    principal: &str,
    password: &str,
) -> Result<libgssapi::credential::Cred, String> {
    use libgssapi::credential::{Cred as GssCred, CredUsage};
    use libgssapi::name::Name;
    use libgssapi::oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL, OidSet};

    let name = Name::new(principal.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
        .and_then(|n| n.canonicalize(Some(GSS_MECH_KRB5)))
        .map_err(|e| format!("client principal: {e}"))?;
    let mechs = OidSet::singleton(GSS_MECH_KRB5).map_err(|e| format!("krb5 mechanism OID: {e}"))?;
    GssCred::acquire_with_password(
        Some(&name),
        password,
        None,
        CredUsage::Initiate,
        Some(&mechs),
    )
    .map_err(|e| e.to_string())
}

#[cfg(feature = "kerberos")]
impl KerberosAuth {
    /// Attempt to initiate a Kerberos client context and produce the raw
    /// GSS-API initial token (AP-REQ).
    ///
    /// Distinguishes target ticket unavailability ([`KerberosInit::Unavailable`],
    /// e.g. no TGT in cache or target SPN absent from the KDC) from hard
    /// client-authentication, transport, or runtime errors (`Authentication`,
    /// `Timeout`, `Internal`). When `kerberos_password_auth(true)` is active,
    /// any failure of `gss_acquire_cred_with_password` (wrong password,
    /// revoked account, KDC unreachable/blocked) fails closed with
    /// [`WinrmError::Authentication`] so [`AuthMethod::Negotiate`](crate::AuthMethod::Negotiate)
    /// and CredSSP never silently downgrade to NTLMv2.
    pub(crate) async fn try_initiate(
        &self,
        channel_bindings: Option<Vec<u8>>,
    ) -> Result<KerberosInit, WinrmError> {
        self.try_initiate_with_cred(
            channel_bindings,
            #[cfg(unix)]
            None,
        )
        .await
    }

    async fn try_initiate_with_cred(
        &self,
        channel_bindings: Option<Vec<u8>>,
        #[cfg(unix)] preacquired_cred: Option<libgssapi::credential::Cred>,
    ) -> Result<KerberosInit, WinrmError> {
        let service_principal = self.service_principal.clone();
        let client_principal = self.client_principal.clone();
        #[cfg(unix)]
        let client_password = self.client_password.as_ref().map(std::sync::Arc::clone);
        run_blocking_bounded(self.kdc_timeout, self.kdc_slots.clone(), move || {
            use cross_krb5::{ClientCtx, InitiateFlags};
            // Empty flags: mutual authentication and confidentiality are both
            // requested and required by cross-krb5.
            #[cfg(unix)]
            if let Some(gss_cred) = preacquired_cred {
                return match ClientCtx::new_with_cred(
                    InitiateFlags::empty(),
                    cross_krb5::Cred::from(gss_cred),
                    &service_principal,
                    channel_bindings.as_deref(),
                ) {
                    Ok((pending, token)) => Ok(KerberosInit::Ready(KerberosInitial {
                        pending,
                        token: token.to_vec(),
                        cred: None,
                    })),
                    Err(e) => Ok(KerberosInit::Unavailable(e.to_string())),
                };
            }
            #[cfg(unix)]
            if let Some(password) = client_password {
                let Some(principal) = client_principal.as_deref() else {
                    return Err(WinrmError::Internal(
                        "Kerberos password auth without resolved client principal".into(),
                    ));
                };
                // Client credential acquisition against the KDC fails closed:
                // wrong password, revoked/expired account, or blocked KDC must
                // not silently fall back to NTLMv2 under Negotiate or CredSSP.
                let gss_cred =
                    acquire_cred_with_password(principal, password.as_str()).map_err(|e| {
                        WinrmError::Authentication(format!(
                            "Kerberos password authentication failed: {e}"
                        ))
                    })?;
                return match ClientCtx::new_with_cred(
                    InitiateFlags::empty(),
                    cross_krb5::Cred::from(gss_cred.clone()),
                    &service_principal,
                    channel_bindings.as_deref(),
                ) {
                    Ok((pending, token)) => Ok(KerberosInit::Ready(KerberosInitial {
                        pending,
                        token: token.to_vec(),
                        cred: Some(gss_cred),
                    })),
                    Err(e) => Ok(KerberosInit::Unavailable(e.to_string())),
                };
            }
            match ClientCtx::new(
                InitiateFlags::empty(),
                client_principal.as_deref(),
                &service_principal,
                channel_bindings.as_deref(),
            ) {
                Ok((pending, token)) => Ok(KerberosInit::Ready(KerberosInitial {
                    pending,
                    token: token.to_vec(),
                    #[cfg(unix)]
                    cred: None,
                })),
                Err(e) => Ok(KerberosInit::Unavailable(e.to_string())),
            }
        })
        .await
    }

    /// Encode a raw Kerberos GSS-API token as an HTTP `Negotiate` header value.
    fn negotiate_header(token: &[u8]) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        format!("Negotiate {}", B64.encode(token))
    }

    /// The first Kerberos token for the service principal, and the pending
    /// context it starts.
    ///
    /// `channel_bindings` is the application data of the GSS-API channel
    /// bindings (`tls-server-end-point:` and the certificate hash over
    /// HTTPS), carried in the AP-REQ authenticator.
    async fn initiate(
        &self,
        channel_bindings: Option<Vec<u8>>,
    ) -> Result<(cross_krb5::PendingClientCtx, String), WinrmError> {
        self.initiate_with_cred(
            channel_bindings,
            #[cfg(unix)]
            None,
        )
        .await
    }

    async fn initiate_with_cred(
        &self,
        channel_bindings: Option<Vec<u8>>,
        #[cfg(unix)] preacquired_cred: Option<libgssapi::credential::Cred>,
    ) -> Result<(cross_krb5::PendingClientCtx, String), WinrmError> {
        match self
            .try_initiate_with_cred(
                channel_bindings,
                #[cfg(unix)]
                preacquired_cred,
            )
            .await?
        {
            KerberosInit::Ready(init) => Ok((init.pending, Self::negotiate_header(&init.token))),
            KerberosInit::Unavailable(e) => {
                Err(WinrmError::Authentication(format!("Kerberos init: {e}")))
            }
        }
    }

    /// The server's Kerberos token (`WWW-Authenticate: Negotiate <token>`).
    fn server_token(headers: &reqwest::header::HeaderMap) -> Result<Option<Vec<u8>>, WinrmError> {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        let Some(token_b64) = headers
            .get_all("WWW-Authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| v.strip_prefix("Negotiate "))
        else {
            return Ok(None);
        };
        B64.decode(token_b64.trim_ascii()).map(Some).map_err(|e| {
            WinrmError::Protocol(format!("Kerberos: bad b64 in WWW-Authenticate: {e}"))
        })
    }

    /// The server certificate of an HTTPS endpoint, learnt before the AP-REQ
    /// (whose channel bindings depend on it) from an unauthenticated request
    /// with an empty body on the dedicated client `http` (Windows answers it
    /// with a 401 and closes that connection).
    async fn endpoint_certificate(
        &self,
        http: &reqwest::Client,
        cert: Option<&crate::tls::CertHandle>,
        url: &str,
    ) -> Result<Vec<u8>, WinrmError> {
        use reqwest::header::CONTENT_TYPE;
        let resp = http
            .post(url)
            .header(CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .header("Content-Length", "0")
            .send()
            .await
            .map_err(crate::auth::send_error)?;
        let peer = crate::auth::peer_certificate(&resp, cert);
        let _ = crate::auth::read_body_capped(resp, self.max_response_bytes).await;
        match peer {
            crate::auth::PeerCertificate::Known(der) => Ok(der),
            crate::auth::PeerCertificate::Ambiguous | crate::auth::PeerCertificate::Unknown => {
                Err(WinrmError::Authentication(
                    "Kerberos over TLS: the server certificate of the connection is unknown or \
                     ambiguous; refusing to authenticate without a certain channel binding"
                        .into(),
                ))
            }
        }
    }

    /// Establish a Kerberos context on the connection of the dedicated client
    /// `http`: a request with an empty body (as pypsrp does) carrying the
    /// AP-REQ, whose answer must carry the server's AP-REP (mutual
    /// authentication), which completes the context. No SOAP body crosses
    /// before the context exists. The flag is set when the server answered
    /// with `Connection: close`: that connection, and the context bound to
    /// it, is then gone.
    ///
    /// Over HTTPS the AP-REQ carries channel bindings (RFC 5929
    /// `tls-server-end-point`) for the certificate the endpoint presented on
    /// the unauthenticated probe (see [`Self::endpoint_certificate`]). That
    /// certificate is then pinned in `cert`, the dedicated client's own
    /// verifier, for the client's whole life: any later connection of the
    /// client (the AP-REQ's, and every one after) whose handshake presents
    /// another certificate fails before a byte of HTTP is written. The
    /// answer's certificate is also compared with it (defence in depth).
    pub(crate) async fn establish(
        &self,
        http: &reqwest::Client,
        cert: Option<&crate::tls::CertHandle>,
        url: &str,
    ) -> Result<(KerberosSession, bool), WinrmError> {
        self.establish_with_initial(http, cert, url, None).await
    }

    /// Like [`Self::establish`], reusing an already-initiated plain-HTTP
    /// [`KerberosInitial`] when `url` is not `https://` so Negotiate does not
    /// acquire a second token before sending the AP-REQ. Over `https://`, the
    /// unbound pending context is dropped and a CBT-bound token is initiated
    /// after probing and pinning the server certificate, reusing any
    /// password-acquired GSS-API credential so the KDC is not hit with a second
    /// AS-REQ.
    pub(crate) async fn establish_with_initial(
        &self,
        http: &reqwest::Client,
        cert: Option<&crate::tls::CertHandle>,
        url: &str,
        initial: Option<KerberosInitial>,
    ) -> Result<(KerberosSession, bool), WinrmError> {
        use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
        let bound = if url.starts_with("https://") {
            let der = self.endpoint_certificate(http, cert, url).await?;
            // Pin it before the AP-REQ: Windows closed the probe's
            // connection, so the AP-REQ goes on a new one, whose handshake
            // must present this very certificate or fail before any byte of
            // the request is written.
            let handle = cert.ok_or_else(|| {
                WinrmError::Internal(
                    "Kerberos over TLS: no verifier to pin the bound certificate".into(),
                )
            })?;
            handle.pin(der.clone())?;
            Some(der)
        } else {
            None
        };
        let (pending, auth_header) = match (bound.as_deref(), initial) {
            (None, Some(init)) => (init.pending, Self::negotiate_header(&init.token)),
            (bound_der, initial) => {
                // Drop the unbound `PendingClientCtx` before reusing its
                // `gss_cred` handle so MIT krb5 never sees concurrent access to
                // the underlying `MEMORY:` credential cache.
                #[cfg(unix)]
                let preacquired = initial.and_then(|init| {
                    drop(init.pending);
                    init.cred
                });
                #[cfg(not(unix))]
                drop(initial);
                let bindings = bound_der
                    .map(|der| {
                        crate::ntlm::crypto::tls_server_end_point(der).ok_or_else(|| {
                            WinrmError::Authentication(format!(
                                "Kerberos channel binding: {}",
                                crate::ntlm::crypto::NO_BINDING_HASH
                            ))
                        })
                    })
                    .transpose()?;
                self.initiate_with_cred(
                    bindings,
                    #[cfg(unix)]
                    preacquired,
                )
                .await?
            }
        };
        let resp = http
            .post(url)
            .header(CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .header(
                AUTHORIZATION,
                crate::auth::authorization_value(&auth_header)?,
            )
            .header("Content-Length", "0")
            .send()
            .await
            .map_err(crate::auth::send_error)?;
        check_bound_certificate(
            bound.as_deref(),
            &crate::auth::peer_certificate(&resp, cert),
        )?;
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(WinrmError::AuthRejected(
                "Kerberos authentication rejected (or, over HTTPS, its channel binding)".into(),
            ));
        }
        let closing = crate::auth::announces_close(resp.headers());
        let server_token = Self::server_token(resp.headers())?;
        let body = crate::auth::read_text_capped(resp, self.max_response_bytes).await?;
        if !status.is_success() {
            return Err(crate::auth::error_for_status(
                status.as_u16(),
                &body,
                || {
                    format!(
                        "HTTP {status} to the Kerberos authentication request: {}",
                        crate::auth::excerpt(&body)
                    )
                },
            ));
        }
        let ctx = finish_mutual(pending, server_token)?;
        Ok((KerberosSession { ctx }, closing))
    }
    /// Send one unsealed Kerberos request over plain HTTP using an
    /// already-initiated [`KerberosInitial`] (used by `AuthMethod::Negotiate`
    /// after pre-flight ticket acquisition).
    pub(crate) async fn send_authenticated_with_initial(
        &self,
        http: &reqwest::Client,
        url: &str,
        body: String,
        initial: KerberosInitial,
    ) -> Result<String, WinrmError> {
        self.send_initiated(
            http,
            url,
            body,
            initial.pending,
            &Self::negotiate_header(&initial.token),
        )
        .await
    }

    async fn send_initiated(
        &self,
        http: &reqwest::Client,
        url: &str,
        body: String,
        ctx: cross_krb5::PendingClientCtx,
        auth_header: &str,
    ) -> Result<String, WinrmError> {
        use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};

        let resp = http
            .post(url)
            .header(CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .header(
                AUTHORIZATION,
                crate::auth::authorization_value(auth_header)?,
            )
            .body(body)
            .send()
            .await
            .map_err(crate::auth::send_error)?;

        // Handle mutual auth (server sends back a token).
        //
        // Verifying the server token is the GSS-API mutual-auth check: it
        // proves the server holds the SPN's keytab. Silently ignoring a
        // step() error would let an unauthenticated server pass.
        if let Some(server_token) = Self::server_token(resp.headers())? {
            ctx.step(&server_token).map_err(|e| {
                WinrmError::Authentication(format!("Kerberos mutual authentication failed: {e}"))
            })?;
        }

        if resp.status().as_u16() == 401 {
            return Err(WinrmError::AuthRejected(
                "Kerberos authentication rejected".into(),
            ));
        }

        let status = resp.status();
        let body = crate::auth::read_text_capped(resp, self.max_response_bytes).await?;
        if !status.is_success() {
            return Err(unsealed_error(status, &body, url.starts_with("http://")));
        }
        Ok(body)
    }
}

#[cfg(feature = "kerberos")]
impl AuthTransport for KerberosAuth {
    /// Unsealed request over plain HTTP (`EncryptionMode::Never`): a new
    /// context per request, its token authenticating the request that
    /// carries the body in plaintext. The server's AP-REP is verified when
    /// the answer carries one, but not required: nothing on this path is
    /// protected, the answer included. (HTTPS and sealing run on dedicated
    /// connections through [`Self::establish`], which requires it.)
    async fn send_authenticated(
        &self,
        http: &reqwest::Client,
        url: &str,
        body: String,
    ) -> Result<String, WinrmError> {
        let (ctx, auth_header) = self.initiate(None).await?;
        self.send_initiated(http, url, body, ctx, &auth_header)
            .await
    }
}

#[cfg(not(feature = "kerberos"))]
impl AuthTransport for KerberosAuth {
    // Not an `async fn`: the refusal is ready at once.
    fn send_authenticated(
        &self,
        _http: &reqwest::Client,
        _url: &str,
        _body: String,
    ) -> impl Future<Output = Result<String, WinrmError>> {
        std::future::ready(Err(WinrmError::Config(
            "Kerberos auth requires the 'kerberos' feature: \
             cargo add winrm-rs --features kerberos"
                .into(),
        )))
    }
}

#[cfg(test)]
mod layout_tests;

#[cfg(test)]
#[cfg(not(feature = "kerberos"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stub_returns_a_config_error() {
        let auth = KerberosAuth {
            service_principal: "HTTP/test".into(),
            max_response_bytes: 1024,
            kdc_timeout: std::time::Duration::from_secs(1),
            kdc_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let http = crate::transport::test_http_client();
        let result = auth
            .send_authenticated(&http, "http://unused", "body".into())
            .await;
        // Must be Err — kills the Ok(String::new()) and Ok("xyzzy") mutants.
        assert!(result.is_err(), "stub must return Err, got Ok");
        match result.unwrap_err() {
            WinrmError::Config(msg) => {
                assert!(
                    msg.contains("kerberos") && msg.contains("feature"),
                    "error should mention kerberos feature, got: {msg}"
                );
            }
            other => panic!("expected Config, got: {other}"),
        }
    }
}
