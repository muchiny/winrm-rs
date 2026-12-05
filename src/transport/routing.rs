//! Per-auth routing, client construction policies, HTTP client assembly, and
//! pre-built per-client authenticators.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::auth::basic::BasicAuth;
use crate::auth::certificate::CertificateAuth;
#[cfg(feature = "credssp")]
use crate::auth::credssp::{CredSspAuth, CredSspConnOptions, CredSspTls};
use crate::auth::kerberos::KerberosAuth;
use crate::auth::ntlm::NtlmAuth;
use crate::config::{AuthMethod, EncryptionMode, WinrmConfig, WinrmCredentials};
use crate::error::WinrmError;
use crate::tls::ClientAuthCert;

use super::TransportOptions;
use super::host::{log_host, url_host};
use super::pool::{ConnGate, ConnGateLayer, MAX_KDC_IN_FLIGHT, SlotGuard};
use super::proxy;

/// Error when CredSSP is selected without the `credssp` feature enabled.
#[cfg(not(feature = "credssp"))]
pub(super) const CREDSSP_FEATURE_REQUIRED: &str =
    "CredSSP authentication requires the `credssp` cargo feature";

/// The construction error of a CredSSP client with `accept_invalid_certs`.
pub(super) const CREDSSP_UNAUTHENTICATED_TLS: &str = "CredSSP refuses accept_invalid_certs = true. Set it \
     to false and either pin the listener certificate with pin_server_certificate_sha256 or \
     trust its CA with add_root_certificates_pem: the delegated password and every SOAP body \
     would otherwise cross an unauthenticated HTTPS connection";

/// The construction error of a Basic client over HTTPS with
/// `accept_invalid_certs`.
pub(super) const BASIC_UNVERIFIED_TLS: &str = "Basic sends the password to a server whose certificate is not \
     verified: set accept_invalid_certs = false and pin the certificate with \
     pin_server_certificate_sha256 or add a root with add_root_certificates_pem";

/// How [`super::HttpTransport::send_soap`] sends a request, from the
/// configuration alone. [`Route::needs_conn_slot`] is the only place that
/// decides which requests queue for a connection slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    /// Basic on the shared client.
    Basic,
    /// Client certificate on the shared client.
    Certificate,
    /// CredSSP, on its own connection per request, which holds a connection
    /// slot for its whole exchange.
    CredSsp,
    /// NTLM unsealed over plain HTTP, a handshake per request on the shared
    /// client.
    NtlmPlain,
    /// NTLM unsealed over HTTPS, on a dedicated connection.
    NtlmOverTls,
    /// NTLM or Kerberos sealed, on a dedicated connection.
    Sealed,
    /// Kerberos unsealed over HTTPS, on a dedicated connection.
    KerberosOverTls,
    /// Kerberos unsealed over plain HTTP on the shared client; without the
    /// `kerberos` feature, every Kerberos request (its error says the feature
    /// is needed).
    KerberosPlain,
    /// Negotiate (Kerberos with NTLMv2 fallback) unsealed over HTTPS, on a
    /// dedicated connection (only compiled when the `kerberos` feature is on).
    #[cfg(feature = "kerberos")]
    NegotiateOverTls,
    /// Negotiate (Kerberos with NTLMv2 fallback) unsealed over plain HTTP on
    /// the shared client (only compiled when the `kerberos` feature is on).
    #[cfg(feature = "kerberos")]
    NegotiatePlain,
}

impl Route {
    /// The route of every request under `config`.
    pub(super) fn for_config(config: &WinrmConfig) -> Self {
        let seals = seals_for(config);
        match config.auth_method {
            AuthMethod::Basic => Self::Basic,
            AuthMethod::Certificate => Self::Certificate,
            AuthMethod::CredSsp => Self::CredSsp,
            AuthMethod::Kerberos if !cfg!(feature = "kerberos") => Self::KerberosPlain,
            AuthMethod::Ntlm | AuthMethod::Kerberos | AuthMethod::Negotiate if seals => {
                Self::Sealed
            }
            AuthMethod::Kerberos if config.use_tls => Self::KerberosOverTls,
            AuthMethod::Kerberos => Self::KerberosPlain,
            #[cfg(feature = "kerberos")]
            AuthMethod::Negotiate if config.use_tls => Self::NegotiateOverTls,
            #[cfg(feature = "kerberos")]
            AuthMethod::Negotiate => Self::NegotiatePlain,
            #[cfg(not(feature = "kerberos"))]
            AuthMethod::Ntlm | AuthMethod::Negotiate if config.use_tls => Self::NtlmOverTls,
            #[cfg(not(feature = "kerberos"))]
            AuthMethod::Ntlm | AuthMethod::Negotiate => Self::NtlmPlain,
            #[cfg(feature = "kerberos")]
            AuthMethod::Ntlm if config.use_tls => Self::NtlmOverTls,
            #[cfg(feature = "kerberos")]
            AuthMethod::Ntlm => Self::NtlmPlain,
        }
    }

    /// Whether a request on this route runs on a dedicated connection, and
    /// so first takes a connection slot.
    pub(super) fn needs_conn_slot(self) -> bool {
        match self {
            Self::Sealed | Self::NtlmOverTls | Self::KerberosOverTls => true,
            #[cfg(feature = "kerberos")]
            Self::NegotiateOverTls => true,
            Self::CredSsp => cfg!(feature = "credssp"),
            Self::Basic | Self::Certificate | Self::NtlmPlain | Self::KerberosPlain => false,
            #[cfg(feature = "kerberos")]
            Self::NegotiatePlain => false,
        }
    }
}

/// Shared Kerberos request limits owned by [`PreparedAuth`] for `Kerberos` and
/// `Negotiate` clients.
pub(super) struct KerberosConfig {
    max_response_bytes: usize,
    kdc_timeout: Duration,
    kdc_slots: Arc<tokio::sync::Semaphore>,
    #[cfg(feature = "kerberos")]
    client_principal: Option<String>,
    #[cfg(all(feature = "kerberos", unix))]
    client_password: Option<Arc<Zeroizing<String>>>,
}

const MAX_KERBEROS_PRINCIPAL_LEN: usize = 512;

/// Validated Kerberos client-credential options extracted during client build.
struct ResolvedKerberos {
    #[cfg(feature = "kerberos")]
    principal: Option<String>,
    #[cfg(all(feature = "kerberos", unix))]
    password_auth: bool,
}

fn validate_kerberos_principal(principal: &str) -> Result<(), WinrmError> {
    if principal.is_empty()
        || principal.len() > MAX_KERBEROS_PRINCIPAL_LEN
        || principal
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(WinrmError::Config(
            "kerberos_principal must be non-empty, at most 512 bytes, and contain no whitespace \
             or control characters"
                .into(),
        ));
    }
    if principal.contains('\\') || principal.contains('/') {
        return Err(WinrmError::Config(
            "kerberos_principal must be a single-component `user` or `user@REALM` without `\\` \
             or `/`"
                .into(),
        ));
    }
    if let Some((local, realm)) = principal.split_once('@')
        && (local.is_empty() || realm.is_empty() || realm.contains('@'))
    {
        return Err(WinrmError::Config(
            "kerberos_principal must have the form `user` or `user@REALM` with non-empty user \
             and realm parts"
                .into(),
        ));
    }
    Ok(())
}

fn derive_kerberos_principal(
    explicit: Option<&str>,
    username: &str,
    domain: &str,
) -> Result<String, WinrmError> {
    if let Some(principal) = explicit {
        return Ok(principal.to_string());
    }
    if username.is_empty() {
        return Err(WinrmError::Config(
            "kerberos_password_auth requires a client principal (set kerberos_principal or \
             WinrmCredentials::username)"
                .into(),
        ));
    }
    if username.contains('\\') {
        return Err(WinrmError::Config(
            "kerberos_password_auth cannot derive a Kerberos principal from `DOMAIN\\user` \
             syntax; pass an explicit kerberos_principal(\"user@REALM\") instead"
                .into(),
        ));
    }
    let derived = if username.contains('@') || domain.is_empty() {
        username.to_string()
    } else {
        if domain.contains('@') {
            return Err(WinrmError::Config(
                "kerberos_password_auth: WinrmCredentials::domain must not contain `@`".into(),
            ));
        }
        format!("{username}@{}", domain.to_ascii_uppercase())
    };
    validate_kerberos_principal(&derived).map_err(|_| {
        WinrmError::Config(
            "kerberos_password_auth: derived Kerberos principal is invalid (must form `user` or \
             `user@REALM` with no whitespace, control characters, `\\`, or `/`, at most 512 bytes)"
                .into(),
        )
    })?;
    Ok(derived)
}

fn resolve_kerberos_options(
    config: &WinrmConfig,
    credentials: &WinrmCredentials,
    opts: &TransportOptions,
) -> Result<ResolvedKerberos, WinrmError> {
    let explicit = opts.kerberos_principal.as_deref();
    if let Some(principal) = explicit {
        validate_kerberos_principal(principal)?;
        if !cfg!(feature = "kerberos") {
            return Err(WinrmError::Config(
                "kerberos_principal requires the `kerberos` cargo feature".into(),
            ));
        }
        if !matches!(
            config.auth_method,
            AuthMethod::Kerberos | AuthMethod::Negotiate | AuthMethod::CredSsp
        ) {
            return Err(WinrmError::Config(
                "kerberos_principal only applies to AuthMethod::Kerberos, \
                 AuthMethod::Negotiate, or AuthMethod::CredSsp"
                    .into(),
            ));
        }
    }
    if opts.kerberos_password_auth {
        if !cfg!(feature = "kerberos") {
            return Err(WinrmError::Config(
                "kerberos_password_auth requires the `kerberos` cargo feature".into(),
            ));
        }
        if !cfg!(unix) {
            return Err(WinrmError::Config(
                "kerberos_password_auth is only supported on Unix (GSS-API RFC 5588); Windows \
                 SSPI does not support password-based Kerberos acquisition through cross-krb5"
                    .into(),
            ));
        }
        if !matches!(
            config.auth_method,
            AuthMethod::Kerberos | AuthMethod::Negotiate | AuthMethod::CredSsp
        ) {
            return Err(WinrmError::Config(
                "kerberos_password_auth only applies to AuthMethod::Kerberos, \
                 AuthMethod::Negotiate, or AuthMethod::CredSsp"
                    .into(),
            ));
        }
        let pw = credentials.password.expose_secret();
        if pw.is_empty() {
            return Err(WinrmError::Config(
                "kerberos_password_auth requires a non-empty password in WinrmCredentials".into(),
            ));
        }
        if pw.contains('\0') {
            return Err(WinrmError::Config(
                "kerberos_password_auth does not support passwords containing NUL bytes".into(),
            ));
        }
    }
    let principal = if opts.kerberos_password_auth {
        Some(derive_kerberos_principal(
            explicit,
            &credentials.username,
            &credentials.domain,
        )?)
    } else {
        explicit.map(str::to_string)
    };
    #[cfg(not(feature = "kerberos"))]
    let _ = principal;
    Ok(ResolvedKerberos {
        #[cfg(feature = "kerberos")]
        principal,
        #[cfg(all(feature = "kerberos", unix))]
        password_auth: opts.kerberos_password_auth,
    })
}

impl KerberosConfig {
    fn from_config(
        config: &WinrmConfig,
        max_response_bytes: usize,
        #[cfg(feature = "kerberos")] client_principal: Option<String>,
        #[cfg(all(feature = "kerberos", unix))] client_password: Option<Arc<Zeroizing<String>>>,
    ) -> Self {
        Self {
            max_response_bytes,
            kdc_timeout: Duration::from_secs(config.operation_timeout_secs.saturating_add(10)),
            kdc_slots: Arc::new(tokio::sync::Semaphore::new(MAX_KDC_IN_FLIGHT)),
            #[cfg(feature = "kerberos")]
            client_principal,
            #[cfg(all(feature = "kerberos", unix))]
            client_password,
        }
    }
}

/// Pre-built authenticator owned by an [`super::HttpTransport`] for its
/// lifetime.
///
/// Building the authenticator once at construction avoids cloning the password
/// into a fresh `Zeroizing<String>` or re-encoding Basic credentials on every
/// request, and drops unused `WinrmCredentials` immediately for Certificate
/// and Kerberos clients.
pub(super) enum PreparedAuth {
    Basic(BasicAuth),
    Certificate(CertificateAuth),
    Ntlm(NtlmAuth),
    Kerberos(KerberosConfig),
    #[cfg(feature = "kerberos")]
    Negotiate {
        ntlm: NtlmAuth,
        kerberos: KerberosConfig,
    },
    #[cfg(feature = "credssp")]
    CredSsp(CredSspAuth),
    #[cfg(not(feature = "credssp"))]
    CredSspUnavailable,
}

impl PreparedAuth {
    /// Build the client's authenticator once from `config`, `credentials`, and
    /// resolved transport state.
    pub(super) fn build(
        config: &WinrmConfig,
        credentials: WinrmCredentials,
        opts: &TransportOptions,
        #[cfg(feature = "credssp")] credssp_tls: Option<Arc<CredSspTls>>,
        #[cfg(feature = "credssp")] credssp_dial: Arc<proxy::CredSspDial>,
    ) -> Result<Self, WinrmError> {
        let resolved_krb = resolve_kerberos_options(config, &credentials, opts)?;
        #[cfg(not(feature = "kerberos"))]
        let _ = resolved_krb;
        let workstation = opts.workstation.clone();
        let cap = max_response_bytes(config);
        match config.auth_method {
            AuthMethod::Basic => Ok(Self::Basic(BasicAuth::new(
                &credentials.username,
                credentials.password.expose_secret(),
                cap,
            )?)),
            AuthMethod::Certificate => Ok(Self::Certificate(CertificateAuth {
                max_response_bytes: cap,
            })),
            AuthMethod::Ntlm => Ok(Self::Ntlm(NtlmAuth {
                username: credentials.username,
                password: Arc::new(Zeroizing::new(
                    credentials.password.expose_secret().to_string(),
                )),
                domain: credentials.domain,
                max_response_bytes: cap,
                workstation,
            })),
            #[cfg(not(feature = "kerberos"))]
            AuthMethod::Negotiate => Ok(Self::Ntlm(NtlmAuth {
                username: credentials.username,
                password: Arc::new(Zeroizing::new(
                    credentials.password.expose_secret().to_string(),
                )),
                domain: credentials.domain,
                max_response_bytes: cap,
                workstation,
            })),
            AuthMethod::Kerberos => Ok(Self::Kerberos(KerberosConfig::from_config(
                config,
                cap,
                #[cfg(feature = "kerberos")]
                resolved_krb.principal,
                #[cfg(all(feature = "kerberos", unix))]
                resolved_krb.password_auth.then(|| {
                    Arc::new(Zeroizing::new(
                        credentials.password.expose_secret().to_string(),
                    ))
                }),
            ))),
            #[cfg(feature = "kerberos")]
            AuthMethod::Negotiate => {
                let password = Arc::new(Zeroizing::new(
                    credentials.password.expose_secret().to_string(),
                ));
                #[cfg(unix)]
                let krb_password = resolved_krb.password_auth.then(|| Arc::clone(&password));
                Ok(Self::Negotiate {
                    ntlm: NtlmAuth {
                        username: credentials.username,
                        password,
                        domain: credentials.domain,
                        max_response_bytes: cap,
                        workstation,
                    },
                    kerberos: KerberosConfig::from_config(
                        config,
                        cap,
                        resolved_krb.principal,
                        #[cfg(unix)]
                        krb_password,
                    ),
                })
            }
            #[cfg(feature = "credssp")]
            AuthMethod::CredSsp => Ok(Self::CredSsp(CredSspAuth {
                username: credentials.username,
                password: Arc::new(Zeroizing::new(
                    credentials.password.expose_secret().to_string(),
                )),
                domain: credentials.domain,
                tls: credssp_tls.ok_or_else(|| {
                    WinrmError::Config("CredSSP requires HTTPS (set use_tls = true)".into())
                })?,
                opts: CredSspConnOptions::from_config(config),
                dial: credssp_dial,
                #[cfg(feature = "kerberos")]
                kdc_timeout: Duration::from_secs(config.operation_timeout_secs.saturating_add(10)),
                #[cfg(feature = "kerberos")]
                kdc_slots: Arc::new(tokio::sync::Semaphore::new(MAX_KDC_IN_FLIGHT)),
                #[cfg(feature = "kerberos")]
                kerberos_principal: resolved_krb.principal,
                #[cfg(all(feature = "kerberos", unix))]
                kerberos_password_auth: resolved_krb.password_auth,
            })),
            #[cfg(not(feature = "credssp"))]
            AuthMethod::CredSsp => Ok(Self::CredSspUnavailable),
        }
    }

    pub(super) fn basic(&self) -> Result<&BasicAuth, WinrmError> {
        match self {
            Self::Basic(auth) => Ok(auth),
            _ => Err(WinrmError::Internal(
                "Basic route without Basic authenticator".into(),
            )),
        }
    }

    pub(super) fn certificate(&self) -> Result<&CertificateAuth, WinrmError> {
        match self {
            Self::Certificate(auth) => Ok(auth),
            _ => Err(WinrmError::Internal(
                "Certificate route without Certificate authenticator".into(),
            )),
        }
    }

    pub(super) fn ntlm(&self) -> Result<&NtlmAuth, WinrmError> {
        match self {
            Self::Ntlm(auth) => Ok(auth),
            #[cfg(feature = "kerberos")]
            Self::Negotiate { ntlm: auth, .. } => Ok(auth),
            _ => Err(WinrmError::Internal(
                "NTLM route without NTLM authenticator".into(),
            )),
        }
    }

    fn kerberos_config(&self) -> Option<&KerberosConfig> {
        match self {
            Self::Kerberos(cfg) => Some(cfg),
            #[cfg(feature = "kerberos")]
            Self::Negotiate { kerberos: cfg, .. } => Some(cfg),
            _ => None,
        }
    }

    /// Kerberos authenticator for the endpoint `url` (service principal
    /// `HTTP/<host>`, the host of the URL without its port). The host is the
    /// one the connection goes to ([`url_host`]); when the host as written in
    /// `url` is that host up to ASCII case, its spelling is kept, so a
    /// principal registered in a particular case is still named.
    pub(super) fn kerberos(&self, url: &str) -> Result<KerberosAuth, WinrmError> {
        let Some(cfg) = self.kerberos_config() else {
            return Err(WinrmError::Internal(
                "Kerberos route without Kerberos authenticator".into(),
            ));
        };
        let authority = url
            .split_once("://")
            .map_or(url, |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or_default();
        let written = authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host);
        let parsed = url_host(url).ok_or_else(|| {
            WinrmError::Config(
                "Kerberos: the endpoint URL has no host to name the service principal".into(),
            )
        })?;
        let host = if written.eq_ignore_ascii_case(&parsed) {
            written
        } else {
            parsed.as_str()
        };
        Ok(KerberosAuth {
            service_principal: format!("HTTP/{host}"),
            #[cfg(feature = "kerberos")]
            client_principal: cfg.client_principal.clone(),
            #[cfg(all(feature = "kerberos", unix))]
            client_password: cfg.client_password.as_ref().map(Arc::clone),
            max_response_bytes: cfg.max_response_bytes,
            kdc_timeout: cfg.kdc_timeout,
            kdc_slots: Arc::clone(&cfg.kdc_slots),
        })
    }

    #[cfg(feature = "credssp")]
    pub(super) fn credssp(&self) -> Result<&CredSspAuth, WinrmError> {
        match self {
            Self::CredSsp(auth) => Ok(auth),
            _ => Err(WinrmError::Internal(
                "CredSSP route without CredSSP authenticator".into(),
            )),
        }
    }
}

/// Whether requests under `config` are sealed (NTLM, Kerberos and Negotiate):
/// `EncryptionMode::Auto` seals over plain HTTP, and over HTTPS when the
/// certificate is not verified (`accept_invalid_certs`: the server is not
/// authenticated, so TLS alone does not keep the bodies from whoever
/// answers); `Always` seals over HTTPS too, `Never` never.
pub(super) fn seals_for(config: &WinrmConfig) -> bool {
    matches!(
        config.auth_method,
        AuthMethod::Ntlm | AuthMethod::Kerberos | AuthMethod::Negotiate
    ) && match config.encryption {
        EncryptionMode::Always => true,
        EncryptionMode::Never => false,
        EncryptionMode::Auto => !config.use_tls || config.accept_invalid_certs,
    }
}

/// The slot a dedicated route was given: always `Some` from
/// [`super::HttpTransport::send_soap_with_retry`], else an internal error.
pub(super) fn dedicated_slot(slot: Option<SlotGuard>) -> Result<SlotGuard, WinrmError> {
    slot.ok_or_else(|| WinrmError::Internal("dedicated path without a connection slot".into()))
}

/// Name of an auth method in error messages.
pub(super) fn method_name(method: &AuthMethod) -> &'static str {
    match method {
        AuthMethod::Ntlm => "NTLM",
        AuthMethod::Kerberos => "Kerberos",
        AuthMethod::Negotiate => "Negotiate",
        AuthMethod::Basic => "Basic",
        AuthMethod::Certificate => "Certificate",
        AuthMethod::CredSsp => "CredSSP",
    }
}

/// Largest response body read from the server: four times the envelope size
/// the client announces (`MaxEnvelopeSize`), with a floor of 512 KiB.
pub(crate) fn max_response_bytes(config: &WinrmConfig) -> usize {
    const FLOOR: usize = 512 * 1024;
    usize::try_from(config.max_envelope_size)
        .unwrap_or(usize::MAX)
        .max(FLOOR)
        .saturating_mul(4)
}

/// Build the `reqwest` client for `config`: timeouts, redirects off, user
/// agent, the proxies of `route` and no other (the operating system's proxy
/// settings are never read), TLS details on responses and the prepared
/// rustls configuration `tls_config` (HTTPS, or the plain-HTTP one that
/// serves an `https://` proxy). At most `max_idle_per_host` idle connections are
/// kept per host: 10 for the transport's shared client, 1 for the client of
/// a dedicated connection (sealed, Kerberos over TLS, or NTLM over TLS).
///
/// `gate` is `None` for the shared client and set for a dedicated one: its
/// connector then sits behind the [`ConnGate`]. The gate is open during the
/// handshake legs, which may open more than one connection; once it is
/// locked (after the handshake has completed), the client opens no new
/// connection, so its requests stay on the authenticated one.
pub(super) fn build_http_client(
    config: &WinrmConfig,
    route: &proxy::ProxyRoute,
    tls_config: rustls::ClientConfig,
    max_idle_per_host: usize,
    gate: Option<Arc<ConnGate>>,
) -> Result<reqwest::Client, WinrmError> {
    // The WinRM endpoint is fixed by the caller (host:port/wsman); a
    // server returning a 30x is unexpected and any cross-origin redirect
    // would risk forwarding the Authorization header. Disable redirects
    // entirely.
    let mut builder = reqwest::Client::builder()
        // Every TLS setting (verifier, provider) lives in `tls_config`.
        .tls_backend_preconfigured(tls_config)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
        .timeout(Duration::from_secs(
            config.operation_timeout_secs.saturating_add(10),
        ))
        .http1_only()
        // Exposes each response's TLS peer certificate: NTLM channel
        // binding is computed from the connection that carried the challenge.
        .tls_info(true)
        .tcp_keepalive(Duration::from_secs(60))
        .pool_max_idle_per_host(max_idle_per_host)
        .pool_idle_timeout(Duration::from_secs(90))
        .user_agent(
            config
                .user_agent
                .as_deref()
                .unwrap_or(concat!("winrm-rs/", env!("CARGO_PKG_VERSION"))),
        )
        // Drops `reqwest`'s own proxy lookup (the environment and, when a
        // crate in the build enables it, the operating system's settings):
        // the route is the only source of proxies.
        .no_proxy();
    for proxy in route.reqwest_proxies()? {
        builder = builder.proxy(proxy);
    }
    if let Some(gate) = gate {
        builder = builder.connector_layer(ConnGateLayer(gate));
    }
    // Nothing was sent, and the failure is one of the options: `Config`,
    // where `Http` is what happens on the network. No request has a URL
    // yet; `without_url` keeps it so whatever `reqwest` comes to put there.
    builder.build().map_err(|e| {
        WinrmError::Config(format!(
            "the HTTP client cannot be set up as configured: {}",
            crate::error::with_causes(&e.without_url())
        ))
    })
}

/// Refuses a configuration whose encryption mode the auth method cannot
/// honour, before anything else is read or built.
pub(super) fn check_encryption_policy(config: &WinrmConfig) -> Result<(), WinrmError> {
    // Basic over plain HTTP puts the password and every body on the wire in
    // cleartext, so `Never` is the caller's explicit consent to that.
    if matches!(config.auth_method, AuthMethod::Basic)
        && !config.use_tls
        && config.encryption != EncryptionMode::Never
    {
        return Err(WinrmError::Config(
            "Basic auth over HTTP sends the password and every SOAP body in cleartext: use \
             HTTPS (use_tls = true), or set encryption = EncryptionMode::Never to accept \
             plaintext"
                .into(),
        ));
    }
    if config.encryption == EncryptionMode::Always
        && !matches!(
            config.auth_method,
            AuthMethod::Ntlm | AuthMethod::Kerberos | AuthMethod::Negotiate
        )
    {
        return Err(WinrmError::Config(format!(
            "EncryptionMode::Always: winrm-rs seals SOAP bodies only with NTLM, \
             Kerberos and Negotiate and does not seal {}; use EncryptionMode::Auto, \
             where HTTPS protects the bodies",
            method_name(&config.auth_method)
        )));
    }
    Ok(())
}

/// The client certificate and key of Certificate auth; `None` for the other
/// methods.
///
/// Loaded when the transport is built, so a bad path or PEM fails at
/// construction. It is presented through the rustls config of the shared
/// client (`reqwest::Identity` would be discarded by
/// `tls_backend_preconfigured`).
pub(super) fn load_client_auth(config: &WinrmConfig) -> Result<Option<ClientAuthCert>, WinrmError> {
    if !matches!(config.auth_method, AuthMethod::Certificate) {
        return Ok(None);
    }
    // Checked before any file is read: over plain HTTP there is no handshake
    // to present the certificate in.
    if !config.use_tls {
        return Err(WinrmError::Config(
            "Certificate auth requires HTTPS (set use_tls = true)".into(),
        ));
    }
    let cert_path = config
        .client_cert_pem
        .as_deref()
        .ok_or_else(|| WinrmError::Config("Certificate auth requires client_cert_pem".into()))?;
    let key_path = config
        .client_key_pem
        .as_deref()
        .ok_or_else(|| WinrmError::Config("Certificate auth requires client_key_pem".into()))?;
    crate::tls::load_client_auth_cert(cert_path, key_path).map(Some)
}

/// Emit the plain-HTTP NTLM warning (called at construction for `Ntlm` and
/// non-`kerberos` `Negotiate`, or on runtime NTLM fallback for `Negotiate`).
pub(super) fn warn_ntlm_over_http(config: &WinrmConfig) {
    tracing::warn!(
        target: "winrm_rs::ntlm_over_http",
        sealed = config.encryption != EncryptionMode::Never,
        "NTLM over plain HTTP: the handshake does not authenticate the server and is \
         not bound to the connection, so a party on the network path can relay it, \
         or record it to guess the password offline; sealing protects only the SOAP \
         bodies. Use HTTPS (the default, WinrmConfig::https()) or Kerberos"
    );
}

/// Warns about what Basic and NTLM leave unprotected over plain HTTP.
pub(super) fn warn_plain_http(config: &WinrmConfig) {
    if config.use_tls {
        return;
    }
    if matches!(config.auth_method, AuthMethod::Basic) {
        tracing::warn!(
            "Basic auth over HTTP transmits credentials in cleartext (EncryptionMode::Never) — \
             use HTTPS in production"
        );
    }
    if matches!(config.auth_method, AuthMethod::Ntlm)
        || (!cfg!(feature = "kerberos") && matches!(config.auth_method, AuthMethod::Negotiate))
    {
        warn_ntlm_over_http(config);
    }
}

/// The rustls configuration of the shared client over HTTPS: `verifier`
/// authenticates the server, and `client_auth` is presented when there is
/// one (Certificate auth).
pub(super) fn origin_client_tls(
    provider: &Arc<CryptoProvider>,
    verifier: Arc<dyn ServerCertVerifier>,
    client_auth: Option<ClientAuthCert>,
) -> Result<rustls::ClientConfig, WinrmError> {
    let builder = crate::tls::client_config_builder(provider)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    match client_auth {
        Some(ClientAuthCert { chain, key }) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| WinrmError::Config(format!("client certificate and key rejected: {e}"))),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// The construction WARNs for a certificate that is not verified: the
/// server's (`accept_invalid_certs`), and an `https://` proxy's
/// (`danger_accept_invalid_proxy_certs`) when the route has such a proxy for
/// the endpoints' scheme.
pub(super) fn warn_unverified_tls(
    config: &WinrmConfig,
    opts: &TransportOptions,
    route: &proxy::ProxyRoute,
) {
    if config.accept_invalid_certs {
        tracing::warn!(
            "TLS certificate verification disabled (accept_invalid_certs=true) — \
             TEST USE ONLY, do not use in production"
        );
    }
    if opts.tls.accept_invalid_proxy_certs
        && let Some(proxy) = route.tls_proxy(config.use_tls)
    {
        tracing::warn!(
            proxy = %log_host(proxy),
            "https:// proxy certificate verification disabled \
             (danger_accept_invalid_proxy_certs=true): whoever answers on the proxy leg \
             receives the proxy credentials, and with use_tls = false every request — TEST \
             USE ONLY; add the proxy's CA with add_root_certificates_pem"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kerberos_principal_length_boundary_and_derivation() {
        let exact_max = "a".repeat(MAX_KERBEROS_PRINCIPAL_LEN);
        validate_kerberos_principal(&exact_max).unwrap();
        let over_max = "a".repeat(MAX_KERBEROS_PRINCIPAL_LEN + 1);
        assert!(validate_kerberos_principal(&over_max).is_err());

        assert_eq!(
            derive_kerberos_principal(Some("exp@REALM"), "ignored", "ignored").unwrap(),
            "exp@REALM"
        );
        assert_eq!(
            derive_kerberos_principal(None, "alice@corp.local", "OTHER").unwrap(),
            "alice@corp.local"
        );
        assert_eq!(
            derive_kerberos_principal(None, "alice", "").unwrap(),
            "alice"
        );
        assert_eq!(
            derive_kerberos_principal(None, "alice", "corp.local").unwrap(),
            "alice@CORP.LOCAL"
        );
    }
}
