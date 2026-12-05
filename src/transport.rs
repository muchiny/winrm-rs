//! HTTP transport layer for WinRM.
//!
//! Manages the `reqwest` HTTP client, pre-built authenticators, dedicated
//! connection pooling, host validation, proxy routing, and retry logic.
//!
//! Submodules:
//! - `host` — host validation, URL normalization, userinfo redaction
//! - `pool` — dedicated connection pool (`AuthConn`), `ConnGate`, concurrency slots
//! - `proxy` — `ProxyRoute`, `ProxyGate`, `CredSspDial`, bounded proxy caches
//! - `retry` — retry loop, `before_send` hook gating, backoff, connect hints
//! - `routing` — per-auth `Route`, `PreparedAuth`, TLS/encryption policies

mod host;
mod pool;
pub(crate) mod proxy;
mod retry;
mod routing;

#[cfg(any(feature = "kerberos", test))]
use std::sync::PoisonError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::CONTENT_TYPE;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use tracing::{debug, trace};

use crate::auth::AuthTransport;
#[cfg(feature = "credssp")]
use crate::auth::credssp::CredSspTls;
use crate::config::{AuthMethod, ProxySessionAuth, WinrmConfig, WinrmCredentials};
use crate::error::{SoapError, WinrmError};
use crate::ntlm::SealingSession;
use crate::soap::{self, SoapRequest};
use crate::tls::{CertHandle, TlsOptions};

// Crate-internal re-exports so callers outside `transport` keep stable paths.
pub(crate) use host::{
    endpoint_url, log_host, redact_userinfo, sanitize_host, url_host, url_server_name,
    validate_host,
};
pub(crate) use pool::{ConnGate, is_conn_gate_refused};
pub(crate) use retry::{BeforeSend, legacy_hook};
pub(crate) use routing::max_response_bytes;

use host::host_key;
use pool::{AuthConn, ConnKind, ConnPool, Lane, Sealer, SlotGuard};
use retry::is_retryable;
#[cfg(not(feature = "credssp"))]
use routing::CREDSSP_FEATURE_REQUIRED;
#[cfg(feature = "kerberos")]
use routing::warn_ntlm_over_http;
use routing::{
    BASIC_UNVERIFIED_TLS, CREDSSP_UNAUTHENTICATED_TLS, PreparedAuth, Route, build_http_client,
    check_encryption_policy, dedicated_slot, load_client_auth, method_name, origin_client_tls,
    seals_for, warn_plain_http, warn_unverified_tls,
};

// Re-exports consumed by `transport/tests.rs` via `use super::*`.
#[cfg(test)]
use crate::config::EncryptionMode;
#[cfg(test)]
use host::embedded_ipv4;
#[cfg(test)]
use pool::{
    BoxError, CLEANUP_SLOTS_PER_HOST, CONN_MAX_IDLE, ConnGateLayer, ConnGateRefused,
    MAX_CONNS_IN_FLIGHT_TOTAL, MAX_CONNS_PER_HOST,
};
#[cfg(test)]
use retry::{CONNECT_HINT, connect_hint, is_tls_failure, retry_delay};
#[cfg(test)]
use std::task::{Context, Poll};

/// Check that an answer on a dedicated connection came over a connection
/// presenting the certificate pinned in its verifier (Kerberos or NTLM over
/// TLS), if one is pinned. The pinned verifier already refuses any other
/// certificate at the handshake; this re-checks it on the answer.
fn check_pinned_certificate(
    resp: &reqwest::Response,
    cert: Option<&CertHandle>,
) -> Result<(), WinrmError> {
    let Some(pin) = cert.and_then(CertHandle::pinned) else {
        return Ok(());
    };
    if crate::auth::peer_certificate(resp, cert) == crate::auth::PeerCertificate::Known(pin) {
        Ok(())
    } else {
        Err(WinrmError::Authentication(
            "TLS channel binding: the answer did not come over a connection presenting the \
             certificate the authentication was bound to; refusing it"
                .into(),
        ))
    }
}

/// How a sealed exchange failed.
enum SealedFailure {
    /// HTTP 401: the connection no longer carries its sealing session.
    Unauthorized,
    /// A SOAP fault, sealed by the server: a clean exchange.
    Fault(SoapError),
    /// Anything else.
    Error(WinrmError),
}

/// Transport settings chosen through [`crate::WinrmClientBuilder`], beside
/// [`WinrmConfig`]. Plain data only, so the builder keeps its auto traits
/// (`UnwindSafe`, `RefUnwindSafe`).
#[derive(Clone)]
pub(crate) struct TransportOptions {
    /// Whether the proxy environment variables are read when
    /// [`WinrmConfig::proxy`] is `None` (see [`proxy::ProxyRoute::resolve`]).
    /// Off by default since 2.0.
    pub(crate) use_env_proxy: bool,
    /// TLS settings.
    pub(crate) tls: TlsOptions,
    /// What NTLM and Kerberos do through a forwarding proxy that does not
    /// announce session-based authentication (see [`ProxySessionAuth`]).
    pub(crate) proxy_session_auth: ProxySessionAuth,
    /// The NTLM `Workstation` field the caller set (UTF-16LE, reduced by
    /// `ntlm::sanitize_workstation`); `None` sends the detected name.
    pub(crate) workstation: Option<Vec<u8>>,
    /// Explicit Kerberos client principal name (e.g. `alice@CORP.LOCAL`) to
    /// select from the ticket cache or SSPI instead of the default principal.
    pub(crate) kerberos_principal: Option<String>,
    /// Acquire a Kerberos TGT directly from the KDC using `WinrmCredentials`
    /// via GSS-API `gss_acquire_cred_with_password` (RFC 5588, Unix only).
    pub(crate) kerberos_password_auth: bool,
    /// Whether `run_powershell` starts PowerShell with
    /// [`NON_INTERACTIVE_FLAGS`](crate::command::NON_INTERACTIVE_FLAGS).
    pub(crate) non_interactive_powershell: bool,
}

impl std::fmt::Debug for TransportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured so a new field cannot be left out silently.
        let Self {
            use_env_proxy,
            tls,
            proxy_session_auth,
            workstation,
            kerberos_principal,
            kerberos_password_auth,
            non_interactive_powershell,
        } = self;
        f.debug_struct("TransportOptions")
            .field("use_env_proxy", use_env_proxy)
            .field("tls", tls)
            .field("proxy_session_auth", proxy_session_auth)
            .field("workstation", workstation)
            .field(
                "kerberos_principal",
                &kerberos_principal.as_ref().map(|_| "<redacted>"),
            )
            .field("kerberos_password_auth", kerberos_password_auth)
            .field("non_interactive_powershell", non_interactive_powershell)
            .finish()
    }
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            use_env_proxy: false,
            tls: TlsOptions::default(),
            proxy_session_auth: ProxySessionAuth::default(),
            workstation: None,
            kerberos_principal: None,
            kerberos_password_auth: false,
            non_interactive_powershell: true,
        }
    }
}

/// HTTP transport for WinRM SOAP requests.
///
/// Handles authentication dispatch, retry logic, and endpoint construction.
pub(crate) struct HttpTransport {
    http: reqwest::Client,
    config: WinrmConfig,
    /// Pre-built per-client authenticator (owns any password material once;
    /// avoids per-request credential cloning).
    auth: PreparedAuth,
    /// rustls configuration of [`Self::http`] (HTTPS, or plain HTTP, where
    /// it serves only the leg to an `https://` proxy), on the client's crypto
    /// provider: the base of the dedicated clients.
    client_tls: rustls::ClientConfig,
    /// Server certificate verifier of [`Self::client_tls`], `Some` only over
    /// HTTPS: the base of each dedicated client's capturing verifier.
    server_verifier: Option<Arc<dyn ServerCertVerifier>>,
    /// Idle dedicated connections and per-host / client-wide slot semaphores.
    pool: ConnPool,
    /// `wsmv:SessionId` value stamped on every request (`uuid:<UPPERCASE>`),
    /// one per transport.
    session_id: String,
    /// Called before each attempt of [`Self::send_soap_with_retry`]; `false`
    /// refuses the request.
    before_send: Option<BeforeSend>,
    /// Log the SOAP bodies at `trace` (target `winrm_rs::wire`); otherwise
    /// only their lengths. Off by default.
    log_soap_bodies: bool,
    /// With `pin_server_certificate_sha256` or
    /// `danger_accept_invalid_proxy_certs` over HTTPS, the server names of
    /// the `https://` proxy of [`Self::route`]: their handshakes get the
    /// proxy's verification, not the endpoint's, so a host with one of these
    /// names is refused (see [`Self::checked_endpoint`]). Empty otherwise.
    shared_proxy_names: Vec<rustls::pki_types::ServerName<'static>>,
    /// The server names of the `https://` proxy of [`Self::route`], read
    /// from it once: the verifier of each dedicated connection takes them
    /// from here, and the proxy URL is not parsed again for it.
    proxy_names: Vec<rustls::pki_types::ServerName<'static>>,
    /// The proxy route of every client of this transport, resolved once at
    /// construction.
    route: proxy::ProxyRoute,
    /// The options this transport was built with.
    options: TransportOptions,
    /// Bounded set of endpoint URLs whose proxy has been logged for not
    /// announcing session-based authentication (see [`proxy::ProxyGate`]).
    proxy_warned: Arc<Mutex<proxy::BoundedStringSet>>,
    /// Kerberos: bounded cache of whether each endpoint's forwarding proxy
    /// announced session-based authentication on the server's 401.
    #[cfg(feature = "kerberos")]
    proxy_probes: Mutex<proxy::BoundedStringMap<bool>>,
    /// Deduplicates the runtime plain-HTTP NTLM warning emitted on `Negotiate`
    /// fallback so it logs at most once per transport.
    #[cfg(feature = "kerberos")]
    ntlm_http_warned: std::sync::atomic::AtomicBool,
}

/// Kerberos selection mode when opening a dedicated connection.
enum DedicatedAuthMode {
    /// Normal dispatch based on `self.config.auth_method`.
    Default,
    /// Force Kerberos (already selected, or non-sealed `KerberosOverTls`),
    /// optionally carrying a pre-flight initial context/credential from
    /// `AuthMethod::Negotiate`.
    KerberosOnly {
        #[cfg(feature = "kerberos")]
        initial: Option<Box<crate::auth::kerberos::KerberosInitial>>,
    },
}

impl DedicatedAuthMode {
    const fn from_flag(kerberos_only: bool) -> Self {
        if kerberos_only {
            Self::KerberosOnly {
                #[cfg(feature = "kerberos")]
                initial: None,
            }
        } else {
            Self::Default
        }
    }
}

/// Parameters for a single dedicated-connection exchange (avoiding positional
/// booleans and encoding whether a stale-connection reopen must stay on
/// Kerberos).
#[derive(Clone, Copy)]
struct DedicatedExchange {
    kind: ConnKind,
    reused: bool,
    kerberos_only: bool,
}

/// Resolved TLS configuration built once during [`HttpTransport::with_provider`].
struct PreparedTls {
    client_tls: rustls::ClientConfig,
    server_verifier: Option<Arc<dyn ServerCertVerifier>>,
    shared_proxy_names: Vec<rustls::pki_types::ServerName<'static>>,
    proxy_names: Vec<rustls::pki_types::ServerName<'static>>,
}

/// Validate TLS auth policies and build the rustls configuration once for a
/// transport.
fn prepare_tls(
    config: &WinrmConfig,
    opts: &TransportOptions,
    route: &proxy::ProxyRoute,
    client_auth: Option<crate::tls::ClientAuthCert>,
    provider: &Arc<CryptoProvider>,
) -> Result<PreparedTls, WinrmError> {
    let proxy_names = route.https_proxy_server_names();
    let crate::tls::ServerVerifiers { origin, proxy } = crate::tls::server_verifiers(
        &opts.tls,
        config.use_tls,
        config.accept_invalid_certs,
        &proxy_names,
        provider,
    )?;
    // CredSSP has no channel binding on the outer TLS (MS-CSSP), so it
    // runs only behind a verifier that authenticates the server.
    if matches!(config.auth_method, AuthMethod::CredSsp) && config.accept_invalid_certs {
        return Err(WinrmError::Config(CREDSSP_UNAUTHENTICATED_TLS.into()));
    }
    // Basic sends the password itself: over HTTPS it goes only to a
    // server whose certificate is verified. Over plain HTTP the
    // encryption rule above applies unchanged.
    if matches!(config.auth_method, AuthMethod::Basic)
        && config.use_tls
        && config.accept_invalid_certs
    {
        return Err(WinrmError::Config(BASIC_UNVERIFIED_TLS.into()));
    }
    // The names whose handshakes do not get the endpoint's own verification
    // (see `ProxyRoutingVerifier`): a host with one of them is refused where
    // that would weaken the endpoint's verification.
    let pinned = !opts.tls.pins.is_empty();
    let shared_proxy_names = if config.use_tls && (pinned || opts.tls.accept_invalid_proxy_certs) {
        proxy_names.clone()
    } else {
        Vec::new()
    };
    let (client_tls, server_verifier) = if config.use_tls {
        (
            origin_client_tls(provider, Arc::clone(&origin), client_auth)?,
            Some(origin),
        )
    } else {
        // Plain HTTP: TLS only on the leg to an `https://` proxy.
        (crate::tls::plain_http_config(proxy, provider)?, None)
    };
    Ok(PreparedTls {
        client_tls,
        server_verifier,
        shared_proxy_names,
        proxy_names,
    })
}

impl HttpTransport {
    /// Create a new HTTP transport from the given configuration and
    /// credentials, with the default options: [`Self::new_with`]. The client
    /// goes through [`Self::new_with`] directly; the tests use this.
    #[cfg(test)]
    pub(crate) fn new(
        config: WinrmConfig,
        credentials: WinrmCredentials,
    ) -> Result<Self, WinrmError> {
        Self::new_with(config, credentials, TransportOptions::default())
    }

    /// Create a new HTTP transport from the given configuration, credentials
    /// and options, reading the proxy environment of the process
    /// ([`proxy::env_var`]): [`Self::new_with_env`].
    pub(crate) fn new_with(
        config: WinrmConfig,
        credentials: WinrmCredentials,
        opts: TransportOptions,
    ) -> Result<Self, WinrmError> {
        Self::new_with_env(config, credentials, opts, proxy::env_var)
    }

    /// Create a new HTTP transport whose proxy environment is read through
    /// `var`: [`Self::with_provider`] on the crypto provider
    /// `opts.tls.provider` selects ([`crate::tls::crypto_provider`]).
    pub(crate) fn new_with_env(
        config: WinrmConfig,
        credentials: WinrmCredentials,
        opts: TransportOptions,
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, WinrmError> {
        let provider = crate::tls::crypto_provider(opts.tls.provider)?;
        Self::with_provider(config, credentials, opts, &provider, var)
    }

    /// Create a new HTTP transport whose every TLS configuration uses
    /// `provider`, and whose proxy route ([`proxy::ProxyRoute::resolve`]) reads
    /// the environment through `var`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn with_provider(
        config: WinrmConfig,
        credentials: WinrmCredentials,
        opts: TransportOptions,
        provider: &Arc<CryptoProvider>,
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, WinrmError> {
        debug!(tls_provider = ?opts.tls.provider, "TLS crypto provider choice");

        check_encryption_policy(&config)?;
        let client_auth = load_client_auth(&config)?;

        if matches!(config.auth_method, AuthMethod::CredSsp) && !config.use_tls {
            return Err(WinrmError::Config(
                "CredSSP requires HTTPS (set use_tls = true)".into(),
            ));
        }

        let route = proxy::ProxyRoute::resolve(&config, opts.use_env_proxy, var)?;
        debug!(route = ?route, "proxy route");

        let PreparedTls {
            client_tls,
            server_verifier,
            shared_proxy_names,
            proxy_names,
        } = prepare_tls(&config, &opts, &route, client_auth, provider)?;

        #[cfg(feature = "credssp")]
        let credssp_tls = if matches!(config.auth_method, AuthMethod::CredSsp) && config.use_tls {
            Some(Arc::new(CredSspTls::new(&client_tls)?))
        } else {
            None
        };
        #[cfg(feature = "credssp")]
        let credssp_dial = Arc::new(if matches!(config.auth_method, AuthMethod::CredSsp) {
            route.credssp_dial(
                &endpoint_url(true, "localhost", config.effective_port()),
                false,
            )?
        } else {
            proxy::CredSspDial::Direct
        });

        let auth = PreparedAuth::build(
            &config,
            credentials,
            &opts,
            #[cfg(feature = "credssp")]
            credssp_tls,
            #[cfg(feature = "credssp")]
            credssp_dial,
        )?;

        let http = build_http_client(&config, &route, client_tls.clone(), 10, None)?;
        // Logged once every refusal above has passed: a refused build logs none of them.
        warn_plain_http(&config);
        if !config.use_tls
            && let Some(proxy) = route.env_http_proxy()
        {
            tracing::warn!(
                proxy = %log_host(proxy),
                "plain-HTTP WinRM traffic may follow a proxy from the environment \
                 (HTTP_PROXY / ALL_PROXY) for every host not in NO_PROXY; set \
                 WinrmConfig::proxy or leave use_env_proxy off to choose"
            );
        }
        warn_unverified_tls(&config, &opts, &route);

        Ok(Self {
            http,
            config,
            auth,
            client_tls,
            server_verifier,
            pool: ConnPool::new(),
            session_id: format!("uuid:{}", uuid::Uuid::new_v4().to_string().to_uppercase()),
            before_send: None,
            log_soap_bodies: false,
            shared_proxy_names,
            proxy_names,
            route,
            options: opts,
            proxy_warned: Arc::new(Mutex::new(proxy::BoundedStringSet::new(
                proxy::MAX_PROXY_CACHE_ENTRIES,
            ))),
            #[cfg(feature = "kerberos")]
            proxy_probes: Mutex::new(proxy::BoundedStringMap::new(proxy::MAX_PROXY_CACHE_ENTRIES)),
            #[cfg(feature = "kerberos")]
            ntlm_http_warned: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The proxy route of this transport, for tests.
    #[cfg(test)]
    fn proxy_route(&self) -> &proxy::ProxyRoute {
        &self.route
    }

    /// The options this transport was built with.
    pub(crate) fn options(&self) -> &TransportOptions {
        &self.options
    }

    /// Install the gate checked before every request attempt.
    pub(crate) fn set_before_send(&mut self, hook: BeforeSend) {
        self.before_send = Some(hook);
    }

    /// Turn the plaintext trace logging of SOAP bodies on or off.
    pub(crate) fn set_log_soap_bodies(&mut self, on: bool) {
        self.log_soap_bodies = on;
    }

    /// The rustls configuration of the shared client, for tests.
    #[cfg(test)]
    pub(crate) fn client_tls(&self) -> &rustls::ClientConfig {
        &self.client_tls
    }

    /// The `wsmv:SessionId` value stamped on every outgoing SOAP header.
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Build the WinRM endpoint URL for a given host.
    pub(crate) fn endpoint(&self, host: &str) -> String {
        endpoint_url(
            self.config.use_tls,
            &sanitize_host(host),
            self.config.effective_port(),
        )
    }

    /// [`Self::endpoint`] for a host that [`validate_host`] accepts, else
    /// the error that says why not.
    fn checked_endpoint(&self, host: &str) -> Result<String, WinrmError> {
        validate_host(host)?;
        let url = self.endpoint(host);
        if !self.shared_proxy_names.is_empty()
            && url_server_name(&url).is_some_and(|name| self.shared_proxy_names.contains(&name))
        {
            let host = log_host(host);
            let pinned = !self.options.tls.pins.is_empty();
            return Err(WinrmError::Config(if pinned {
                format!(
                    "pin_server_certificate_sha256: host {host} has the name of an https:// \
                     proxy; the pin cannot be applied to it, refusing"
                )
            } else {
                format!(
                    "danger_accept_invalid_proxy_certs: host {host} has the name of an https:// \
                     proxy; it would not be verified, refusing"
                )
            }));
        }
        Ok(url)
    }

    /// Access the transport configuration.
    pub(crate) fn config(&self) -> &WinrmConfig {
        &self.config
    }

    /// Largest response body this transport reads, sealed or not.
    pub(crate) fn max_response_bytes(&self) -> usize {
        max_response_bytes(&self.config)
    }

    /// The [`Route`] of every request of this transport.
    fn route(&self) -> Route {
        Route::for_config(&self.config)
    }

    /// How long one request may take: the operation timeout plus 10 s.
    fn request_budget(&self) -> Duration {
        Duration::from_secs(self.config.operation_timeout_secs.saturating_add(10))
    }

    /// Acquire concurrency slots for a dedicated-connection exchange.
    async fn conn_slot(&self, host: &str, lane: Lane) -> Result<SlotGuard, WinrmError> {
        self.pool
            .acquire_slot(host, lane, self.request_budget())
            .await
    }

    /// Per-host slot semaphores, exposed for slot-management tests.
    #[cfg(test)]
    pub(crate) fn host_slots(
        &self,
        host: &str,
    ) -> (Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Semaphore>) {
        self.pool.host_slots(host)
    }

    #[cfg(test)]
    #[expect(
        clippy::vec_box,
        reason = "boxed so pool moves copy a pointer, not key material"
    )]
    fn conn_pool(&self) -> std::sync::MutexGuard<'_, Vec<Box<AuthConn>>> {
        self.pool.idle_guard()
    }

    #[cfg(test)]
    fn all_slots(&self) -> &Arc<tokio::sync::Semaphore> {
        self.pool.all_slots()
    }

    #[cfg(test)]
    fn idle_count(&self, host: &str) -> usize {
        self.pool.idle_count(host)
    }

    #[cfg(test)]
    fn host_slot_entries(&self) -> usize {
        self.pool.host_slot_entries()
    }

    #[cfg(test)]
    fn take_conn(&self, host: &str, sealed: bool) -> Option<Box<AuthConn>> {
        let kind = if sealed {
            ConnKind::Sealed
        } else {
            ConnKind::NtlmOverTls
        };
        self.pool.take_conn(host, kind)
    }

    #[cfg(test)]
    fn return_conn(&self, conn: Box<AuthConn>) {
        self.pool.return_conn(conn);
    }

    #[cfg(test)]
    fn ntlm_auth(&self) -> &crate::auth::ntlm::NtlmAuth {
        self.auth
            .ntlm()
            .expect("ntlm_auth called on non-NTLM transport")
    }

    #[cfg(test)]
    fn kerberos_auth(&self, url: &str) -> Result<crate::auth::kerberos::KerberosAuth, WinrmError> {
        self.auth.kerberos(url)
    }

    #[cfg(test)]
    fn is_retryable(err: &WinrmError) -> bool {
        is_retryable(err)
    }

    /// [`seals_for`] this transport's configuration.
    #[cfg(test)]
    fn seals(&self) -> bool {
        seals_for(&self.config)
    }

    /// Send an authenticated SOAP request and return the response body.
    #[tracing::instrument(
        level = "debug",
        skip(self, route, host, url, request, slot),
        fields(host = %log_host(host))
    )]
    async fn send_soap(
        &self,
        route: Route,
        host: &str,
        url: &str,
        request: &SoapRequest,
        slot: Option<SlotGuard>,
    ) -> Result<String, WinrmError> {
        let slot = slot.filter(|_| route.needs_conn_slot());
        debug!(
            url = %crate::error::quote_server_text(url, 256),
            "sending WinRM SOAP request"
        );
        if self.log_soap_bodies {
            trace!(target: "winrm_rs::wire", body = %request.body(), "SOAP request body");
        } else {
            trace!(body_len = request.body().len(), "SOAP request body");
        }

        #[cfg(feature = "kerberos")]
        if matches!(self.config.auth_method, AuthMethod::Kerberos) {
            self.kerberos_proxy_probe(url).await?;
        }

        // Box the exchange future so large route futures (e.g. CredSSP) do not
        // inflate every caller's async state machine.
        let response_text = Box::pin(self.exchange(route, host, url, request, slot)).await?;

        if self.log_soap_bodies {
            trace!(target: "winrm_rs::wire", response = %response_text, "SOAP response body");
        } else {
            trace!(response_len = response_text.len(), "SOAP response body");
        }
        soap::check_answer(&response_text).map_err(WinrmError::Soap)?;
        Ok(response_text)
    }

    /// One request on `route`, authentication included: the body of the
    /// response to a success status.
    async fn exchange(
        &self,
        route: Route,
        host: &str,
        url: &str,
        request: &SoapRequest,
        slot: Option<SlotGuard>,
    ) -> Result<String, WinrmError> {
        match route {
            Route::Basic => {
                self.auth
                    .basic()?
                    .send_authenticated(&self.http, url, request.body().to_owned())
                    .await
            }
            Route::Sealed => {
                self.send_on_dedicated(host, url, request, true, dedicated_slot(slot)?)
                    .await
            }
            Route::NtlmOverTls => {
                self.send_ntlm_over_tls(host, url, request.body(), dedicated_slot(slot)?)
                    .await
            }
            Route::KerberosOverTls => {
                self.send_on_dedicated(host, url, request, false, dedicated_slot(slot)?)
                    .await
            }
            Route::NtlmPlain => {
                let gate = self.proxy_gate(url);
                self.auth
                    .ntlm()?
                    .send_plain(&self.http, gate.as_ref(), url, request.body())
                    .await
            }
            Route::KerberosPlain => {
                self.auth
                    .kerberos(url)?
                    .send_authenticated(&self.http, url, request.body().to_owned())
                    .await
            }
            #[cfg(feature = "kerberos")]
            Route::NegotiateOverTls => {
                self.send_negotiate_over_tls(host, url, request, dedicated_slot(slot)?)
                    .await
            }
            #[cfg(feature = "kerberos")]
            Route::NegotiatePlain => self.send_negotiate_plain(url, request).await,
            Route::Certificate => {
                self.auth
                    .certificate()?
                    .send_authenticated(&self.http, url, request.body().to_owned())
                    .await
            }
            #[cfg(feature = "credssp")]
            Route::CredSsp => {
                // Held until the exchange ends (dropped at the end of this arm).
                let _slot = dedicated_slot(slot)?;
                let dial = self.credssp_dial_for(url)?;
                self.auth
                    .credssp()?
                    .send_with_dial(url, request.body(), &dial)
                    .await
            }
            #[cfg(not(feature = "credssp"))]
            Route::CredSsp => Err(WinrmError::Config(CREDSSP_FEATURE_REQUIRED.into())),
        }
    }

    /// How CredSSP reaches the endpoint `url`.
    #[cfg(feature = "credssp")]
    pub(crate) fn credssp_dial_for(
        &self,
        url: &str,
    ) -> Result<Arc<proxy::CredSspDial>, WinrmError> {
        if !self.options.use_env_proxy || self.config.proxy.is_some() {
            return Ok(Arc::clone(&self.auth.credssp()?.dial));
        }
        self.route.credssp_dial(url, true).map(Arc::new)
    }

    /// The CredSSP TLS contexts of this transport, if built for CredSSP.
    #[cfg(all(test, feature = "credssp"))]
    fn credssp_tls(&self) -> Option<&Arc<CredSspTls>> {
        match &self.auth {
            PreparedAuth::CredSsp(auth) => Some(&auth.tls),
            _ => None,
        }
    }

    /// The CredSSP TLS contexts and dial of this transport, for tests that
    /// drive a connection directly.
    #[cfg(all(test, feature = "credssp"))]
    pub(crate) fn credssp_tls_and_dial(
        &self,
    ) -> Option<(&Arc<CredSspTls>, &Arc<proxy::CredSspDial>)> {
        match &self.auth {
            PreparedAuth::CredSsp(auth) => Some((&auth.tls, &auth.dial)),
            _ => None,
        }
    }

    /// The proxy a request to `url` is forwarded by (`http://` endpoints
    /// through an `http://` or `https://` forwarding proxy).
    fn forwarding_proxy(&self, url: &str) -> Option<reqwest::Url> {
        if reqwest::Url::parse(url).ok()?.scheme() != "http" {
            return None;
        }
        self.route
            .proxy_for(url)
            .filter(|proxy| matches!(proxy.scheme(), "http" | "https"))
    }

    /// The check of [`ProxySessionAuth`] for NTLM or Kerberos to `url`.
    fn proxy_gate(&self, url: &str) -> Option<proxy::ProxyGate> {
        let refuse = match self.options.proxy_session_auth {
            ProxySessionAuth::Allow => return None,
            ProxySessionAuth::Require => true,
            ProxySessionAuth::RequireWhenUnsealed => !seals_for(&self.config),
        };
        let forwarder = self.forwarding_proxy(url)?;
        Some(proxy::ProxyGate {
            refuse,
            proxy: log_host(forwarder.as_str()),
            key: url.to_string(),
            warned: Arc::clone(&self.proxy_warned),
        })
    }

    /// Kerberos forwarding-proxy probe: checks `Proxy-Support:
    /// Session-Based-Authentication` on the server's 401 before sending any
    /// AP-REQ, caching up to [`proxy::MAX_PROXY_CACHE_ENTRIES`] URLs.
    #[cfg(feature = "kerberos")]
    async fn kerberos_proxy_probe(&self, url: &str) -> Result<(), WinrmError> {
        let known = self
            .proxy_probes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url);
        if known == Some(true) {
            return Ok(());
        }
        let Some(gate) = self.proxy_gate(url) else {
            return Ok(());
        };
        if let Some(supports) = known {
            return gate.check(supports);
        }
        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .header("Content-Length", "0")
            .send()
            .await
            .map_err(crate::auth::send_error)?;
        let status = resp.status();
        let outcome = gate.check_answer(status, resp.headers());
        if status == reqwest::StatusCode::UNAUTHORIZED {
            let supports = proxy::proxy_supports_session_auth(resp.headers());
            self.proxy_probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(url.to_string(), supports);
        }
        let _ = crate::auth::read_body_capped(resp, self.max_response_bytes()).await;
        outcome
    }

    /// A dedicated connection to `host`, not yet used: a client keeping
    /// one connection behind an open [`ConnGate`], and over HTTPS its own
    /// capturing verifier with TLS session resumption off.
    fn new_conn_with_kind(&self, host: &str, kind: ConnKind) -> Result<Box<AuthConn>, WinrmError> {
        let mut tls = self.client_tls.clone();
        let cert = match &self.server_verifier {
            Some(verifier) => {
                let capturing = crate::tls::CertCapturingVerifier::new(
                    Arc::clone(verifier),
                    url_server_name(&self.endpoint(host)),
                )
                .with_proxies(self.proxy_names.clone());
                let handle = capturing.cert_handle();
                tls.dangerous()
                    .set_certificate_verifier(Arc::new(capturing));
                tls.resumption = rustls::client::Resumption::disabled();
                Some(handle)
            }
            None => None,
        };
        let gate = Arc::new(ConnGate::new(&self.config));
        Ok(Box::new(AuthConn {
            host: host_key(host),
            kind,
            http: build_http_client(&self.config, &self.route, tls, 1, Some(Arc::clone(&gate)))?,
            cert,
            gate: Some(gate),
            session: None,
            idle_since: Instant::now(),
            closing: false,
        }))
    }

    #[cfg(test)]
    fn new_conn(&self, host: &str) -> Result<Box<AuthConn>, WinrmError> {
        self.new_conn_with_kind(host, ConnKind::NtlmOverTls)
    }

    /// Emit the plain-HTTP NTLM warning at most once per transport on
    /// runtime `AuthMethod::Negotiate` fallback.
    #[cfg(feature = "kerberos")]
    fn warn_ntlm_over_http_once(&self) {
        if !self.config.use_tls
            && !self
                .ntlm_http_warned
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            warn_ntlm_over_http(&self.config);
        }
    }

    /// Establish an NTLM sealing session on the dedicated client `http`.
    async fn ntlm_sealing_handshake(
        &self,
        http: &reqwest::Client,
        cert: Option<&CertHandle>,
        gate: Option<&ConnGate>,
        url: &str,
    ) -> Result<(Sealer, bool), WinrmError> {
        let proxy_gate = self.proxy_gate(url);
        let (session_key, closing) = self
            .auth
            .ntlm()?
            .authenticate(http, cert, gate, proxy_gate.as_ref(), url)
            .await?;
        Ok((
            Sealer::Ntlm(SealingSession::boxed_from_auth(&session_key)),
            closing,
        ))
    }

    /// Open a sealed (or Kerberos-over-TLS) connection to `host`, bounded as a
    /// whole by `budget`. When `mode` is [`DedicatedAuthMode::KerberosOnly`],
    /// or once Kerberos has crossed the wire on iteration 0 (`closing == true`),
    /// refuses any downgrade to NTLM.
    async fn open_authenticated_conn(
        &self,
        host: &str,
        url: &str,
        kind: ConnKind,
        budget: Duration,
        mut mode: DedicatedAuthMode,
    ) -> Result<Box<AuthConn>, WinrmError> {
        let method = &self.config.auth_method;
        let handshake = async {
            for _ in 0..2 {
                let mut conn = self.new_conn_with_kind(host, kind)?;
                let step_mode = match &mut mode {
                    DedicatedAuthMode::Default => DedicatedAuthMode::Default,
                    DedicatedAuthMode::KerberosOnly {
                        #[cfg(feature = "kerberos")]
                        initial,
                    } => DedicatedAuthMode::KerberosOnly {
                        #[cfg(feature = "kerberos")]
                        initial: initial.take(),
                    },
                };
                let (session, closing) = self
                    .sealing_handshake(
                        &conn.http,
                        conn.cert.as_ref(),
                        conn.gate.as_deref(),
                        url,
                        step_mode,
                    )
                    .await?;
                if closing {
                    if session.auth_method() == AuthMethod::Kerberos {
                        mode = DedicatedAuthMode::KerberosOnly {
                            #[cfg(feature = "kerberos")]
                            initial: None,
                        };
                    }
                    debug!(
                        method = method_name(method),
                        "server closed the connection after authentication; authenticating a new one"
                    );
                    continue;
                }
                if let Some(gate) = &conn.gate {
                    gate.lock();
                }
                conn.session = Some(session);
                return Ok(conn);
            }
            Err(WinrmError::Connection(format!(
                "the server closes the connection right after {} authentication, so no \
                 message can use the session bound to it",
                method_name(method)
            )))
        };
        tokio::time::timeout(budget, handshake)
            .await
            .unwrap_or_else(|_| Err(WinrmError::Timeout(budget.as_secs().max(1))))
    }

    /// Establish a sealing session on the dedicated client `http`.
    async fn sealing_handshake(
        &self,
        http: &reqwest::Client,
        cert: Option<&CertHandle>,
        gate: Option<&ConnGate>,
        url: &str,
        #[cfg_attr(
            not(feature = "kerberos"),
            expect(unused_variables, reason = "only used with the kerberos feature")
        )]
        mode: DedicatedAuthMode,
    ) -> Result<(Sealer, bool), WinrmError> {
        match self.config.auth_method {
            AuthMethod::Ntlm => self.ntlm_sealing_handshake(http, cert, gate, url).await,
            #[cfg(feature = "kerberos")]
            AuthMethod::Kerberos => {
                let (session, closing) =
                    self.auth.kerberos(url)?.establish(http, cert, url).await?;
                Ok((Sealer::Kerberos(session), closing))
            }
            #[cfg(feature = "kerberos")]
            AuthMethod::Negotiate => match mode {
                DedicatedAuthMode::KerberosOnly { initial } => {
                    self.kerberos_proxy_probe(url).await?;
                    let (session, closing) = self
                        .auth
                        .kerberos(url)?
                        .establish_with_initial(http, cert, url, initial.map(|b| *b))
                        .await?;
                    Ok((Sealer::Kerberos(session), closing))
                }
                DedicatedAuthMode::Default => {
                    let krb = self.auth.kerberos(url)?;
                    match krb.try_initiate(None).await? {
                        crate::auth::kerberos::KerberosInit::Ready(init) => {
                            self.kerberos_proxy_probe(url).await?;
                            debug!(spn = %krb.service_principal, "Negotiate: selected Kerberos");
                            let (session, closing) = krb
                                .establish_with_initial(http, cert, url, Some(init))
                                .await?;
                            Ok((Sealer::Kerberos(session), closing))
                        }
                        crate::auth::kerberos::KerberosInit::Unavailable(reason) => {
                            debug!(
                                spn = %krb.service_principal,
                                reason = %reason,
                                "Negotiate: Kerberos ticket unavailable, falling back to NTLMv2"
                            );
                            self.warn_ntlm_over_http_once();
                            self.ntlm_sealing_handshake(http, cert, gate, url).await
                        }
                    }
                }
            },
            #[cfg(not(feature = "kerberos"))]
            AuthMethod::Negotiate => self.ntlm_sealing_handshake(http, cert, gate, url).await,
            _ => Err(WinrmError::Internal(
                "message encryption requested for an auth method without it".into(),
            )),
        }
    }

    /// Run an unsealed Negotiate exchange over HTTPS: reuse an idle
    /// `KerberosOverTls` connection if one exists, otherwise check for a local
    /// Kerberos ticket within a single request budget before falling back to
    /// `NtlmOverTls` (kept in its own pool kind so protocols never mix).
    #[cfg(feature = "kerberos")]
    async fn send_negotiate_over_tls(
        &self,
        host: &str,
        url: &str,
        request: &SoapRequest,
        slot: SlotGuard,
    ) -> Result<String, WinrmError> {
        if let Some(conn) = self.pool.take_conn(host, ConnKind::KerberosOverTls) {
            let state = DedicatedExchange {
                kind: ConnKind::KerberosOverTls,
                reused: true,
                kerberos_only: true,
            };
            return self
                .exchange_on_dedicated(conn, state, host, url, request, slot)
                .await;
        }
        let budget = self.request_budget();
        let start = Instant::now();
        let krb = self.auth.kerberos(url)?;
        let init = tokio::time::timeout(budget, krb.try_initiate(None))
            .await
            .unwrap_or_else(|_| Err(WinrmError::Timeout(budget.as_secs().max(1))))?;
        match init {
            crate::auth::kerberos::KerberosInit::Ready(initial) => {
                debug!(spn = %krb.service_principal, "Negotiate (HTTPS): selected Kerberos");
                let remaining = budget.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Err(WinrmError::Timeout(budget.as_secs().max(1)));
                }
                let conn = self
                    .open_dedicated_conn_with_budget(
                        host,
                        url,
                        ConnKind::KerberosOverTls,
                        remaining,
                        DedicatedAuthMode::KerberosOnly {
                            initial: Some(Box::new(initial)),
                        },
                    )
                    .await?;
                let state = DedicatedExchange {
                    kind: ConnKind::KerberosOverTls,
                    reused: false,
                    kerberos_only: true,
                };
                self.exchange_on_dedicated(conn, state, host, url, request, slot)
                    .await
            }
            crate::auth::kerberos::KerberosInit::Unavailable(reason) => {
                debug!(
                    spn = %krb.service_principal,
                    reason = %reason,
                    "Negotiate (HTTPS): Kerberos ticket unavailable, falling back to NTLMv2"
                );
                self.send_ntlm_over_tls(host, url, request.body(), slot)
                    .await
            }
        }
    }

    /// Run an unsealed Negotiate exchange over plain HTTP (`EncryptionMode::Never`):
    /// use Kerberos when a local ticket exists (failing closed on post-wire
    /// error), else fall back to plain NTLMv2.
    #[cfg(feature = "kerberos")]
    async fn send_negotiate_plain(
        &self,
        url: &str,
        request: &SoapRequest,
    ) -> Result<String, WinrmError> {
        let krb = self.auth.kerberos(url)?;
        match krb.try_initiate(None).await? {
            crate::auth::kerberos::KerberosInit::Ready(init) => {
                self.kerberos_proxy_probe(url).await?;
                debug!(spn = %krb.service_principal, "Negotiate (HTTP): selected Kerberos");
                krb.send_authenticated_with_initial(
                    &self.http,
                    url,
                    request.body().to_owned(),
                    init,
                )
                .await
            }
            crate::auth::kerberos::KerberosInit::Unavailable(reason) => {
                debug!(
                    spn = %krb.service_principal,
                    reason = %reason,
                    "Negotiate (HTTP): Kerberos ticket unavailable, falling back to NTLMv2"
                );
                self.warn_ntlm_over_http_once();
                let gate = self.proxy_gate(url);
                self.auth
                    .ntlm()?
                    .send_plain(&self.http, gate.as_ref(), url, request.body())
                    .await
            }
        }
    }

    /// Run one exchange on a dedicated authenticated connection to `host`
    /// (sealed or Kerberos over TLS).
    async fn send_on_dedicated(
        &self,
        host: &str,
        url: &str,
        request: &SoapRequest,
        sealed: bool,
        slot: SlotGuard,
    ) -> Result<String, WinrmError> {
        let kind = if sealed {
            ConnKind::Sealed
        } else {
            ConnKind::KerberosOverTls
        };
        let (conn, reused) = match self.pool.take_conn(host, kind) {
            Some(conn) => (conn, true),
            None => (
                self.open_dedicated_conn(host, url, kind, DedicatedAuthMode::from_flag(!sealed))
                    .await?,
                false,
            ),
        };
        let kerberos_only = !sealed
            || conn
                .session
                .as_ref()
                .is_some_and(|s| s.auth_method() == AuthMethod::Kerberos);
        let state = DedicatedExchange {
            kind,
            reused,
            kerberos_only,
        };
        self.exchange_on_dedicated(conn, state, host, url, request, slot)
            .await
    }

    /// Complete one exchange on `conn`, reopening once if a reused connection
    /// failed before anything was sent, and returning healthy connections to
    /// the idle pool.
    async fn exchange_on_dedicated(
        &self,
        mut conn: Box<AuthConn>,
        state: DedicatedExchange,
        host: &str,
        url: &str,
        request: &SoapRequest,
        slot: SlotGuard,
    ) -> Result<String, WinrmError> {
        let _slot = slot;
        let sealed = state.kind == ConnKind::Sealed;
        let cap = self.max_response_bytes();
        let mut outcome = Self::exchange_on(&mut conn, url, request, sealed, cap).await;
        if state.reused && matches!(&outcome, Err(SealedFailure::Error(e)) if is_retryable(e)) {
            debug!(
                method = method_name(&self.config.auth_method),
                "reused dedicated connection is gone and nothing was sent; authenticating a new one"
            );
            drop(conn);
            conn = self
                .open_dedicated_conn(
                    host,
                    url,
                    state.kind,
                    DedicatedAuthMode::from_flag(state.kerberos_only),
                )
                .await?;
            outcome = Self::exchange_on(&mut conn, url, request, sealed, cap).await;
        }
        match outcome {
            Ok(text) => {
                self.pool.return_conn(conn);
                Ok(text)
            }
            Err(SealedFailure::Fault(fault)) => {
                self.pool.return_conn(conn);
                Err(WinrmError::Soap(fault))
            }
            Err(SealedFailure::Unauthorized) => {
                let name = method_name(&self.config.auth_method);
                let kind_label = if sealed { "sealed " } else { "" };
                Err(WinrmError::Connection(format!(
                    "HTTP 401 to a {kind_label}{name} request on an authenticated connection: the \
                     connection no longer carries the {name} session (usually the server \
                     closed an idle connection), but a 401 does not prove the request did \
                     not run; it was NOT resent: retry the call if it is safe to run again"
                )))
            }
            Err(SealedFailure::Error(e)) => Err(e),
        }
    }

    /// Open a new authenticated dedicated connection within the client's
    /// request budget; keep its sealing session only when `kind == ConnKind::Sealed`.
    async fn open_dedicated_conn(
        &self,
        host: &str,
        url: &str,
        kind: ConnKind,
        mode: DedicatedAuthMode,
    ) -> Result<Box<AuthConn>, WinrmError> {
        self.open_dedicated_conn_with_budget(host, url, kind, self.request_budget(), mode)
            .await
    }

    /// Open a new authenticated dedicated connection within `budget`; keep its
    /// sealing session only when `kind == ConnKind::Sealed`.
    async fn open_dedicated_conn_with_budget(
        &self,
        host: &str,
        url: &str,
        kind: ConnKind,
        budget: Duration,
        mode: DedicatedAuthMode,
    ) -> Result<Box<AuthConn>, WinrmError> {
        let mut conn = self
            .open_authenticated_conn(host, url, kind, budget, mode)
            .await?;
        if kind != ConnKind::Sealed {
            conn.session = None;
        }
        Ok(conn)
    }

    /// One exchange on `conn`: sealed when `sealed`, else plain inside TLS.
    async fn exchange_on(
        conn: &mut AuthConn,
        url: &str,
        request: &SoapRequest,
        sealed: bool,
        max_response_bytes: usize,
    ) -> Result<String, SealedFailure> {
        if sealed {
            Self::send_sealed_body(conn, url, request, max_response_bytes).await
        } else {
            Self::send_plain_body(conn, url, request.body(), max_response_bytes).await
        }
    }

    /// One sealed exchange on `conn`. Uses `request.message_id()` directly for
    /// Kerberos `RelatesTo` response binding without re-parsing the request XML.
    async fn send_sealed_body(
        conn: &mut AuthConn,
        url: &str,
        request: &SoapRequest,
        max_response_bytes: usize,
    ) -> Result<String, SealedFailure> {
        let Some(session) = conn.session.as_mut() else {
            return Err(SealedFailure::Error(WinrmError::Internal(
                "sealed exchange on a connection without a sealing session".into(),
            )));
        };
        let name = method_name(&session.auth_method());
        let expected_id = if session.binds_answers_by_relates_to() {
            let Some(id) = request.message_id() else {
                return Err(SealedFailure::Error(WinrmError::Internal(format!(
                    "{name} message encryption: the request carries no wsa:MessageID, so its \
                     sealed answer could not be bound to it; not sent"
                ))));
            };
            Some(id)
        } else {
            None
        };
        let (content_type, sealed) = session.seal(request.body()).map_err(SealedFailure::Error)?;
        let resp = conn
            .http
            .post(url)
            .header(CONTENT_TYPE, &content_type)
            .body(sealed)
            .send()
            .await
            .map_err(|e| SealedFailure::Error(crate::auth::send_error(e)))?;
        check_pinned_certificate(&resp, conn.cert.as_ref()).map_err(SealedFailure::Error)?;

        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(SealedFailure::Unauthorized);
        }
        conn.closing = crate::auth::announces_close(resp.headers());
        let labelled_sealed = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("multipart/encrypted")
            });
        let bytes = crate::auth::read_body_capped(resp, max_response_bytes)
            .await
            .map_err(SealedFailure::Error)?;

        if !status.is_success() && !labelled_sealed {
            return Err(SealedFailure::Error(WinrmError::HttpStatus {
                status: status.as_u16(),
                message: format!(
                    "server answered a sealed {name} request without sealing: HTTP {status} \
                     ({} bytes, not quoted); nothing proves where this answer comes from, and \
                     the request may have run",
                    bytes.len()
                ),
            }));
        }
        let text = session.unseal(&bytes).map_err(SealedFailure::Error)?;
        if let Some(id) = expected_id {
            crate::soap::parser::check_relates_to_id(id, &text).map_err(|e| {
                SealedFailure::Error(WinrmError::Protocol(format!(
                    "{name} message encryption: the sealed answer does not answer this \
                     request: {e}"
                )))
            })?;
        }
        if status.is_success() {
            return Ok(text);
        }
        if status.as_u16() == 500
            && let Err(fault) = crate::soap::parser::check_soap_fault(&text)
        {
            return Err(SealedFailure::Fault(fault));
        }
        Err(SealedFailure::Error(crate::error::status_error(
            status.as_u16(),
            format!("HTTP {status}: {}", crate::auth::excerpt(&text)),
        )))
    }

    /// One exchange on an authenticated dedicated connection without sealing
    /// (Kerberos over HTTPS): the body inside TLS, no `Authorization` header.
    #[cfg(feature = "kerberos")]
    async fn send_plain_body(
        conn: &mut AuthConn,
        url: &str,
        body: &str,
        max_response_bytes: usize,
    ) -> Result<String, SealedFailure> {
        let resp = conn
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| SealedFailure::Error(crate::auth::send_error(e)))?;
        check_pinned_certificate(&resp, conn.cert.as_ref()).map_err(SealedFailure::Error)?;
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(SealedFailure::Unauthorized);
        }
        conn.closing = crate::auth::announces_close(resp.headers());
        let text = crate::auth::read_text_capped(resp, max_response_bytes)
            .await
            .map_err(SealedFailure::Error)?;
        if status.is_success() {
            return Ok(text);
        }
        match crate::auth::error_for_status(status.as_u16(), &text, || {
            format!("HTTP {status}: {}", crate::auth::excerpt(&text))
        }) {
            WinrmError::Soap(fault) => Err(SealedFailure::Fault(fault)),
            other => Err(SealedFailure::Error(other)),
        }
    }

    /// Without the `kerberos` feature there is no unsealed dedicated path.
    #[cfg(not(feature = "kerberos"))]
    fn send_plain_body(
        _conn: &mut AuthConn,
        _url: &str,
        _body: &str,
        _max_response_bytes: usize,
    ) -> std::future::Ready<Result<String, SealedFailure>> {
        std::future::ready(Err(SealedFailure::Error(WinrmError::Internal(
            "unsealed exchange on a dedicated connection".into(),
        ))))
    }

    /// Send a request with NTLM over HTTPS, unsealed (TLS protects it), on a
    /// dedicated connection with pinned server cert and locked [`ConnGate`].
    async fn send_ntlm_over_tls(
        &self,
        host: &str,
        url: &str,
        body: &str,
        slot: SlotGuard,
    ) -> Result<String, WinrmError> {
        let _slot = slot;
        let (mut conn, reused) = match self.pool.take_conn(host, ConnKind::NtlmOverTls) {
            Some(conn) => (conn, true),
            None => (self.new_conn_with_kind(host, ConnKind::NtlmOverTls)?, false),
        };
        let auth = self.auth.ntlm()?;
        let mut result = auth
            .send_with_binding(
                &conn.http,
                conn.cert.as_ref(),
                conn.gate.as_deref(),
                url,
                body,
            )
            .await;
        if reused && matches!(&result, Err(e) if is_retryable(e)) {
            debug!(
                method = "NTLM",
                "reused NTLM-over-TLS connection is gone and nothing was sent; opening a new one"
            );
            drop(conn);
            conn = self.new_conn_with_kind(host, ConnKind::NtlmOverTls)?;
            result = auth
                .send_with_binding(
                    &conn.http,
                    conn.cert.as_ref(),
                    conn.gate.as_deref(),
                    url,
                    body,
                )
                .await;
        }
        let (reply, closing) = result?;
        conn.closing = closing;
        self.pool.return_conn(conn);
        reply.into_result()
    }
}

/// `reqwest::Client` for unit tests that bypass [`HttpTransport::new`]:
/// `rustls-no-provider` panics at build time unless a provider is installed.
#[cfg(test)]
pub(crate) fn test_http_client() -> reqwest::Client {
    crate::test_pki::install_test_provider();
    // No proxy from the environment: the tests talk to loopback servers.
    reqwest::Client::builder().no_proxy().build().unwrap()
}

/// Test-only log sink: the formatted output of every event and span of the
/// thread that holds the guard of [`capture_logs`].
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct LogBuf(Arc<Mutex<Vec<u8>>>);

#[cfg(test)]
impl LogBuf {
    /// Everything written so far.
    pub(crate) fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

#[cfg(test)]
impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Route the logs of the current thread into a [`LogBuf`], unfiltered by span
/// (unlike `tracing_test`, a line outside the test's span is kept). A
/// `#[tokio::test]` runs on one thread, so the default covers every await.
#[cfg(test)]
pub(crate) fn capture_logs() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let buf = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .finish();
    (buf, tracing::subscriber::set_default(subscriber))
}

#[cfg(test)]
mod tests;
