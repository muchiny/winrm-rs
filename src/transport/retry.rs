//! Request retry loop, `before_send` hook gating, exponential backoff, and
//! connection-failure hints.

use std::sync::Arc;
use std::time::Duration;

use tracing::debug;

use crate::config::WinrmConfig;
use crate::error::WinrmError;
use crate::request::{OutgoingRequest, RequestKind};
use crate::soap::SoapRequest;

use super::HttpTransport;
use super::host::log_host;
use super::pool::Lane;
#[cfg(not(feature = "credssp"))]
use super::routing::{CREDSSP_FEATURE_REQUIRED, Route};

/// Gate checked before each request attempt: `true` sends, `false` refuses.
pub(crate) type BeforeSend = Arc<dyn Fn(&OutgoingRequest<'_>) -> bool + Send + Sync>;

/// A [`BeforeSend`] gate from a hook that does not look at the request.
pub(crate) fn legacy_hook(hook: impl Fn() -> bool + Send + Sync + 'static) -> BeforeSend {
    Arc::new(move |_: &OutgoingRequest<'_>| hook())
}

/// Whether `err` may be retried: only an HTTP error raised while connecting,
/// before anything was sent. A request that went out may have run on the
/// server and is not sent again, whatever the auth method.
pub(super) fn is_retryable(err: &WinrmError) -> bool {
    matches!(err, WinrmError::Http(e) if e.is_connect())
}

/// Backoff before retry number `attempt + 1`: 100 ms doubled per attempt,
/// saturating instead of overflowing for large `max_retries`.
pub(super) fn retry_delay(attempt: u32) -> Duration {
    Duration::from_millis(100u64.saturating_mul(2u64.saturating_pow(attempt)))
}

/// The WARN logged when a connection to the defaulted HTTPS port fails.
pub(super) const CONNECT_HINT: &str = "could not connect to the host on the default HTTPS port 5986: check \
                            the host name; a host with only the stock HTTP listener \
                            (Enable-PSRemoting creates none on 5986) needs WinrmConfig::http() \
                            for port 5985";

/// [`CONNECT_HINT`] when `err` is a failed connection and `config` left the
/// port to its HTTPS default (`port: None`, `use_tls: true`): the 1.x
/// default was HTTP on 5985, the stock listener of a Windows host. `None`
/// for any other error or configuration. A host name that does not resolve
/// is a failed connection too, so a mistyped host name also gets the hint.
///
/// With a proxy there is no hint either, whether set in
/// [`WinrmConfig::proxy`] or taken from the environment (`proxied`: the
/// request went through a proxy of the route): a failed connection is then
/// the proxy's (unreachable, or a name it could not resolve), and
/// `WinrmConfig::http()` would not fix it.
///
/// The hint is also silent when `connect_timeout_secs >=
/// operation_timeout_secs + 10`: the client's total timeout, which is
/// `operation_timeout_secs + 10`, then expires no later than the connect
/// timeout, so a connection that hangs ends as a timeout and not as a
/// connect error. A refused connection still gets the hint.
///
/// A failure that rustls reports (an untrusted or mismatched certificate, a
/// pin, no shared cipher suite) gets no hint: a TLS listener answered on
/// 5986, and plain HTTP is not the fix for it.
///
/// Never fires for CredSSP: its connection failures are reported as
/// [`WinrmError::Connection`] or [`WinrmError::Timeout`], not
/// [`WinrmError::Http`].
pub(super) fn connect_hint(
    config: &WinrmConfig,
    proxied: bool,
    err: &WinrmError,
) -> Option<&'static str> {
    let connect_failed = matches!(err, WinrmError::Http(e) if e.is_connect() && !is_tls_failure(e));
    let direct = config.proxy.is_none() && !proxied;
    (config.port.is_none() && config.use_tls && direct && connect_failed).then_some(CONNECT_HINT)
}

/// Whether a [`rustls::Error`] is in the cause chain of `err`. An
/// `io::Error`'s `source()` skips the error it wraps, so the walk goes
/// through `get_ref()` there.
pub(super) fn is_tls_failure(err: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if e.is::<rustls::Error>() {
            return true;
        }
        current = match e.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|w| -> &(dyn std::error::Error + 'static) { w }),
            None => e.source(),
        };
    }
    false
}

impl HttpTransport {
    /// Send an authenticated SOAP request with optional retry on transient HTTP
    /// errors.
    ///
    /// Retries up to [`WinrmConfig::max_retries`] times with exponential backoff
    /// (100 ms, 200 ms, 400 ms, ...). Only connection errors
    /// ([`WinrmError::Http`] raised before anything was sent, see
    /// [`is_retryable`]) are retried; any other error is returned immediately.
    ///
    /// The `before_send` hook, when set, runs once per attempt: after the
    /// host is validated and, on a route that
    /// [`Route::needs_conn_slot`](super::routing::Route::needs_conn_slot),
    /// after the attempt holds its connection slot; before anything is
    /// authenticated, sealed or sent. A refusal returns
    /// [`WinrmError::Cancelled`] and is never retried; a slot timeout returns
    /// [`WinrmError::Timeout`] without calling it.
    pub(crate) async fn send_soap_with_retry(
        &self,
        host: &str,
        request: SoapRequest,
    ) -> Result<String, WinrmError> {
        self.send_soap_with_retry_on(host, request, Lane::Data)
            .await
    }

    /// [`Self::send_soap_with_retry`] on the clean-up lane (Signal, Delete):
    /// on a dedicated connection it takes a clean-up slot of the host, so it
    /// does not wait behind data requests.
    pub(crate) async fn send_soap_cleanup(
        &self,
        host: &str,
        request: SoapRequest,
    ) -> Result<String, WinrmError> {
        self.send_soap_with_retry_on(host, request, Lane::Cleanup)
            .await
    }

    /// Send an authenticated SOAP request (used by Shell and other internal
    /// callers).
    pub(crate) async fn send_soap_raw(
        &self,
        host: &str,
        request: SoapRequest,
    ) -> Result<String, WinrmError> {
        self.send_soap_with_retry(host, request).await
    }

    /// [`Self::send_soap_with_retry`], taking the slots of `lane` on a
    /// dedicated connection.
    async fn send_soap_with_retry_on(
        &self,
        host: &str,
        request: SoapRequest,
        lane: Lane,
    ) -> Result<String, WinrmError> {
        let request = request.ensure_session_id(&self.session_id);
        // An invalid host, or a host sharing the name of an `https://` proxy
        // whose verification would bypass a pin or certificate check, fails
        // here before taking a slot or consulting `before_send`: nothing
        // could be sent.
        let url = self.checked_endpoint(host).inspect_err(|e| {
            debug!(host = %log_host(host), error = %e, "request not sent: host refused");
        })?;
        let route = self.route();
        #[cfg(not(feature = "credssp"))]
        if matches!(route, Route::CredSsp) {
            return Err(WinrmError::Config(CREDSSP_FEATURE_REQUIRED.into()));
        }
        let action = request.action();
        let kind = RequestKind::from_action(action);
        let max = self.config.max_retries;
        // Attempts 0 to `max`. The loop ends by a `return`: only the retry
        // arm goes round again, and it is not taken at attempt `max`.
        let mut attempt: u32 = 0;
        loop {
            // Take the slot first, so that an approval does not go stale
            // during the slot wait. On a retryable error the slot was moved
            // into `send_soap`, so it is released before the backoff sleep.
            let slot = if route.needs_conn_slot() {
                Some(self.conn_slot(host, lane).await?)
            } else {
                None
            };
            // `host` passed `checked_endpoint`: it is the bare host the URL uses.
            if let Some(hook) = &self.before_send
                && !hook(&OutgoingRequest::new(host, action, kind, attempt))
            {
                debug!(?kind, attempt, "request refused by the before_send hook");
                return Err(WinrmError::Cancelled);
            }
            match self.send_soap(route, host, &url, &request, slot).await {
                Ok(r) => return Ok(r),
                Err(e) if attempt < max && is_retryable(&e) => {
                    let delay = retry_delay(attempt);
                    tracing::warn!(
                        attempt = attempt.saturating_add(1),
                        max_retries = max,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "retrying after transient HTTP error"
                    );
                    tokio::time::sleep(delay).await;
                    attempt = attempt.saturating_add(1);
                }
                Err(e) => {
                    // Only a connect error can get the hint. Every other
                    // error comes through here too (the timeout of each
                    // silent Receive poll, for one): the proxy route is not
                    // looked up for those.
                    if matches!(&e, WinrmError::Http(err) if err.is_connect()) {
                        let proxied = self.route.proxy_for(&url).is_some();
                        if let Some(hint) = connect_hint(&self.config, proxied, &e) {
                            tracing::warn!(host = %log_host(host), "{hint}");
                        }
                    }
                    return Err(e);
                }
            }
        }
    }
}
