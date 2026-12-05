//! Dedicated-connection pooling, [`ConnGate`] connector gating, concurrency
//! slot accounting ([`Lane`], [`SlotGuard`]), and sealing session abstraction.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

#[cfg(feature = "kerberos")]
use crate::auth::kerberos::KerberosSession;
use crate::auth::ntlm as ntlm_auth;
use crate::config::{AuthMethod, WinrmConfig};
use crate::error::WinrmError;
use crate::ntlm::SealingSession;
use crate::tls::CertHandle;

use super::host::host_key;

/// Idle dedicated connections a transport keeps for reuse, per host. Each
/// holds one TCP connection (and, sealed, one NTLM or Kerberos session on the
/// server): eight covers a client running several shells in parallel (each
/// concurrent request needs its own connection) without holding many idle
/// sockets on the host. Extra connections are opened as needed and the
/// oldest idle ones closed. Hosts are keyed by [`host_key`]. With
/// [`MAX_IDLE_TOTAL`]: 8 per host, as a single-host client had before, and 32
/// per client, each closed after 60 s idle ([`CONN_MAX_IDLE`], below
/// HTTP.sys's 120 s).
pub(super) const MAX_IDLE_PER_HOST: usize = 8;

/// Idle dedicated connections a transport keeps for reuse, all hosts
/// together (see [`MAX_IDLE_PER_HOST`]). Past this, the oldest idle ones are
/// closed.
pub(super) const MAX_IDLE_TOTAL: usize = 32;

/// A dedicated connection idle longer than this is not reused but closed: it
/// stays below the 90 s idle timeout of the `reqwest` pool and the 120 s of
/// HTTP.sys, so a reused connection is normally still the authenticated one.
pub(super) const CONN_MAX_IDLE: Duration = Duration::from_secs(60);

/// Dedicated-connection exchanges (sealed, NTLM over TLS, Kerberos over TLS,
/// CredSSP) in flight: 32 per host and 128 per client. Signal and Delete use
/// their own lane of 8 slots per host, outside both limits, so clean-up never
/// queues behind data requests. At most 128 + 8 × hosts sockets are in use at
/// once; the idle pooled connections ([`MAX_IDLE_PER_HOST`]: 8 per host,
/// [`MAX_IDLE_TOTAL`]: 32 in total) come on top. Hosts are keyed by their
/// string, ASCII case aside: `win01` and its address get separate budgets.
/// Further requests wait for a slot, within the request timeout. A CredSSP
/// request holds its slot for its whole exchange (usually five rounds on its
/// own connection), so the cap also caps concurrent CredSSP logons.
/// A request takes its slot before the `before_send` hook is consulted.
pub(super) const MAX_CONNS_PER_HOST: usize = 32;

/// Clean-up (Signal, Delete) exchanges in flight per host, on top of
/// [`MAX_CONNS_PER_HOST`] (see there). As many as [`MAX_IDLE_PER_HOST`], so a
/// burst of Signal and Delete requests after many concurrent calls drains
/// quickly.
pub(super) const CLEANUP_SLOTS_PER_HOST: usize = 8;

/// Kerberos ticket requests in flight per client, each on a thread of
/// tokio's blocking pool.
pub(super) const MAX_KDC_IN_FLIGHT: usize = 32;

/// Data exchanges in flight per client, all hosts together (see
/// [`MAX_CONNS_PER_HOST`]).
pub(super) const MAX_CONNS_IN_FLIGHT_TOTAL: usize = 128;

/// A dedicated connection: a `reqwest` client that keeps at most one TCP
/// connection, the certificate handle of its own TLS verifier (HTTPS), and,
/// for sealed messages, the NTLM session or Kerberos context the server bound
/// to that connection during the handshake.
///
/// Sealing state (NTLM and Kerberos) and NTLM channel binding belong to one
/// TCP connection, and `reqwest` cannot pin a request to a connection, so
/// each such connection has a client of its own. It is used by one request at
/// a time (checked out of the transport's pool for the whole exchange) and goes
/// back to the pool only after a clean exchange; one involved in a failure,
/// or dropped mid-exchange (cancellation), is discarded with its session.
/// The pool holds boxes, so checking a connection in and out moves a pointer,
/// not the session's key material.
/// Dedicated-connection authentication mode stored in [`AuthConn::kind`] so
/// pooled unsealed Kerberos-over-TLS and NTLM-over-TLS connections never mix
/// under [`AuthMethod::Negotiate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConnKind {
    /// Sealed NTLM or Kerberos connection (`session.is_some()`).
    Sealed,
    /// Unsealed Kerberos over HTTPS (`session.is_none()`, sends plain bodies
    /// on the authenticated connection).
    KerberosOverTls,
    /// Unsealed NTLM over HTTPS (`session.is_none()`, drives per-request NTLM
    /// with channel binding).
    NtlmOverTls,
}

pub(super) struct AuthConn {
    /// [`host_key`] of the host this connection was opened for.
    pub(super) host: String,
    /// Authentication mode this dedicated connection was established for.
    pub(super) kind: ConnKind,
    pub(super) http: reqwest::Client,
    /// Certificates this client's verifier accepted (HTTPS). TLS session
    /// resumption is off, so every new connection of this client is
    /// verified. Once [`Self::gate`] is locked (after NTLM Type 2 or after
    /// Kerberos `establish`) the client opens no new connection; while it is
    /// open (the Kerberos-over-HTTPS probe and AP-REQ, or before NTLM Type 2)
    /// it may open several, so the record is trusted only while it holds a
    /// single certificate. Used for channel binding when the response does not
    /// report its TLS details (connections through a proxy).
    pub(super) cert: Option<CertHandle>,
    /// Gate on the client's connector: open until the connection is bound
    /// (after NTLM Type 2, or after Kerberos `establish`), locked from then
    /// on so the client opens no new connection (see [`ConnGate`]).
    pub(super) gate: Option<Arc<ConnGate>>,
    /// Sealing session (sealed connections only).
    pub(super) session: Option<Sealer>,
    pub(super) idle_since: Instant,
    /// The server announced it closes the connection (`Connection: close`):
    /// its session ends with it, so it is not reused.
    pub(super) closing: bool,
}

/// The security context that seals a connection's messages.
pub(super) enum Sealer {
    Ntlm(Box<SealingSession>),
    #[cfg(feature = "kerberos")]
    Kerberos(KerberosSession),
}

impl Sealer {
    /// The auth method this session belongs to.
    pub(super) fn auth_method(&self) -> AuthMethod {
        match self {
            Self::Ntlm(_) => AuthMethod::Ntlm,
            #[cfg(feature = "kerberos")]
            Self::Kerberos(_) => AuthMethod::Kerberos,
        }
    }

    /// Whether a sealed answer must name its request in `RelatesTo`.
    ///
    /// NTLM refuses a replayed answer by its sequence number. WinRM sends
    /// Kerberos answers with sequence number 0, so a Kerberos answer is bound
    /// to its request instead: it must carry the request's `MessageID` as
    /// `RelatesTo` (an earlier answer of the session, replayed, names another
    /// request). A Kerberos request without a `MessageID` is not sent.
    pub(super) fn binds_answers_by_relates_to(&self) -> bool {
        match self {
            Self::Ntlm(_) => false,
            #[cfg(feature = "kerberos")]
            Self::Kerberos(_) => true,
        }
    }

    /// Seal `body`: the HTTP `Content-Type` and the framed body.
    pub(super) fn seal(&mut self, body: &str) -> Result<(String, Vec<u8>), WinrmError> {
        match self {
            Self::Ntlm(session) => ntlm_auth::seal_body(session, body),
            #[cfg(feature = "kerberos")]
            Self::Kerberos(session) => session.seal_body(body),
        }
    }

    /// Unseal a sealed answer, failing on anything not exactly framed and
    /// authenticated by this session.
    pub(super) fn unseal(&mut self, data: &[u8]) -> Result<String, WinrmError> {
        match self {
            Self::Ntlm(session) => ntlm_auth::unseal_body(session, data),
            #[cfg(feature = "kerberos")]
            Self::Kerberos(session) => session.unseal_body(data),
        }
    }
}

/// Error type of the boxed connector services `reqwest` layers.
pub(super) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Gate on a dedicated client's connector. Open, it lets every connect
/// through; locked ([`Self::lock`]), it refuses every connect without
/// running the inner connector (no TCP, proxy or TLS handshake).
///
/// `hyper` races a pool checkout against a new connect when a request finds
/// no idle connection, which happens when the previous answer has been read
/// but the connection is not back in the pool yet. A new connection carries
/// no session, and a successful background connect would also take the
/// single idle slot from the authenticated one. Once the dedicated
/// connection is authenticated, the gate is locked, so the request waits for
/// the authenticated connection instead.
pub(crate) struct ConnGate {
    pub(super) locked: AtomicBool,
    /// How long a refused connect waits before failing, so that the pool
    /// checkout wins when the authenticated connection comes back.
    pub(super) wait: Duration,
}

impl ConnGate {
    /// An open gate whose refusals wait `min(1 s, connect_timeout_secs)`.
    pub(super) fn new(config: &WinrmConfig) -> Self {
        Self {
            locked: AtomicBool::new(false),
            wait: Duration::from_secs(config.connect_timeout_secs.min(1)),
        }
    }

    /// Refuse every later connect of this client.
    pub(crate) fn lock(&self) {
        self.locked.store(true, Ordering::SeqCst);
    }

    fn is_locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }
}

/// Error of a connect refused by a locked [`ConnGate`].
#[derive(Debug)]
pub(super) struct ConnGateRefused;

impl std::fmt::Display for ConnGateRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the dedicated connection is already authenticated; not opening another connection",
        )
    }
}

impl std::error::Error for ConnGateRefused {}

/// Whether `err`, or an error it wraps, is a [`ConnGateRefused`].
pub(crate) fn is_conn_gate_refused(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(e) = current {
        if e.is::<ConnGateRefused>() {
            return true;
        }
        if let Some(inner) = e
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            && is_conn_gate_refused(inner)
        {
            return true;
        }
        current = e.source();
    }
    false
}

/// `tower` layer putting a [`ConnGate`] in front of a client's connector.
#[derive(Clone)]
pub(super) struct ConnGateLayer(pub(super) Arc<ConnGate>);

impl<S> tower_layer::Layer<S> for ConnGateLayer {
    type Service = GatedConnector<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GatedConnector {
            inner,
            gate: Arc::clone(&self.0),
        }
    }
}

/// A connector behind a [`ConnGate`]. Generic over the request type:
/// `reqwest`'s connector request and connection types cannot be named.
#[derive(Clone)]
pub(super) struct GatedConnector<S> {
    inner: S,
    gate: Arc<ConnGate>,
}

impl<S, R> tower_service::Service<R> for GatedConnector<S>
where
    S: tower_service::Service<R, Error = BoxError> + Clone + Send + Sync + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: R) -> Self::Future {
        if self.gate.is_locked() {
            let wait = self.gate.wait;
            return Box::pin(async move {
                tokio::time::sleep(wait).await;
                let refused: BoxError = Box::new(ConnGateRefused);
                Err(refused)
            });
        }
        Box::pin(self.inner.call(req))
    }
}

/// Which slots an exchange on a dedicated connection takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lane {
    /// Every request but clean-up: a slot of the host and one of the client.
    Data,
    /// Signal and Delete: a clean-up slot of the host only.
    Cleanup,
}

/// The slot semaphores of one host.
struct HostSlots {
    data: Arc<tokio::sync::Semaphore>,
    cleanup: Arc<tokio::sync::Semaphore>,
}

/// Slots held for one exchange, released on drop: the host's data or
/// clean-up permit, and for data exchanges the client's.
#[derive(Debug)]
pub(super) struct SlotGuard {
    _host: tokio::sync::OwnedSemaphorePermit,
    _all: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Dedicated-connection idle pool and per-host / client-wide concurrency slots.
pub(super) struct ConnPool {
    /// Idle dedicated connections. The lock is only held to check one
    /// out or back in, never across an HTTP exchange.
    #[expect(
        clippy::vec_box,
        reason = "boxed so pool moves copy a pointer, not key material"
    )]
    idle: Mutex<Vec<Box<AuthConn>>>,
    /// Per-host slots for exchanges in flight on dedicated connections,
    /// keyed by [`host_key`]. The lock is only held to look up, insert or
    /// prune an entry, never across an await.
    host_slots: Mutex<HashMap<String, HostSlots>>,
    /// Client-wide slots for data exchanges on dedicated connections.
    all_slots: Arc<tokio::sync::Semaphore>,
}

impl ConnPool {
    pub(super) fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
            host_slots: Mutex::new(HashMap::new()),
            all_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONNS_IN_FLIGHT_TOTAL)),
        }
    }

    #[expect(
        clippy::vec_box,
        reason = "boxed so pool moves copy a pointer, not key material"
    )]
    pub(super) fn idle_guard(&self) -> MutexGuard<'_, Vec<Box<AuthConn>>> {
        // The guard is only held for vector operations, which do not leave
        // the pool inconsistent if they panic.
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Client-wide semaphore, for tests inspecting or saturating slots.
    #[cfg(test)]
    pub(super) fn all_slots(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.all_slots
    }

    /// Number of idle connections the pool holds for `host`.
    #[cfg(test)]
    pub(super) fn idle_count(&self, host: &str) -> usize {
        let key = host_key(host);
        self.idle_guard().iter().filter(|c| c.host == key).count()
    }

    /// Check out the most recently used idle dedicated connection to `host`
    /// matching `kind`, closing those idle for longer than [`CONN_MAX_IDLE`].
    pub(super) fn take_conn(&self, host: &str, kind: ConnKind) -> Option<Box<AuthConn>> {
        let key = host_key(host);
        let mut pool = self.idle_guard();
        pool.retain(|c| c.idle_since.elapsed() < CONN_MAX_IDLE);
        let at = pool.iter().rposition(|c| c.host == key && c.kind == kind)?;
        Some(pool.remove(at))
    }

    /// Return a dedicated connection after a clean exchange. The pool is kept
    /// in age order, oldest first. The oldest idle connection of this host
    /// beyond [`MAX_IDLE_PER_HOST`] is closed, then the oldest ones beyond
    /// [`MAX_IDLE_TOTAL`]. A closed connection drops its sealing session
    /// with it.
    pub(super) fn return_conn(&self, mut conn: Box<AuthConn>) {
        if conn.closing {
            return;
        }
        conn.idle_since = Instant::now();
        let key = conn.host.clone();
        let mut pool = self.idle_guard();
        pool.push(conn);
        if pool.iter().filter(|c| c.host == key).count() > MAX_IDLE_PER_HOST
            && let Some(at) = pool.iter().position(|c| c.host == key)
        {
            pool.remove(at);
        }
        let excess = pool.len().saturating_sub(MAX_IDLE_TOTAL);
        pool.drain(..excess);
    }

    fn slot_map(&self) -> MutexGuard<'_, HashMap<String, HostSlots>> {
        // The guard is only held for map operations, which do not leave the
        // map inconsistent if they panic.
        self.host_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The data and clean-up semaphores of `host` (keyed by [`host_key`]),
    /// cloned under the map lock. Adding a new host first drops the entries
    /// nobody uses: no permit out and no waiter (each holds a clone of a
    /// semaphore, so a used entry has a count above 1).
    pub(super) fn host_slots(
        &self,
        host: &str,
    ) -> (Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Semaphore>) {
        let key = host_key(host);
        let mut map = self.slot_map();
        if !map.contains_key(&key) {
            map.retain(|_, slots| {
                Arc::strong_count(&slots.data) > 1 || Arc::strong_count(&slots.cleanup) > 1
            });
        }
        let slots = map.entry(key).or_insert_with(|| HostSlots {
            data: Arc::new(tokio::sync::Semaphore::new(MAX_CONNS_PER_HOST)),
            cleanup: Arc::new(tokio::sync::Semaphore::new(CLEANUP_SLOTS_PER_HOST)),
        });
        (Arc::clone(&slots.data), Arc::clone(&slots.cleanup))
    }

    /// Hosts in the slot map.
    #[cfg(test)]
    pub(super) fn host_slot_entries(&self) -> usize {
        self.slot_map().len()
    }

    /// Wait for the slots to run an exchange on a dedicated connection to
    /// `host`, at most `budget`. [`Lane::Data`] takes a slot of the host, then
    /// one of the client: a request queued for a busy host holds no client
    /// slot. [`Lane::Cleanup`] takes a clean-up slot of the host only.
    /// Dropped while waiting, it leaves no slot taken.
    pub(super) async fn acquire_slot(
        &self,
        host: &str,
        lane: Lane,
        budget: Duration,
    ) -> Result<SlotGuard, WinrmError> {
        let (data, cleanup) = self.host_slots(host);
        let all_slots = Arc::clone(&self.all_slots);
        let acquire = async move {
            match lane {
                Lane::Data => {
                    drop(cleanup);
                    let host_permit = data.acquire_owned().await?;
                    let all = all_slots.acquire_owned().await?;
                    Ok::<_, tokio::sync::AcquireError>(SlotGuard {
                        _host: host_permit,
                        _all: Some(all),
                    })
                }
                Lane::Cleanup => {
                    drop(data);
                    Ok(SlotGuard {
                        _host: cleanup.acquire_owned().await?,
                        _all: None,
                    })
                }
            }
        };
        match tokio::time::timeout(budget, acquire).await {
            Ok(Ok(guard)) => Ok(guard),
            // The semaphores are never closed.
            Ok(Err(_)) | Err(_) => Err(WinrmError::Timeout(budget.as_secs())),
        }
    }
}
