//! Kerberos end to end against a real MIT KDC.
//!
//! Every test is `#[ignore]`: it needs the throwaway KDC of
//! `scripts/ci-kdc.sh` (realm `WINRM.TEST`, a ticket for `user`, the service
//! keytab in `KRB5_KTNAME`):
//!
//! ```text
//! eval "$(scripts/ci-kdc.sh)"
//! cargo nextest run --locked --features kerberos --test kerberos_kdc --run-ignored only
//! kill "$KDC_PID"; rm -rf "$KDC_DIR"
//! ```
//!
//! The server is a wiremock responder built on `cross_krb5::ServerCtx` for
//! `HTTP/127.0.0.1`, the principal the client names for the host
//! `127.0.0.1`. It keeps the context of the last AP-REQ it accepted: it models
//! one HTTP.sys connection (wiremock tells no connection from another), and a
//! client opens one connection per test.
//!
//! Two client paths complete a context with the server's AP-REP:
//! - `EncryptionMode::Never` over HTTP: one context per request, the AP-REQ
//!   and the SOAP body in one request, the AP-REP checked when the answer
//!   carries one (`send_authenticated`);
//! - `EncryptionMode::Auto` over HTTP (sealed): the AP-REQ on a request with
//!   an empty body, whose answer must carry the AP-REP (`establish`), then
//!   the sealed requests on that connection.

#![cfg(all(feature = "kerberos", unix))]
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

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::BytesMut;
use cross_krb5::{AcceptFlags, ClientCtx, InitiateFlags, K5Ctx, K5ServerCtx, ServerCtx, Step};
use winrm_rs::{
    AuthMethod, EncryptionMode, WinrmClient, WinrmClientBuilder, WinrmConfig, WinrmCredentials,
    WinrmError,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// The service principal the client names for the host `127.0.0.1`.
const SPN: &str = "HTTP/127.0.0.1";
/// MIME boundary of a sealed body (MS-WSMV 2.2.9.1).
const BOUNDARY: &str = "--Encrypted Boundary";
/// Protocol of a Kerberos-sealed body (tokens under the `Negotiate` scheme).
const SEALED_PROTOCOL: &str = "application/HTTP-SPNEGO-session-encrypted";
/// HTTP `Content-Type` of a sealed answer.
const SEALED_CONTENT_TYPE: &str = "multipart/encrypted;\
     protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\"";
/// RFC 4121 wrap token: identifier, then the flags octet.
const TOK_ID_WRAP: [u8; 2] = [0x05, 0x04];
const FLAG_SENT_BY_ACCEPTOR: u8 = 0x01;
const FLAG_SEALED: u8 = 0x02;
/// Wrap token header (`TOK_ID` .. `SND_SEQ`) and AES confounder lengths.
const TOKEN_HEADER_LEN: usize = 16;
const CONFOUNDER_LEN: usize = 16;
/// AES-SHA1 trailer: encrypted header copy (16) and checksum (12). The KDC
/// of `scripts/ci-kdc.sh` issues AES-SHA1 keys only.
const AES_SHA1_TRAILER_LEN: usize = 28;

/// Accept `ap_req` on a new acceptor context for [`SPN`] (keys from
/// `KRB5_KTNAME`): the context and its AP-REP.
fn accept(ap_req: &[u8]) -> Result<(ServerCtx, Vec<u8>), String> {
    let pending = ServerCtx::new(AcceptFlags::empty(), Some(SPN), None)
        .map_err(|e| format!("acceptor credentials for {SPN}: {e}"))?;
    match pending.step(ap_req) {
        Ok(Step::Finished((ctx, Some(ap_rep)))) => Ok((ctx, ap_rep.to_vec())),
        Ok(Step::Finished((_, None))) => {
            Err("no AP-REP: the AP-REQ did not ask for mutual authentication".into())
        }
        Ok(Step::Continue(_)) => Err("the acceptor wants another round trip".into()),
        Err(e) => Err(format!("AP-REQ refused: {e}")),
    }
}

/// A genuine AP-REP made for another context: the test's own AP-REQ for the
/// same service, from the same ticket cache, accepted on a second acceptor
/// context. It is encrypted for this client's ticket, but it answers another
/// authenticator.
fn ap_rep_of_another_context() -> Vec<u8> {
    let (_pending, ap_req) = ClientCtx::new(InitiateFlags::empty(), None, SPN, None)
        .expect("an AP-REQ from the ticket cache (is the environment of scripts/ci-kdc.sh set?)");
    let (_ctx, ap_rep) = accept(&ap_req).expect("the second acceptor context");
    ap_rep
}

/// The `Negotiate` token of the request's `Authorization` header, if any.
fn negotiate_token(request: &Request) -> Result<Option<Vec<u8>>, String> {
    let Some(value) = request.headers.get("authorization") else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| "Authorization is not ASCII")?;
    let b64 = value
        .strip_prefix("Negotiate ")
        .ok_or_else(|| format!("unexpected Authorization scheme: {value}"))?;
    B64.decode(b64.trim())
        .map(Some)
        .map_err(|e| format!("bad Negotiate token: {e}"))
}

/// Text of the first element named `local_name` (with a namespace prefix).
fn element_text<'a>(xml: &'a str, local_name: &str) -> Option<&'a str> {
    let open = format!(":{local_name}>");
    let start = xml.find(&open)? + open.len();
    let rest = xml.get(start..)?;
    rest.get(..rest.find("</")?)
}

/// The answer to a Create request: the shell `S1`, bound to the request by
/// `RelatesTo` (the client refuses a sealed answer without it).
fn shell_created(request: &str) -> Result<String, String> {
    if !request.contains("transfer/Create") {
        return Err(format!("not a Create request: {request}"));
    }
    let message_id = element_text(request, "MessageID").ok_or("request without MessageID")?;
    Ok(format!(
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
         xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
         xmlns:rsp=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell\">\
         <s:Header><a:RelatesTo>{message_id}</a:RelatesTo></s:Header>\
         <s:Body><rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>"
    ))
}

/// The wrap token (security header then encrypted data) of a sealed request,
/// and the plaintext length it announces.
fn sealed_request(body: &[u8]) -> Result<(&[u8], usize), String> {
    let octet_part = b"\tContent-Type: application/octet-stream\r\n";
    let at = body
        .windows(octet_part.len())
        .position(|w| w == octet_part)
        .ok_or("sealed request without its octet-stream part")?;
    let first_part = std::str::from_utf8(&body[..at]).map_err(|_| "first part is not UTF-8")?;
    if !first_part.contains(&format!("Content-Type: {SEALED_PROTOCOL}")) {
        return Err(format!("sealed request of another protocol: {first_part}"));
    }
    let length = first_part
        .split("Length=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .ok_or("sealed request without OriginalContent Length")?;
    let (header_len, rest) = body[at + octet_part.len()..]
        .split_first_chunk::<4>()
        .ok_or("truncated security header length")?;
    let header_len = usize::try_from(u32::from_le_bytes(*header_len)).unwrap();
    let closing = format!("{BOUNDARY}--");
    let end = rest
        .windows(closing.len())
        .rposition(|w| w == closing.as_bytes())
        .ok_or("sealed request without its closing boundary")?;
    let token = &rest[..end];
    if token.len() != header_len + length {
        return Err(format!(
            "sealed request: {} bytes of token for a {header_len}-byte header and {length} bytes \
             of data",
            token.len()
        ));
    }
    Ok((token, length))
}

/// Seal `plaintext` with the acceptor context as Windows seals an answer,
/// framed as MS-WSMV 2.2.9.1. `wrap_iov` gives the header, data, padding and
/// trailer buffers of an unrotated token; the security header sent is the
/// token header with the rotation count (RRC) set to the trailer length, then
/// the trailer, then the confounder (RFC 4121 4.2.5): EC 0, RRC 28 and a
/// 60-byte security header, as Windows sends. (The crate's own
/// `windows_layout` does this for initiator tokens only.)
fn windows_sealed_answer(ctx: &mut ServerCtx, plaintext: &[u8]) -> Vec<u8> {
    let iov = ctx
        .wrap_iov(true, BytesMut::from(plaintext))
        .expect("acceptor wrap");
    let (header, rest) = iov.into_inner();
    let (data, rest) = rest.into_inner();
    let (padding, trailer) = rest.into_inner();
    let (token_header, confounder) = header.split_at(TOKEN_HEADER_LEN);
    assert_eq!(token_header[..2], TOK_ID_WRAP, "an RFC 4121 wrap token");
    let flags = token_header[2];
    assert_eq!(
        flags & (FLAG_SENT_BY_ACCEPTOR | FLAG_SEALED),
        FLAG_SENT_BY_ACCEPTOR | FLAG_SEALED,
        "sealed and sent by the acceptor (flags {flags:#04x})"
    );
    assert_eq!(token_header[4..8], [0, 0, 0, 0], "EC 0, not yet rotated");
    assert_eq!(confounder.len(), CONFOUNDER_LEN, "AES confounder");
    assert_eq!(trailer.len(), AES_SHA1_TRAILER_LEN, "AES-SHA1 trailer");
    assert!(padding.is_empty(), "AES needs no padding");

    let rrc = u16::try_from(trailer.len()).unwrap();
    let mut security_header = Vec::with_capacity(header.len() + trailer.len());
    security_header.extend_from_slice(&token_header[..6]);
    security_header.extend_from_slice(&rrc.to_be_bytes());
    security_header.extend_from_slice(&token_header[8..]);
    security_header.extend_from_slice(&trailer);
    security_header.extend_from_slice(confounder);
    assert_eq!(security_header.len(), 60);

    let mut body = format!(
        "{BOUNDARY}\r\n\
         \tContent-Type: {SEALED_PROTOCOL}\r\n\
         \tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={}\r\n\
         {BOUNDARY}\r\n\
         \tContent-Type: application/octet-stream\r\n",
        data.len()
    )
    .into_bytes();
    body.extend_from_slice(&u32::try_from(security_header.len()).unwrap().to_le_bytes());
    body.extend_from_slice(&security_header);
    body.extend_from_slice(&data);
    body.extend_from_slice(format!("{BOUNDARY}--\r\n").as_bytes());
    body
}

/// The server side: accepts AP-REQs on real acceptor contexts and answers
/// Create requests, plain or sealed.
#[derive(Default)]
struct Acceptor {
    /// Sent instead of the context's own AP-REP, when set.
    foreign_ap_rep: Option<Vec<u8>>,
    /// The context of the last AP-REQ accepted.
    ctx: Mutex<Option<ServerCtx>>,
    /// The SOAP requests received (unsealed when they were sealed).
    soap: Mutex<Vec<String>>,
    /// The authenticated client principal names reported by the acceptor.
    clients: Mutex<Vec<String>>,
    /// What the acceptor could not handle; every test checks it is empty.
    problems: Mutex<Vec<String>>,
}

impl Acceptor {
    fn answer(&self, request: &Request) -> Result<ResponseTemplate, String> {
        if let Some(ap_req) = negotiate_token(request)? {
            let (mut ctx, own_ap_rep) = accept(&ap_req)?;
            if let Ok(client_name) = ctx.client() {
                self.clients.lock().unwrap().push(client_name);
            }
            let ap_rep = self.foreign_ap_rep.clone().unwrap_or(own_ap_rep);
            *self.ctx.lock().unwrap() = Some(ctx);
            let www_authenticate = format!("Negotiate {}", B64.encode(ap_rep));
            let answer = ResponseTemplate::new(200)
                .insert_header("WWW-Authenticate", www_authenticate.as_str());
            if request.body.is_empty() {
                // `establish`: the AP-REQ alone; the AP-REP completes it.
                return Ok(answer);
            }
            // Unsealed: the AP-REQ authenticates the body it comes with.
            let soap = String::from_utf8(request.body.clone())
                .map_err(|_| "unsealed request is not UTF-8")?;
            let reply = shell_created(&soap)?;
            self.soap.lock().unwrap().push(soap);
            return Ok(answer.set_body_raw(reply, "application/soap+xml;charset=UTF-8"));
        }
        let mut guard = self.ctx.lock().unwrap();
        let ctx = guard
            .as_mut()
            .ok_or("request without AP-REQ before any context")?;
        let (token, length) = sealed_request(&request.body)?;
        let plaintext = ctx
            .unwrap(token)
            .map_err(|e| format!("unwrap of the sealed request: {e}"))?;
        if plaintext.len() != length {
            return Err(format!(
                "sealed request announces {length} bytes, unwraps to {}",
                plaintext.len()
            ));
        }
        let soap =
            String::from_utf8(plaintext.to_vec()).map_err(|_| "sealed request is not UTF-8")?;
        let reply = shell_created(&soap)?;
        let sealed = windows_sealed_answer(ctx, reply.as_bytes());
        self.soap.lock().unwrap().push(soap);
        Ok(ResponseTemplate::new(200).set_body_raw(sealed, SEALED_CONTENT_TYPE))
    }

    fn soap(&self) -> Vec<String> {
        self.soap.lock().unwrap().clone()
    }

    fn clients(&self) -> Vec<String> {
        self.clients.lock().unwrap().clone()
    }

    fn assert_no_problem(&self) {
        let problems = self.problems.lock().unwrap();
        assert!(problems.is_empty(), "acceptor: {problems:?}");
    }
}

/// [`Acceptor`] shared between the mock server and the test.
struct Shared(Arc<Acceptor>);

impl Respond for Shared {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        self.0.answer(request).unwrap_or_else(|problem| {
            self.0.problems.lock().unwrap().push(problem.clone());
            ResponseTemplate::new(400).set_body_string(problem)
        })
    }
}

async fn serve(foreign_ap_rep: Option<Vec<u8>>) -> (MockServer, Arc<Acceptor>) {
    let acceptor = Arc::new(Acceptor {
        foreign_ap_rep,
        ..Acceptor::default()
    });
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(Shared(Arc::clone(&acceptor)))
        .mount(&server)
        .await;
    (server, acceptor)
}

fn client(server: &MockServer, encryption: EncryptionMode) -> WinrmClient {
    let config = WinrmConfig {
        port: Some(server.address().port()),
        use_tls: false,
        auth_method: AuthMethod::Kerberos,
        encryption,
        connect_timeout_secs: 10,
        operation_timeout_secs: 10,
        max_retries: 0,
        ..Default::default()
    };
    WinrmClient::new(config, WinrmCredentials::new("user", "", "WINRM.TEST")).expect("client")
}

/// Unsealed over HTTP: the Create goes with the AP-REQ, and the answer's
/// AP-REP, made by a real acceptor for this very context, completes it.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_unsealed_completes_with_a_real_ap_rep() {
    let (server, acceptor) = serve(None).await;
    let shell = client(&server, EncryptionMode::Never)
        .create_shell("127.0.0.1")
        .await;
    acceptor.assert_no_problem();
    assert_eq!(shell.expect("create_shell"), "S1");
    assert_eq!(acceptor.soap().len(), 1);
}

/// A genuine AP-REP of another context (same service, same ticket, another
/// authenticator) does not complete the client's context, on either path.
/// Sealed, no SOAP body reaches the server; unsealed, the body went with the
/// AP-REQ, but the answer is not accepted.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_establish_refuses_an_ap_rep_from_another_context() {
    let foreign = ap_rep_of_another_context();
    for encryption in [EncryptionMode::Auto, EncryptionMode::Never] {
        let (server, acceptor) = serve(Some(foreign.clone())).await;
        let result = client(&server, encryption.clone())
            .create_shell("127.0.0.1")
            .await;
        acceptor.assert_no_problem();
        match result {
            Err(WinrmError::Authentication(m)) => assert!(
                m.contains("Kerberos mutual authentication failed"),
                "{encryption:?}: {m}"
            ),
            other => {
                panic!("{encryption:?}: an AP-REP of another context must be refused: {other:?}")
            }
        }
        if encryption == EncryptionMode::Auto {
            let requests = server.received_requests().await.expect("recording");
            assert_eq!(requests.len(), 1, "sealed: the AP-REQ only");
            assert!(
                requests[0].body.is_empty(),
                "sealed: no body before the AP-REP"
            );
            assert!(acceptor.soap().is_empty());
        }
    }
}

/// Sealed over HTTP: the acceptor unwraps the client's sealed Create and
/// answers with its own wrap token in the Windows layout, which the client
/// unseals. No SOAP crosses in plaintext.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_sealed_roundtrip_unseals_an_acceptor_wrap() {
    let (server, acceptor) = serve(None).await;
    let shell = client(&server, EncryptionMode::Auto)
        .create_shell("127.0.0.1")
        .await;
    acceptor.assert_no_problem();
    assert_eq!(shell.expect("create_shell"), "S1");

    let soap = acceptor.soap();
    assert_eq!(soap.len(), 1);
    assert!(soap[0].contains("transfer/Create"), "{}", soap[0]);
    let requests = server.received_requests().await.expect("recording");
    assert_eq!(requests.len(), 2, "the AP-REQ, then the sealed Create");
    assert!(requests[0].headers.contains_key("authorization"));
    assert!(requests[0].body.is_empty());
    assert!(!requests[1].headers.contains_key("authorization"));
    let content_type = requests[1]
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("multipart/encrypted"),
        "{content_type}"
    );
    assert!(
        !requests[1]
            .body
            .windows(b"transfer/Create".len())
            .any(|w| w == b"transfer/Create"),
        "the Create crossed in plaintext"
    );
}

/// `AuthMethod::Negotiate` selects Kerberos when a valid service ticket exists
/// for the target (verified by passing empty NTLM credentials that could never
/// authenticate via NTLM), for both sealed (`Auto`) and unsealed (`Never`).
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_negotiate_selects_kerberos_when_ticket_present() {
    for encryption in [EncryptionMode::Auto, EncryptionMode::Never] {
        let (server, acceptor) = serve(None).await;
        let config = WinrmConfig {
            port: Some(server.address().port()),
            use_tls: false,
            auth_method: AuthMethod::Negotiate,
            encryption: encryption.clone(),
            connect_timeout_secs: 10,
            operation_timeout_secs: 10,
            max_retries: 0,
            ..Default::default()
        };
        let cli = WinrmClient::new(config, WinrmCredentials::new("", "", "")).expect("client");
        let shell = cli.create_shell("127.0.0.1").await;
        acceptor.assert_no_problem();
        assert_eq!(shell.expect("create_shell"), "S1", "{encryption:?}");
        assert_eq!(acceptor.soap().len(), 1, "{encryption:?}");
    }
}

/// Once `AuthMethod::Negotiate` acquires a Kerberos ticket and sends the
/// AP-REQ, a bad server AP-REP fails closed rather than silently downgrading
/// to NTLMv2.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_negotiate_refuses_downgrade_on_bad_ap_rep() {
    let foreign = ap_rep_of_another_context();
    for encryption in [EncryptionMode::Auto, EncryptionMode::Never] {
        let (server, acceptor) = serve(Some(foreign.clone())).await;
        let config = WinrmConfig {
            port: Some(server.address().port()),
            use_tls: false,
            auth_method: AuthMethod::Negotiate,
            encryption: encryption.clone(),
            connect_timeout_secs: 10,
            operation_timeout_secs: 10,
            max_retries: 0,
            ..Default::default()
        };
        let cli = WinrmClient::new(config, WinrmCredentials::new("user", "pass", "WINRM"))
            .expect("client");
        let err = cli.create_shell("127.0.0.1").await.unwrap_err();
        acceptor.assert_no_problem();
        assert!(
            matches!(&err, WinrmError::Authentication(m) if m.contains("Kerberos mutual authentication failed")),
            "{encryption:?}: expected Kerberos mutual auth error (no NTLM downgrade), got {err:?}"
        );
    }
}

/// Selecting the client principal explicitly via `kerberos_principal` succeeds
/// against the real KDC and authenticates as that principal.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_kerberos_principal_selects_explicit_principal() {
    let (server, acceptor) = serve(None).await;
    let config = WinrmConfig {
        port: Some(server.address().port()),
        use_tls: false,
        auth_method: AuthMethod::Kerberos,
        encryption: EncryptionMode::Auto,
        connect_timeout_secs: 10,
        operation_timeout_secs: 10,
        max_retries: 0,
        ..Default::default()
    };
    let cli = WinrmClientBuilder::new(config)
        .kerberos_principal("user@WINRM.TEST")
        .credentials(WinrmCredentials::new("", "", ""))
        .build()
        .expect("client");
    let shell = cli.create_shell("127.0.0.1").await.expect("create_shell");
    acceptor.assert_no_problem();
    assert_eq!(shell, "S1");
    assert_eq!(acceptor.clients(), vec!["user@WINRM.TEST"]);
}

/// `kerberos_password_auth(true)` acquires a TGT directly from the KDC for
/// `pwuser@WINRM.TEST` (which is NOT in `KRB5CCNAME`) via RFC 5588
/// `gss_acquire_cred_with_password`, bypassing the default ccache's
/// `user@WINRM.TEST`.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_kerberos_password_auth_without_kinit() {
    let principal = std::env::var("KDC_PW_PRINCIPAL")
        .expect("KDC_PW_PRINCIPAL must be exported by scripts/ci-kdc.sh");
    let secret = std::env::var("KDC_PW_SECRET")
        .expect("KDC_PW_SECRET must be exported by scripts/ci-kdc.sh");

    for encryption in [EncryptionMode::Auto, EncryptionMode::Never] {
        let (server, acceptor) = serve(None).await;
        let config = WinrmConfig {
            port: Some(server.address().port()),
            use_tls: false,
            auth_method: AuthMethod::Kerberos,
            encryption: encryption.clone(),
            connect_timeout_secs: 10,
            operation_timeout_secs: 10,
            max_retries: 0,
            ..Default::default()
        };
        let cli = WinrmClientBuilder::new(config)
            .kerberos_password_auth(true)
            .credentials(WinrmCredentials::new("pwuser", &secret, "WINRM.TEST"))
            .build()
            .expect("client");
        let shell = cli.create_shell("127.0.0.1").await.expect("create_shell");
        acceptor.assert_no_problem();
        assert_eq!(shell, "S1", "{encryption:?}");
        assert_eq!(
            acceptor.clients(),
            vec![principal.clone()],
            "{encryption:?}"
        );
    }
}

/// Wrong password with `kerberos_password_auth(true)` fails locally at the KDC
/// without touching the wire and without silently falling back to the default
/// `KRB5CCNAME` ticket (`user@WINRM.TEST`).
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_kerberos_password_auth_wrong_password_fails() {
    let (server, acceptor) = serve(None).await;
    let config = WinrmConfig {
        port: Some(server.address().port()),
        use_tls: false,
        auth_method: AuthMethod::Kerberos,
        encryption: EncryptionMode::Auto,
        connect_timeout_secs: 10,
        operation_timeout_secs: 10,
        max_retries: 0,
        ..Default::default()
    };
    let cli = WinrmClientBuilder::new(config)
        .kerberos_password_auth(true)
        .credentials(WinrmCredentials::new(
            "pwuser",
            "definitely-wrong-password",
            "WINRM.TEST",
        ))
        .build()
        .expect("client");
    let err = cli.create_shell("127.0.0.1").await.unwrap_err();
    acceptor.assert_no_problem();
    assert!(
        matches!(err, WinrmError::Authentication(_)),
        "expected Authentication error on wrong Kerberos password, got {err:?}"
    );
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "wrong Kerberos password must fail at the KDC before contacting the server"
    );
}

/// `AuthMethod::Negotiate` with `kerberos_password_auth(true)` authenticates as
/// `pwuser@WINRM.TEST` over Kerberos without `kinit`, and respects an explicit
/// `kerberos_principal` overriding `WinrmCredentials::username`.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_negotiate_with_password_auth_selects_kerberos() {
    let principal = std::env::var("KDC_PW_PRINCIPAL")
        .expect("KDC_PW_PRINCIPAL must be exported by scripts/ci-kdc.sh");
    let secret = std::env::var("KDC_PW_SECRET")
        .expect("KDC_PW_SECRET must be exported by scripts/ci-kdc.sh");

    let (server, acceptor) = serve(None).await;
    let config = WinrmConfig {
        port: Some(server.address().port()),
        use_tls: false,
        auth_method: AuthMethod::Negotiate,
        encryption: EncryptionMode::Auto,
        connect_timeout_secs: 10,
        operation_timeout_secs: 10,
        max_retries: 0,
        ..Default::default()
    };
    let cli = WinrmClientBuilder::new(config)
        .kerberos_principal(&principal)
        .kerberos_password_auth(true)
        .credentials(WinrmCredentials::new("ignored-user", &secret, ""))
        .build()
        .expect("client");
    let shell = cli.create_shell("127.0.0.1").await.expect("create_shell");
    acceptor.assert_no_problem();
    assert_eq!(shell, "S1");
    assert_eq!(acceptor.clients(), vec![principal]);
}

/// Wrong password under `AuthMethod::Negotiate` with
/// `kerberos_password_auth(true)` fails closed at the KDC before anything
/// touches the wire — never silently falling back to NTLMv2.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_negotiate_password_auth_wrong_password_fails_closed_before_wire() {
    for encryption in [EncryptionMode::Auto, EncryptionMode::Never] {
        let (server, acceptor) = serve(None).await;
        let config = WinrmConfig {
            port: Some(server.address().port()),
            use_tls: false,
            auth_method: AuthMethod::Negotiate,
            encryption: encryption.clone(),
            connect_timeout_secs: 10,
            operation_timeout_secs: 10,
            max_retries: 0,
            ..Default::default()
        };
        let cli = WinrmClientBuilder::new(config)
            .kerberos_password_auth(true)
            .credentials(WinrmCredentials::new(
                "pwuser",
                "definitely-wrong-password",
                "WINRM.TEST",
            ))
            .build()
            .expect("client");
        let err = cli.create_shell("127.0.0.1").await.unwrap_err();
        acceptor.assert_no_problem();
        assert!(
            matches!(err, WinrmError::Authentication(_)),
            "{encryption:?}: expected Authentication fail-closed, got {err:?}"
        );
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "{encryption:?}: wrong password must not fall back to NTLMv2 on the wire"
        );
    }
}

/// Server error responses on `establish` (401, 500, bad base64 in
/// `WWW-Authenticate`) and unsealed `send_authenticated` (401, empty HTTP 500)
/// map to the documented `WinrmError` variants.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_error_responses_on_establish_and_unsealed() {
    // 1. establish receiving HTTP 401 -> AuthRejected.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let err = client(&server, EncryptionMode::Auto)
        .create_shell("127.0.0.1")
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::AuthRejected(_)), "{err:?}");

    // 2. establish receiving HTTP 503 -> HttpStatus.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
        .mount(&server)
        .await;
    let err = client(&server, EncryptionMode::Auto)
        .create_shell("127.0.0.1")
        .await
        .unwrap_err();
    assert!(
        matches!(err, WinrmError::HttpStatus { status: 503, .. }),
        "{err:?}"
    );

    // 3. establish receiving invalid base64 in Negotiate -> Protocol.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).insert_header("WWW-Authenticate", "Negotiate !!!"))
        .mount(&server)
        .await;
    let err = client(&server, EncryptionMode::Auto)
        .create_shell("127.0.0.1")
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::Protocol(_)), "{err:?}");

    // 4. unsealed receiving HTTP 401 -> AuthRejected.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let err = client(&server, EncryptionMode::Never)
        .create_shell("127.0.0.1")
        .await
        .unwrap_err();
    assert!(matches!(err, WinrmError::AuthRejected(_)), "{err:?}");

    // 5. unsealed over HTTP receiving empty HTTP 500 -> AllowUnencrypted hint.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let err = client(&server, EncryptionMode::Never)
        .create_shell("127.0.0.1")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, WinrmError::HttpStatus { status: 500, message, .. } if message.contains("AllowUnencrypted")),
        "{err:?}"
    );
}

/// Pooled sealed Kerberos connection reuse across multiple requests, plus
/// clean reopen when the server announces `Connection: close` on `establish`.
#[tokio::test]
#[ignore = "needs the KDC of scripts/ci-kdc.sh"]
async fn kdc_sealed_reuses_connection_and_handles_connection_close() {
    struct CloseOnce {
        inner: Acceptor,
        closed_first: std::sync::atomic::AtomicBool,
    }
    impl Respond for CloseOnce {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            match self.inner.answer(request) {
                Ok(resp) => {
                    if request.body.is_empty()
                        && !self
                            .closed_first
                            .swap(true, std::sync::atomic::Ordering::AcqRel)
                    {
                        resp.insert_header("Connection", "close")
                    } else {
                        resp
                    }
                }
                Err(problem) => {
                    self.inner.problems.lock().unwrap().push(problem.clone());
                    ResponseTemplate::new(400).set_body_string(problem)
                }
            }
        }
    }
    struct ShareClose(Arc<CloseOnce>);
    impl Respond for ShareClose {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            self.0.respond(request)
        }
    }

    // 1. Pooled reuse across two sequential requests.
    let (server, acceptor) = serve(None).await;
    let cli = client(&server, EncryptionMode::Auto);
    assert_eq!(cli.create_shell("127.0.0.1").await.unwrap(), "S1");
    assert_eq!(cli.create_shell("127.0.0.1").await.unwrap(), "S1");
    acceptor.assert_no_problem();
    assert_eq!(acceptor.soap().len(), 2);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        3,
        "1 establish AP-REQ + 2 sealed Creates on the reused connection"
    );

    // 2. Server returns `Connection: close` on the first establish response:
    //    client reopens once and succeeds on the second connection.
    let close_once = Arc::new(CloseOnce {
        inner: Acceptor::default(),
        closed_first: std::sync::atomic::AtomicBool::new(false),
    });
    let server2 = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ShareClose(Arc::clone(&close_once)))
        .mount(&server2)
        .await;
    let cli2 = client(&server2, EncryptionMode::Auto);
    assert_eq!(cli2.create_shell("127.0.0.1").await.unwrap(), "S1");
    close_once.inner.assert_no_problem();
    assert_eq!(close_once.inner.soap().len(), 1);
}

#[cfg(feature = "credssp")]
mod kdc_tls_and_credssp {
    use super::*;
    use std::collections::VecDeque;
    use std::io::{Read, Write};

    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{Ssl, SslAcceptor, SslMethod, SslStream, SslVersion};
    use openssl::x509::X509Builder;
    use openssl::x509::extension::SubjectAlternativeName;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    struct EphemeralCert {
        der: Vec<u8>,
        pkcs8_der: Vec<u8>,
        pin_hex: String,
        cbt: Vec<u8>,
        openssl_cert: openssl::x509::X509,
        openssl_key: PKey<openssl::pkey::Private>,
    }

    fn make_self_signed_cert() -> EphemeralCert {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "127.0.0.1").unwrap();
        let name = name.build();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(7).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();
        let san = SubjectAlternativeName::new()
            .ip("127.0.0.1")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let der = cert.to_der().unwrap();
        let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
        let hash = Sha256::digest(&der);
        let mut pin_hex = String::with_capacity(64);
        for b in &hash {
            use std::fmt::Write as _;
            let _ = write!(pin_hex, "{b:02x}");
        }
        let mut cbt = b"tls-server-end-point:".to_vec();
        cbt.extend_from_slice(&hash);
        EphemeralCert {
            der,
            pkcs8_der,
            pin_hex,
            cbt,
            openssl_cert: cert,
            openssl_key: pkey,
        }
    }

    fn rustls_acceptor(cert: &EphemeralCert) -> TlsAcceptor {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.pkcs8_der.clone())),
            )
            .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    }

    async fn read_http_req<S: AsyncReadExt + Unpin>(
        stream: &mut S,
    ) -> Option<(Vec<(String, String)>, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end - 4]);
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim().to_string();
                if k_low == "content-length" {
                    content_len = v_trim.parse().unwrap_or(0);
                }
                headers.push((k_low, v_trim));
            }
        }
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some((headers, body))
    }

    /// Kerberos and Negotiate over HTTPS with certificate pinning and RFC 5929
    /// `tls-server-end-point` channel bindings verified by a real MIT KDC
    /// acceptor context.
    #[tokio::test]
    #[ignore = "needs the KDC of scripts/ci-kdc.sh"]
    async fn kdc_kerberos_and_negotiate_over_https_with_cbt() {
        let cert = Arc::new(make_self_signed_cert());
        let tls_acceptor = rustls_acceptor(&cert);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_cbt = cert.cbt.clone();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = tls_acceptor.clone();
                let cbt = expected_cbt.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut authed = false;
                    while let Some((headers, body)) = read_http_req(&mut tls).await {
                        let auth = headers
                            .iter()
                            .find(|(k, _)| k == "authorization")
                            .map(|(_, v)| v.as_str());
                        if let Some(val) = auth {
                            let b64 = val.strip_prefix("Negotiate ").unwrap();
                            let ap_req = B64.decode(b64.trim()).unwrap();
                            // Enforce exact `tls-server-end-point` channel binding!
                            let pending =
                                ServerCtx::new(AcceptFlags::empty(), Some(SPN), Some(&cbt))
                                    .unwrap();
                            let Step::Finished((_ctx, Some(ap_rep))) =
                                pending.step(&ap_req).unwrap()
                            else {
                                panic!("expected single-step CBT Kerberos establish");
                            };
                            authed = true;
                            let www = format!("Negotiate {}", B64.encode(&*ap_rep));
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nWWW-Authenticate: {www}\r\nContent-Length: 0\r\n\r\n"
                            );
                            tls.write_all(resp.as_bytes()).await.unwrap();
                        } else if !authed {
                            // Unauthenticated probe for server certificate (Windows closes).
                            let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                            let _ = tls.write_all(resp.as_bytes()).await;
                            break;
                        } else {
                            let soap = String::from_utf8(body).unwrap();
                            let reply = shell_created(&soap).unwrap();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\n\r\n{}",
                                reply.len(),
                                reply
                            );
                            tls.write_all(resp.as_bytes()).await.unwrap();
                        }
                    }
                });
            }
        });

        for method in [AuthMethod::Kerberos, AuthMethod::Negotiate] {
            let config = WinrmConfig {
                port: Some(port),
                use_tls: true,
                auth_method: method.clone(),
                encryption: EncryptionMode::Auto,
                connect_timeout_secs: 10,
                operation_timeout_secs: 10,
                ..WinrmConfig::https()
            };
            let cli = WinrmClientBuilder::new(config)
                .pin_server_certificate_sha256(&cert.pin_hex)
                .credentials(WinrmCredentials::new("", "", ""))
                .build()
                .unwrap();
            let s1 = cli
                .create_shell("127.0.0.1")
                .await
                .expect("first HTTPS shell");
            let s2 = cli
                .create_shell("127.0.0.1")
                .await
                .expect("reused HTTPS shell");
            assert_eq!(s1, "S1", "{method:?}");
            assert_eq!(s2, "S1", "{method:?}");
        }

        // Also exercise Negotiate + kerberos_password_auth over HTTPS (reusing
        // the pre-flight password-acquired credential for the CBT-bound AP-REQ).
        let pw_secret = std::env::var("KDC_PW_SECRET")
            .expect("KDC_PW_SECRET must be exported by scripts/ci-kdc.sh");
        let pw_config = WinrmConfig {
            port: Some(port),
            use_tls: true,
            auth_method: AuthMethod::Negotiate,
            encryption: EncryptionMode::Auto,
            connect_timeout_secs: 10,
            operation_timeout_secs: 10,
            ..WinrmConfig::https()
        };
        let pw_cli = WinrmClientBuilder::new(pw_config)
            .pin_server_certificate_sha256(&cert.pin_hex)
            .kerberos_password_auth(true)
            .credentials(WinrmCredentials::new("pwuser", &pw_secret, "WINRM.TEST"))
            .build()
            .unwrap();
        let s_pw = pw_cli
            .create_shell("127.0.0.1")
            .await
            .expect("Negotiate password_auth HTTPS shell");
        assert_eq!(s_pw, "S1");

        server_task.abort();
    }

    // Minimal DER helpers for the in-process Kerberos-in-CredSSP test acceptor.
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![u8::try_from(len).unwrap()]
        } else if len < 0x100 {
            vec![0x81, u8::try_from(len).unwrap()]
        } else {
            vec![
                0x82,
                u8::try_from(len >> 8).unwrap(),
                u8::try_from(len & 0xff).unwrap(),
            ]
        }
    }
    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&der_len(val.len()));
        out.extend_from_slice(val);
        out
    }
    fn parse_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = input[0];
        let (len, rest) = if input[1] & 0x80 == 0 {
            (usize::from(input[1]), &input[2..])
        } else {
            let n = usize::from(input[1] & 0x7f);
            let mut l = 0usize;
            for &b in &input[2..2 + n] {
                l = (l << 8) | usize::from(b);
            }
            (l, &input[2 + n..])
        };
        (tag, &rest[..len], &rest[len..])
    }
    fn find_ctx(seq: &[u8], ctx_tag: u8) -> Option<&[u8]> {
        let mut p = seq;
        while !p.is_empty() {
            let (tag, val, rest) = parse_tlv(p);
            if tag == ctx_tag {
                return Some(val);
            }
            p = rest;
        }
        None
    }

    struct MemBio {
        incoming: VecDeque<u8>,
        outgoing: Vec<u8>,
    }
    impl Read for MemBio {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.incoming.is_empty() {
                return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "empty"));
            }
            let n = buf.len().min(self.incoming.len());
            for (slot, byte) in buf.iter_mut().zip(self.incoming.drain(..n)) {
                *slot = byte;
            }
            Ok(n)
        }
    }
    impl Write for MemBio {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.outgoing.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// End-to-end Kerberos-inside-CredSSP handshake against an in-process
    /// MS-CSSP acceptor backed by the real MIT KDC: exercises inner OpenSSL
    /// TLS 1.2, SPNEGO `NegTokenInit([KRB5_OID], AP-REQ)`, `AP-REP` mutual
    /// auth, `wrap_raw`/`unwrap_raw` on `pubKeyAuth`, and `TSCredentials`
    /// delegation.
    #[tokio::test]
    #[ignore = "needs the KDC of scripts/ci-kdc.sh"]
    async fn kdc_credssp_kerberos_roundtrip() {
        let cert = Arc::new(make_self_signed_cert());
        let tls_acceptor = rustls_acceptor(&cert);
        let spk = {
            use x509_cert::der::Decode as _;
            let parsed = x509_cert::Certificate::from_der(&cert.der).unwrap();
            parsed
                .tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .raw_bytes()
                .to_vec()
        };
        let mut inner_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        inner_builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        inner_builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        inner_builder.set_certificate(&cert.openssl_cert).unwrap();
        inner_builder.set_private_key(&cert.openssl_key).unwrap();
        let inner_ctx = Arc::new(inner_builder.build().into_context());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let spk_srv = spk.clone();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut outer = tls_acceptor.accept(tcp).await.unwrap();
            let mut ssl = Ssl::new(&inner_ctx).unwrap();
            ssl.set_accept_state();
            let mut inner = SslStream::new(
                ssl,
                MemBio {
                    incoming: VecDeque::new(),
                    outgoing: Vec::new(),
                },
            )
            .unwrap();

            let credssp_tok = |headers: &[(String, String)]| -> Vec<u8> {
                let v = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.as_str())
                    .unwrap();
                B64.decode(v.strip_prefix("CredSSP ").unwrap().trim())
                    .unwrap()
            };
            let send_401 = |tok: &[u8]| -> Vec<u8> {
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: CredSSP {}\r\nContent-Length: 0\r\n\r\n",
                    B64.encode(tok)
                )
                .into_bytes()
            };

            // 1. Inner TLS 1.2 handshake rounds.
            loop {
                let (headers, _) = read_http_req(&mut outer).await.unwrap();
                let incoming = credssp_tok(&headers);
                inner.get_mut().incoming.extend(&incoming);
                let done = match inner.do_handshake() {
                    Ok(()) => true,
                    Err(e)
                        if e.code() == openssl::ssl::ErrorCode::WANT_READ
                            || e.code() == openssl::ssl::ErrorCode::WANT_WRITE =>
                    {
                        false
                    }
                    Err(e) => panic!("inner TLS handshake error: {e}"),
                };
                let out = std::mem::take(&mut inner.get_mut().outgoing);
                outer.write_all(&send_401(&out)).await.unwrap();
                if done {
                    break;
                }
            }

            let read_ts_req = |inner: &mut SslStream<MemBio>, enc: &[u8]| -> Vec<u8> {
                inner.get_mut().incoming.extend(enc);
                let mut plain = vec![0u8; 65536];
                let n = inner.ssl_read(&mut plain).unwrap();
                plain.truncate(n);
                plain
            };
            let write_ts_req = |inner: &mut SslStream<MemBio>, plain: &[u8]| -> Vec<u8> {
                inner.ssl_write(plain).unwrap();
                std::mem::take(&mut inner.get_mut().outgoing)
            };

            // 2. Round 3: Kerberos SPNEGO NegTokenInit -> AP-REP NegTokenResp.
            let (headers, _) = read_http_req(&mut outer).await.unwrap();
            let ts3 = read_ts_req(&mut inner, &credssp_tok(&headers));
            let (_, ts3_seq, _) = parse_tlv(&ts3);
            let nego_data = find_ctx(ts3_seq, 0xA1).unwrap();
            let (_, seq_of, _) = parse_tlv(nego_data);
            let (_, nego_item, _) = parse_tlv(seq_of);
            let (_, tok_ctx, _) = parse_tlv(nego_item);
            let (_, spnego_init, _) = parse_tlv(tok_ctx);
            // Application 0 [SPNEGO OID, [0] NegTokenInit]
            let (_, app0, _) = parse_tlv(spnego_init);
            let (_, _spnego_oid, rest) = parse_tlv(app0);
            let (_, ctx0_init, _) = parse_tlv(rest);
            let (_, init_seq, _) = parse_tlv(ctx0_init);
            let mech_tok_ctx = find_ctx(init_seq, 0xA2).unwrap();
            let (_, ap_req, _) = parse_tlv(mech_tok_ctx);
            let (mut krb_ctx, ap_rep) = accept(ap_req).unwrap();

            let krb5_oid: &[u8] = &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
            ];
            let mut resp_fields = Vec::new();
            resp_fields.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x0A, &[0x00]))); // accept-completed
            resp_fields.extend_from_slice(&der_tlv(0xA1, krb5_oid));
            resp_fields.extend_from_slice(&der_tlv(0xA2, &der_tlv(0x04, &ap_rep)));
            let spnego_resp = der_tlv(0xA1, &der_tlv(0x30, &resp_fields));
            let nego_item_out = der_tlv(0x30, &der_tlv(0xA0, &der_tlv(0x04, &spnego_resp)));
            let mut ts_out_fields = Vec::new();
            ts_out_fields.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[6])));
            ts_out_fields.extend_from_slice(&der_tlv(0xA1, &der_tlv(0x30, &nego_item_out)));
            let ts_out = der_tlv(0x30, &ts_out_fields);
            let enc = write_ts_req(&mut inner, &ts_out);
            outer.write_all(&send_401(&enc)).await.unwrap();

            // 3. Round 4: Kerberos pubKeyAuth + clientNonce -> server pubKeyAuth.
            let (headers, _) = read_http_req(&mut outer).await.unwrap();
            let ts4 = read_ts_req(&mut inner, &credssp_tok(&headers));
            let (_, ts4_seq, _) = parse_tlv(&ts4);
            let (_, pub_key_auth_enc, _) = parse_tlv(find_ctx(ts4_seq, 0xA3).unwrap());
            let (_, client_nonce, _) = parse_tlv(find_ctx(ts4_seq, 0xA5).unwrap());
            let client_hash = krb_ctx.unwrap(pub_key_auth_enc).unwrap();
            let mut expected_client = Sha256::new();
            expected_client.update(b"CredSSP Client-To-Server Binding Hash\0");
            expected_client.update(client_nonce);
            expected_client.update(&spk_srv);
            assert_eq!(&*client_hash, expected_client.finalize().as_slice());

            let mut server_hash = Sha256::new();
            server_hash.update(b"CredSSP Server-To-Client Binding Hash\0");
            server_hash.update(client_nonce);
            server_hash.update(&spk_srv);
            let wrapped_server = krb_ctx.wrap(true, &server_hash.finalize()).unwrap();
            let mut ts4_out = Vec::new();
            ts4_out.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[6])));
            ts4_out.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x04, &wrapped_server)));
            let enc4 = write_ts_req(&mut inner, &der_tlv(0x30, &ts4_out));
            outer.write_all(&send_401(&enc4)).await.unwrap();

            // 4. Round 5: Kerberos-sealed TSCredentials + SOAP Create -> 200 OK.
            let (headers, body) = read_http_req(&mut outer).await.unwrap();
            let ts5 = read_ts_req(&mut inner, &credssp_tok(&headers));
            let (_, ts5_seq, _) = parse_tlv(&ts5);
            let (_, auth_info_enc, _) = parse_tlv(find_ctx(ts5_seq, 0xA2).unwrap());
            let creds_der = krb_ctx.unwrap(auth_info_enc).unwrap();
            assert!(!creds_der.is_empty());
            let soap = String::from_utf8(body).unwrap();
            let reply = shell_created(&soap).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\n\r\n{}",
                reply.len(),
                reply
            );
            outer.write_all(resp.as_bytes()).await.unwrap();
        });

        let config = WinrmConfig {
            port: Some(port),
            use_tls: true,
            auth_method: AuthMethod::CredSsp,
            connect_timeout_secs: 10,
            operation_timeout_secs: 10,
            ..WinrmConfig::https()
        };
        let cli = WinrmClientBuilder::new(config)
            .pin_server_certificate_sha256(&cert.pin_hex)
            .credentials(WinrmCredentials::new("user", "delegated-pw", "WINRM.TEST"))
            .build()
            .unwrap();
        let shell = cli
            .create_shell("127.0.0.1")
            .await
            .expect("Kerberos-in-CredSSP create_shell");
        assert_eq!(shell, "S1");
        server_task.await.unwrap();
    }
}
