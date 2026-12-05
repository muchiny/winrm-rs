//! Shared helpers, test doubles, and bench configuration for `integration_real`.

use std::time::{Duration, Instant};

use winrm_rs::{
    AuthMethod, EncryptionMode, WinrmClient, WinrmConfig, WinrmCredentials, WinrmError,
};

/// Bytes one direction of one forwarded connection carried.
pub(crate) type Recording = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;

pub(crate) fn test_client() -> Option<(WinrmClient, String)> {
    test_client_with(|_| {})
}

/// Same as [`test_client`], with a last-minute tweak applied to the config.
pub(crate) fn test_client_with(
    tweak: impl FnOnce(&mut WinrmConfig),
) -> Option<(WinrmClient, String)> {
    let (host, mut config, credentials) = test_settings()?;
    tweak(&mut config);
    let client = WinrmClient::new(config, credentials).ok()?;
    Some((client, host))
}

/// The bench host, with the config and the credentials of [`test_client`].
pub(crate) fn test_settings() -> Option<(String, WinrmConfig, WinrmCredentials)> {
    let host = std::env::var("WINRM_TEST_HOST").ok()?;
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").ok()?;
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);
    let config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        ..WinrmConfig::http()
    };
    Some((host, config, WinrmCredentials::new(user, pass, "")))
}

/// Number of open shells created with the given `IdleTimeOut`, as seen by
/// WS-Management.
///
/// A distinctive idle timeout marks the shells a test owns (the server reports
/// it back as `PT<n>.000S`), so shells opened or reaped concurrently by other
/// tests do not move the count. Call it with a client that does not carry the
/// marker, so the probe's own shell is not counted.
pub(crate) async fn open_shell_count_with_idle_timeout(
    client: &WinrmClient,
    host: &str,
    idle_secs: u64,
) -> usize {
    let script = format!(
        "@(Get-WSManInstance -ResourceURI shell -Enumerate -ErrorAction SilentlyContinue | \
         Where-Object {{ $_.IdleTimeOut -eq 'PT{idle_secs}.000S' }}).Count"
    );
    let out = client
        .run_powershell(host, &script)
        .await
        .expect("count open shells");
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("open_shell_count: cannot parse stdout {stdout:?}"))
}

/// Windows Server 2012 R2 reports OS version `6.3.x`.
///
/// Two capabilities this suite exercises do not exist on that release, and a
/// hard failure there would bury a real regression on a newer server under a
/// known platform limit. Probed over plain HTTP so it works before any HTTPS
/// listener has been set up.
pub(crate) async fn is_server_2012_r2() -> bool {
    let Some((client, host)) = test_client() else {
        return false;
    };
    let Ok(out) = client
        .run_powershell(&host, "[Environment]::OSVersion.Version.ToString()")
        .await
    else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .starts_with("6.3.")
}

// === NTLM authentication ===

pub(crate) fn test_client_ntlm() -> Option<(WinrmClient, String)> {
    let host = std::env::var("WINRM_TEST_HOST").ok()?;
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").ok()?;
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);

    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        port: Some(port),
        ..WinrmConfig::http()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).ok()?;
    Some((client, host))
}

/// Log sink of [`ntlm_through_a_forward_proxy`].
#[derive(Clone, Default)]
pub(crate) struct LogLines(pub(crate) std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl LogLines {
    pub(crate) fn text(&self) -> String {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl std::io::Write for LogLines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogLines {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Poll `observer` once a second, for at most 10 s, until no process matches
/// the WMI `CommandLine like` filter `pattern`; the last count is returned.
/// `run_powershell` encodes its own script, so it never matches itself.
pub(crate) async fn wait_until_no_process_matches(
    observer: &WinrmClient,
    host: &str,
    pattern: &str,
) -> String {
    let script = format!(
        "(Get-CimInstance Win32_Process -Filter \"CommandLine like '{pattern}'\" | Measure-Object).Count"
    );
    let mut last = String::new();
    for _ in 0..10 {
        let out = observer
            .run_powershell(host, &script)
            .await
            .expect("count processes");
        last = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if last == "0" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    last
}

/// `operation_timeout_secs` of the silent-command tests: 15 s leaves room for
/// shell creation on a busy bench, and [`SILENT_SCRIPT`] still outlasts one
/// full silent Receive window.
pub(crate) const SILENT_OP_SECS: u64 = 15;

/// Silent for 20 s, then one line of output.
pub(crate) const SILENT_SCRIPT: &str = "Start-Sleep 20; 'quiet-done'";

/// Run [`SILENT_SCRIPT`] with `client` (built with [`SILENT_OP_SECS`]) and
/// check that it completes: the server's `TimedOut` fault on the silent
/// Receive must be an empty poll, whatever the auth method that carried it.
///
/// Shell creation and the Execute request run under the same short window, so
/// on a busy bench one of them can fail with its own `TimedOut` fault after
/// about 15 s (seen with 24 concurrent CPU-bound sessions on the host), which
/// is not what is under test. A failed run is retried, up to `TRIES` runs in
/// all; a regression that lets the Receive fault through fails every run, and
/// the test then reports each run's error. What a successful run returns is
/// checked exactly.
pub(crate) async fn assert_silent_command_completes(client: &WinrmClient, host: &str) {
    const TRIES: usize = 3;
    let mut errors = Vec::new();
    let (out, elapsed) = loop {
        let start = Instant::now();
        match client.run_powershell(host, SILENT_SCRIPT).await {
            Ok(out) => break (out, start.elapsed()),
            Err(e) => {
                eprintln!(
                    "silent command failed (run {}/{TRIES}) after {:?}: {e}",
                    errors.len() + 1,
                    start.elapsed()
                );
                errors.push(format!("{e:?} after {:?}", start.elapsed()));
                assert!(
                    errors.len() < TRIES,
                    "a silent command must survive TimedOut polls, but {TRIES} runs failed:\n{}",
                    errors.join("\n")
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    eprintln!("silent command completed after {elapsed:?}");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("quiet-done"),
        "expected 'quiet-done' in stdout, got: {stdout:?}"
    );
    assert_eq!(out.exit_code, 0);
    assert!(
        elapsed > Duration::from_secs(18),
        "returned after {elapsed:?}, before the command could have finished"
    );
}

/// A request as a [`RecordingForwarder`] saw it on the wire.
pub(crate) struct RecordedRequest {
    /// It carried an `Authorization` header (an NTLM handshake leg).
    pub(crate) authorization: bool,
    /// Its `Content-Type` was `multipart/encrypted` (NTLM-sealed).
    pub(crate) sealed: bool,
    /// Its `Content-Length`.
    pub(crate) body_len: usize,
    /// It announced `Transfer-Encoding: chunked`: its body length is not
    /// known from the head, so the recorder stops parsing that connection
    /// and the plaintext checks refuse to conclude (see
    /// [`RecordingForwarder::plaintext_bodies`]).
    pub(crate) chunked: bool,
}

/// A TCP forwarder to the bench's HTTP port that keeps a copy of the bytes
/// each connection carries in each direction, so a test can read the
/// plaintext HTTP framing (request headers, status lines) around
/// NTLM-sealed bodies.
pub(crate) struct RecordingForwarder {
    pub(crate) addr: std::net::SocketAddr,
    /// (towards the server, back to the client), one pair per connection.
    pub(crate) connections: std::sync::Arc<std::sync::Mutex<Vec<(Recording, Recording)>>>,
}

impl RecordingForwarder {
    pub(crate) async fn start(upstream: String) -> Self {
        use std::sync::{Arc, Mutex};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind recording forwarder");
        let addr = listener.local_addr().expect("forwarder address");
        let connections = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                    continue;
                };
                let up: Recording = Arc::default();
                let down: Recording = Arc::default();
                if let Ok(mut all) = recorded.lock() {
                    all.push((Arc::clone(&up), Arc::clone(&down)));
                }
                let (client_rd, client_wr) = client.into_split();
                let (server_rd, server_wr) = server.into_split();
                tokio::spawn(Self::pump(client_rd, server_wr, up));
                tokio::spawn(Self::pump(server_rd, client_wr, down));
            }
        });
        Self { addr, connections }
    }

    /// Copy `rd` to `wr` until either side closes, recording what passes.
    pub(crate) async fn pump(
        mut rd: tokio::net::tcp::OwnedReadHalf,
        mut wr: tokio::net::tcp::OwnedWriteHalf,
        log: Recording,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let chunk = buf.get(..n).unwrap_or_default();
            if let Ok(mut log) = log.lock() {
                log.extend_from_slice(chunk);
            }
            if wr.write_all(chunk).await.is_err() {
                break;
            }
        }
    }

    /// Copies of each connection's bytes in one direction.
    pub(crate) fn streams(&self, to_server: bool) -> Vec<Vec<u8>> {
        self.connections.lock().map_or_else(
            |_| Vec::new(),
            |all| {
                all.iter()
                    .map(|(up, down)| {
                        let log = if to_server { up } else { down };
                        log.lock().map_or_default(|b| b.clone())
                    })
                    .collect()
            },
        )
    }

    /// TCP connections the client opened.
    pub(crate) fn connections(&self) -> usize {
        self.connections.lock().map_or(0, |all| all.len())
    }

    /// Every request, parsed from each connection's stream.
    pub(crate) fn requests(&self) -> Vec<RecordedRequest> {
        let mut requests = Vec::new();
        for stream in self.streams(true) {
            let mut at = 0;
            while let Some(end) = stream
                .get(at..)
                .and_then(|rest| rest.windows(4).position(|w| w == b"\r\n\r\n"))
            {
                let head = String::from_utf8_lossy(stream.get(at..at + end).unwrap_or_default())
                    .to_ascii_lowercase();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
                };
                let body_len = header("content-length:")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let chunked = header("transfer-encoding:").is_some_and(|v| v.contains("chunked"));
                requests.push(RecordedRequest {
                    authorization: header("authorization:").is_some(),
                    sealed: header("content-type:")
                        .is_some_and(|ct| ct.starts_with("multipart/encrypted")),
                    body_len,
                    chunked,
                });
                if chunked {
                    // The rest of this stream cannot be split into requests
                    // without decoding the chunks.
                    break;
                }
                at += end + 4 + body_len;
            }
        }
        requests
    }

    /// Requests that carried a body without sealing it.
    ///
    /// Panics if a request was sent with `Transfer-Encoding: chunked`: its
    /// body has no `Content-Length`, so counting it as empty would let a
    /// plaintext body through this check unseen.
    pub(crate) fn plaintext_bodies(&self) -> usize {
        let requests = self.requests();
        assert!(
            !requests.iter().any(|r| r.chunked),
            "a request body was sent chunked; the recorder cannot check it for plaintext"
        );
        requests
            .iter()
            .filter(|r| r.body_len > 0 && !r.sealed)
            .count()
    }

    /// Occurrences of `needle` (ASCII, case-insensitive) in the bytes sent
    /// towards the server.
    pub(crate) fn count_to_server(&self, needle: &str) -> usize {
        Self::count(&self.streams(true), needle)
    }

    /// Occurrences of `needle` (ASCII, case-insensitive) in the bytes sent
    /// back to the client.
    pub(crate) fn count_to_client(&self, needle: &str) -> usize {
        Self::count(&self.streams(false), needle)
    }

    /// Size of the largest HTTP answer body sent back to the client, from
    /// the `Content-Length` headers it carried.
    pub(crate) fn largest_answer_to_client(&self) -> usize {
        self.streams(false)
            .iter()
            .flat_map(|bytes| {
                String::from_utf8_lossy(bytes)
                    .to_ascii_lowercase()
                    .split("content-length:")
                    .skip(1)
                    .filter_map(|rest| rest.split("\r\n").next()?.trim().parse::<usize>().ok())
                    .collect::<Vec<_>>()
            })
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn count(streams: &[Vec<u8>], needle: &str) -> usize {
        let needle = needle.to_ascii_lowercase().into_bytes();
        streams
            .iter()
            .map(|bytes| {
                bytes
                    .to_ascii_lowercase()
                    .windows(needle.len())
                    .filter(|w| *w == needle.as_slice())
                    .count()
            })
            .sum()
    }
}

/// Host name the client uses to reach the bench through a
/// [`RecordingForwarder`] (it listens on loopback).
pub(crate) const SEALED_HOST: &str = "127.0.0.1";

/// NTLM client on plain HTTP with the default `EncryptionMode::Auto` (every
/// request after the handshake is NTLM-sealed), connected through a
/// [`RecordingForwarder`] so the test can check the traffic. Reach the bench
/// with [`SEALED_HOST`].
pub(crate) async fn sealed_ntlm_client(
    tweak: impl FnOnce(&mut WinrmConfig),
) -> (WinrmClient, RecordingForwarder) {
    // The default mode, which seals over plain HTTP.
    assert_eq!(WinrmConfig::default().encryption, EncryptionMode::Auto);
    let (_, host) = test_client().expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);
    let forwarder = RecordingForwarder::start(format!("{host}:{port}")).await;
    let (client, _) = test_client_with(|c| {
        c.auth_method = AuthMethod::Ntlm;
        c.encryption = EncryptionMode::Auto; // the base config is Basic (Never)
        c.port = Some(forwarder.addr.port());
        tweak(c);
    })
    .expect("set WINRM_TEST_HOST and WINRM_TEST_PASS");
    (client, forwarder)
}

/// Requests that went out NTLM-sealed, and `Authorization: Negotiate`
/// requests (two per NTLM handshake: Type 1 and Type 3), as seen by
/// `forwarder`. Also checks what holds for every sealed client: no request
/// body ever crossed unsealed (the handshake legs carry none), and each
/// connection ran exactly one handshake (one per sealed connection, no
/// re-authentication on a connection).
pub(crate) fn sealed_traffic(forwarder: &RecordingForwarder) -> (usize, usize) {
    let requests = forwarder.requests();
    let sealed = requests.iter().filter(|r| r.sealed).count();
    let negotiate = forwarder.count_to_server("Authorization: Negotiate");
    let connections = forwarder.connections();
    let handshake_bodies: usize = requests
        .iter()
        .filter(|r| r.authorization)
        .map(|r| r.body_len)
        .sum();
    eprintln!(
        "connections: {connections}, requests: {}, sealed: {sealed}, Negotiate: {negotiate}, \
         plaintext bodies: {}",
        requests.len(),
        forwarder.plaintext_bodies()
    );
    assert_eq!(
        forwarder.plaintext_bodies(),
        0,
        "a request body crossed unsealed"
    );
    assert_eq!(handshake_bodies, 0, "a handshake leg carried a body");
    assert_eq!(negotiate, 2 * connections, "one handshake per connection");
    (sealed, negotiate)
}

/// Two shells on one client, run concurrently (mirrors `concurrent_shells`),
/// then a latency probe: shell 1 waits in a long Receive on a 10 s silent
/// command while shell 2 runs a quick `echo`. Returns (time for the two
/// echoes, time for the quick echo during the long Receive).
pub(crate) async fn concurrent_shells_timings(
    client: &WinrmClient,
    host: &str,
) -> (Duration, Duration) {
    let shell1 = client.open_shell(host).await.expect("open shell 1");
    let shell2 = client.open_shell(host).await.expect("open shell 2");
    assert_ne!(shell1.shell_id(), shell2.shell_id());

    let start = Instant::now();
    let (out1, out2) = tokio::join!(
        shell1.run_command("cmd.exe", &["/c", "echo", "from-shell-1"]),
        shell2.run_command("cmd.exe", &["/c", "echo", "from-shell-2"]),
    );
    let both = start.elapsed();
    let (out1, out2) = (out1.expect("shell1 command"), out2.expect("shell2 command"));
    assert!(String::from_utf8_lossy(&out1.stdout).contains("from-shell-1"));
    assert!(String::from_utf8_lossy(&out2.stdout).contains("from-shell-2"));

    // `-Command` (not `-EncodedCommand`) prints nothing before it ends, so
    // shell 1's first Receive is held by the server for the whole 10 s.
    let (slow, quick) = tokio::join!(
        shell1.run_command(
            "powershell.exe",
            &["-Command", "Start-Sleep 10; 'slow-done'"]
        ),
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let start = Instant::now();
            let out = shell2
                .run_command("cmd.exe", &["/c", "echo", "quick"])
                .await;
            (out, start.elapsed())
        },
    );
    let slow = slow.expect("slow command");
    assert!(String::from_utf8_lossy(&slow.stdout).contains("slow-done"));
    let (quick, quick_elapsed) = quick;
    assert!(String::from_utf8_lossy(&quick.expect("quick command").stdout).contains("quick"));

    shell1.close().await.expect("close shell 1");
    shell2.close().await.expect("close shell 2");
    eprintln!("two echoes: {both:?}; quick echo during a long Receive: {quick_elapsed:?}");
    (both, quick_elapsed)
}

// === Proxy: test doubles ===

/// A minimal in-process proxy that forwards one client connection to one
/// upstream connection (which keeps NTLM connection affinity intact) and counts
/// what it carries.
///
/// Built on `tokio` only. Its tasks end with the test's runtime; I/O errors
/// (a peer closing early, a refused upstream) simply end the connection.
pub(crate) struct TestProxy {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) connect_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// Largest request header the HTTP test proxy will buffer.
pub(crate) const PROXY_MAX_HEADER: usize = 64 * 1024;

impl TestProxy {
    /// HTTP proxy: handles `CONNECT host:port` and absolute-form requests.
    pub(crate) async fn http() -> Self {
        Self::start(false).await
    }

    /// SOCKS5 proxy (RFC 1928), no authentication, `CONNECT` command only.
    pub(crate) async fn socks5() -> Self {
        Self::start(true).await
    }

    pub(crate) async fn start(socks5: bool) -> Self {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test proxy");
        let addr = listener.local_addr().expect("test proxy address");
        let connections = Arc::new(AtomicUsize::new(0));
        let connect_requests = Arc::new(AtomicUsize::new(0));

        let accepted = Arc::clone(&connections);
        let connects = Arc::clone(&connect_requests);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let connects = Arc::clone(&connects);
                tokio::spawn(async move {
                    let _ = if socks5 {
                        serve_socks5(socket).await
                    } else {
                        serve_http_proxy(socket, &connects).await
                    };
                });
            }
        });

        Self {
            addr,
            connections,
            connect_requests,
        }
    }

    /// Client connections accepted so far.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// HTTP `CONNECT` requests seen so far (always 0 for the SOCKS5 proxy).
    pub(crate) fn connect_requests(&self) -> usize {
        self.connect_requests
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Serve one HTTP proxy client connection.
pub(crate) async fn serve_http_proxy(
    mut client: tokio::net::TcpStream,
    connects: &std::sync::atomic::AtomicUsize,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Read up to the end of the request header. Anything read past it is body
    // (or the start of the tunnelled stream) and is forwarded as-is.
    let mut buf = Vec::new();
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > PROXY_MAX_HEADER {
            return Err(Error::new(ErrorKind::InvalidData, "header too large"));
        }
        let mut chunk = [0u8; 4096];
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Err(Error::from(ErrorKind::UnexpectedEof));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };

    let head = String::from_utf8_lossy(buf.get(..header_end).unwrap_or_default()).into_owned();
    let mut request_line = head.lines().next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default();
    let target = request_line.next().unwrap_or_default();

    if method.eq_ignore_ascii_case("CONNECT") {
        connects.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut upstream = tokio::net::TcpStream::connect(target).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        // Bytes the client sent after the header belong to the tunnel.
        upstream
            .write_all(buf.get(header_end..).unwrap_or_default())
            .await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    } else {
        // Absolute-form: `POST http://host:port/path HTTP/1.1`.
        let authority = target
            .split_once("://")
            .map_or(target, |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or_default();
        let upstream_addr = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        let mut upstream = tokio::net::TcpStream::connect(upstream_addr).await?;
        // Replay everything read so far verbatim (HTTP.sys accepts the
        // absolute form), then relay the rest in both directions.
        upstream.write_all(&buf).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    }
    Ok(())
}

/// Serve one SOCKS5 client connection (no authentication, `CONNECT` only).
pub(crate) async fn serve_socks5(mut client: tokio::net::TcpStream) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Method negotiation: `05 n methods...` -> `05 00` (no authentication).
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await?;
    if greeting.first() != Some(&5) {
        return Err(Error::new(ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0u8; usize::from(greeting.get(1).copied().unwrap_or(0))];
    client.read_exact(&mut methods).await?;
    client.write_all(&[5, 0]).await?;

    // Request: `05 01 00 atyp addr port`.
    let mut head = [0u8; 4];
    client.read_exact(&mut head).await?;
    let [ver, cmd, _rsv, atyp] = head;
    if ver != 5 || cmd != 1 {
        return Err(Error::new(ErrorKind::InvalidData, "only SOCKS5 CONNECT"));
    }
    let host = match atyp {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; usize::from(len[0])];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(Error::new(ErrorKind::InvalidData, "unsupported atyp")),
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);

    let mut upstream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
    // Success, bound address 0.0.0.0:0.
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

// === Proxy: successful traffic ===
//
// Each test runs the WinRM client through a local proxy that counts what it
// carries. Asserting on the proxy's counters (not only on the command result)
// is the point: reqwest could silently bypass a proxy for a loopback target and
// the command would still succeed.

/// The HTTPS port of the bench (same variable as the other HTTPS tests).
pub(crate) fn https_test_port() -> u16 {
    std::env::var("WINRM_TEST_HTTPS_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(55986)
}

pub(crate) fn test_client_https_ntlm() -> Option<(WinrmClient, String)> {
    let host = std::env::var("WINRM_TEST_HOST").ok()?;
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").ok()?;
    let port: u16 = https_test_port();

    let config = WinrmConfig {
        auth_method: AuthMethod::Ntlm,
        use_tls: true,
        accept_invalid_certs: true, // self-signed cert
        port: Some(port),
        ..Default::default()
    };
    let client = WinrmClient::new(config, WinrmCredentials::new(user, pass, "")).ok()?;
    Some((client, host))
}

// === Certificate authentication (TLS client certificate) ===
//
// Prepare the bench with `tests/scripts/make-client-cert.sh` (eval its output),
// then run `setup_https_listener` and `setup_certificate_auth` once.

/// Path of the `ca.pem` generated next to the client certificate by
/// `make-client-cert.sh`.
pub(crate) fn cert_auth_ca_path() -> Option<std::path::PathBuf> {
    let cert = std::env::var("WINRM_TEST_CLIENT_CERT").ok()?;
    Some(std::path::Path::new(&cert).with_file_name("ca.pem"))
}

/// Build a Certificate-auth client from the PEM paths held in two variables.
///
/// `None` when the bench host or either variable is missing; panics if the
/// client cannot be built (a bad PEM file must not pass for a missing bench).
/// The credentials are unused by the Certificate method but required by the
/// constructor.
pub(crate) fn cert_client_from_env(
    cert_var: &str,
    key_var: &str,
    tweak: impl FnOnce(&mut WinrmConfig),
) -> Option<(WinrmClient, String)> {
    let host = std::env::var("WINRM_TEST_HOST").ok()?;
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").ok()?;
    let cert = std::env::var(cert_var).ok()?;
    let key = std::env::var(key_var).ok()?;
    let mut config = WinrmConfig {
        auth_method: AuthMethod::Certificate,
        use_tls: true,
        accept_invalid_certs: true, // self-signed listener certificate
        port: Some(https_test_port()),
        client_cert_pem: Some(cert),
        client_key_pem: Some(key),
        ..Default::default()
    };
    tweak(&mut config);
    let client = match WinrmClient::new(config, WinrmCredentials::new(user, pass, "")) {
        Ok(client) => client,
        Err(e) => panic!("Certificate-auth client from {cert_var}/{key_var}: {e}"),
    };
    Some((client, host))
}

/// Client presenting the certificate the VM maps to `vagrant`.
pub(crate) fn test_client_cert() -> Option<(WinrmClient, String)> {
    cert_client_from_env("WINRM_TEST_CLIENT_CERT", "WINRM_TEST_CLIENT_KEY", |_| {})
}

/// Client presenting a certificate signed by a CA the VM does not trust.
pub(crate) fn test_client_rogue_cert() -> Option<(WinrmClient, String)> {
    cert_client_from_env("WINRM_TEST_ROGUE_CERT", "WINRM_TEST_ROGUE_KEY", |_| {})
}

// === `before_send` hook ===
//
// The hook gates every SOAP request. These tests run it against the bench:
// a refusal in the middle of a command sends nothing, and the session (the
// NTLM sealing state, the CredSSP channel) is still usable once the gate
// reopens, with no new handshake.

/// State behind a `before_send` hook: `calls` counts every call, the first
/// `limit` of them are allowed, and `allowed` counts those that were.
pub(crate) struct Gate {
    pub(crate) calls: std::sync::atomic::AtomicUsize,
    pub(crate) limit: std::sync::atomic::AtomicUsize,
    pub(crate) allowed: std::sync::atomic::AtomicUsize,
}

impl Gate {
    pub(crate) fn open() -> std::sync::Arc<Self> {
        use std::sync::atomic::AtomicUsize;
        std::sync::Arc::new(Self {
            calls: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
            allowed: AtomicUsize::new(0),
        })
    }

    pub(crate) fn check(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let allow = self.calls.fetch_add(1, SeqCst) < self.limit.load(SeqCst);
        if allow {
            self.allowed.fetch_add(1, SeqCst);
        }
        allow
    }

    /// Refuse every call after the next `n`.
    pub(crate) fn allow_next(&self, n: usize) {
        use std::sync::atomic::Ordering::SeqCst;
        self.limit.store(self.calls.load(SeqCst) + n, SeqCst);
    }

    pub(crate) fn reopen(&self) {
        self.limit
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn allowed(&self) -> usize {
        self.allowed.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A client on the bench whose `before_send` hook is `gate`; `tweak` sets the
/// auth method, port and TLS.
pub(crate) fn gated_client(
    gate: &std::sync::Arc<Gate>,
    tweak: impl FnOnce(&mut WinrmConfig),
) -> (WinrmClient, String) {
    let host = std::env::var("WINRM_TEST_HOST").expect("WINRM_TEST_HOST");
    let user = std::env::var("WINRM_TEST_USER").unwrap_or_else(|_| "vagrant".into());
    let pass = std::env::var("WINRM_TEST_PASS").expect("WINRM_TEST_PASS");
    let port: u16 = std::env::var("WINRM_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5985);
    let mut config = WinrmConfig {
        auth_method: AuthMethod::Basic,
        encryption: EncryptionMode::Never,
        port: Some(port),
        ..WinrmConfig::http()
    };
    tweak(&mut config);
    let hook = std::sync::Arc::clone(gate);
    let client = WinrmClient::builder(config)
        .credentials(WinrmCredentials::new(user, pass, ""))
        .before_send(move || hook.check())
        .build()
        .expect("build the gated client");
    (client, host)
}

/// One shell, three commands: the first goes through, the second is cut after
/// its Execute (the Receive is refused, so the call fails with `Cancelled`
/// without waiting for the command), the third runs on the same shell once
/// the gate has reopened. The shell is then closed normally.
pub(crate) async fn assert_refusal_leaves_session_usable(
    client: &WinrmClient,
    host: &str,
    gate: &std::sync::Arc<Gate>,
) {
    let shell = client.open_shell(host).await.expect("open shell");
    let out = shell
        .run_command("cmd.exe", &["/c", "echo", "before-refusal"])
        .await
        .expect("first command");
    assert!(String::from_utf8_lossy(&out.stdout).contains("before-refusal"));

    gate.allow_next(1); // the Execute; the first Receive is refused
    let start = Instant::now();
    let cut = shell
        .run_command("cmd.exe", &["/c", "echo", "cut-short"])
        .await;
    assert!(
        matches!(cut, Err(WinrmError::Cancelled)),
        "expected Cancelled, got: {cut:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "a refusal must not wait: {:?}",
        start.elapsed()
    );

    gate.reopen();
    let out = shell
        .run_command("cmd.exe", &["/c", "echo", "after-refusal"])
        .await
        .expect("the session must survive a refusal");
    assert_eq!(out.exit_code, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("after-refusal"));
    shell.close().await.expect("close shell");
}

// --- Poll pacing ---
//
// Run each test alone, so that its debug lines are its own:
// `cargo test --test integration_real <name> -- --ignored --nocapture 2>&1 | grep -c "pacing a quick empty poll"`
// The count must be 0 for every test but the last, which decides one doc line.

pub(crate) fn init_debug_log() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("winrm_rs=debug")
        .with_test_writer()
        .try_init();
}

/// SHA-256 fingerprint of the bench's HTTPS listener certificate, from
/// `WINRM_TEST_HTTPS_CERT_SHA256` (64 hex digits, `:` separators allowed).
/// The bench scripts export it; on the server:
///
/// ```powershell
/// $c = Get-Item Cert:\LocalMachine\My\<thumbprint>
/// -join ([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData) | % { $_.ToString('x2') })
/// ```
pub(crate) fn bench_https_pin() -> Option<String> {
    std::env::var("WINRM_TEST_HTTPS_CERT_SHA256")
        .ok()
        .filter(|pin| !pin.trim().is_empty())
}

/// A client for `config` with `accept_invalid_certs = false` and `pin`.
pub(crate) fn pinned_client(
    mut config: WinrmConfig,
    pin: &str,
    user: String,
    pass: String,
) -> Result<WinrmClient, WinrmError> {
    config.accept_invalid_certs = false;
    WinrmClient::builder(config)
        .pin_server_certificate_sha256(pin)
        .credentials(WinrmCredentials::new(user, pass, ""))
        .build()
}

/// `whoami` through `client` on `host`, which must exit with 0.
pub(crate) async fn assert_whoami(client: &WinrmClient, host: &str, label: &str) {
    let output = client
        .run_command(host, "whoami", &[])
        .await
        .unwrap_or_else(|e| panic!("{label}: run_command on {host}: {e}"));
    assert_eq!(output.exit_code, 0, "{label}");
}
