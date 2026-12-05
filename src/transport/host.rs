//! Host validation, URL normalization, and userinfo redaction for WinRM endpoints.

use crate::error::WinrmError;

/// Key of `host` in the slot and idle-connection maps: [`sanitize_host`],
/// ASCII-lowercased.
pub(super) fn host_key(host: &str) -> String {
    sanitize_host(host).to_ascii_lowercase()
}

/// The host of `url` once parsed (`url` normalises it: IDN to punycode,
/// short or octal IPv4 forms to dotted quads, `?` or `\\` ending the host),
/// without IPv6 brackets. `None` when the URL has no host.
pub(crate) fn url_host(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some(host.to_string())
}

/// The TLS server name `reqwest` hands the certificate verifier for `url`:
/// [`url_host`], as hyper-rustls's default resolver takes it from the
/// request URI that `reqwest` builds from the same parsed URL. `None` when
/// the URL has no host that is a valid TLS server name.
pub(crate) fn url_server_name(url: &str) -> Option<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(url_host(url)?).ok()
}

/// Strip scheme, userinfo, port, and path from a host string.
///
/// Callers must pass `"hostname"` or `"10.0.0.1"`: [`validate_host`] refuses
/// any host this function would change (`"http://evil.com/path"` would be cut
/// to `"evil.com"`), so the stripped form is never the one a request goes
/// to. IPv6 literals (`[::1]`) are preserved as-is because `:` inside brackets
/// is part of the address; a port after the closing bracket (`[::1]:5985`) is
/// dropped like any other.
///
/// This only strips: what is left may still not be a host name (`win01?x`).
/// [`validate_host`] refuses those.
pub(crate) fn sanitize_host(input: &str) -> String {
    let mut s = input;
    if let Some(rest) = s.split_once("://") {
        s = rest.1;
    }
    if let Some((_, rest)) = s.rsplit_once('@') {
        s = rest;
    }
    if let Some((host_part, _)) = s.split_once('/') {
        s = host_part;
    }
    if s.starts_with('[') {
        // Bracketed IPv6: drop a port after the closing bracket.
        if let Some((literal, _)) = s.split_once("]:") {
            return format!("{literal}]");
        }
    } else if let Some((host_part, _)) = s.rsplit_once(':') {
        // For hostnames and IPv4 literals, drop a trailing :port.
        s = host_part;
    }
    s.to_string()
}

/// The WinRM endpoint URL for a host [`sanitize_host`] already stripped.
pub(crate) fn endpoint_url(use_tls: bool, sanitized_host: &str, port: u16) -> String {
    let scheme = if use_tls { "https" } else { "http" };
    format!("{scheme}://{sanitized_host}:{port}/wsman")
}

/// `host` as it may be logged: anything [`sanitize_host`] would strip as
/// userinfo (up to the last `@` after an optional scheme) is replaced by
/// `<redacted>`, so a `user:password@host` string never reaches a log.
pub(crate) fn redact_userinfo(host: &str) -> std::borrow::Cow<'_, str> {
    // Only a real URL scheme may precede `://`: in `user:pa://ss@host` the
    // text before it is userinfo and must not be printed.
    let is_scheme = |s: &str| {
        s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    };
    let (scheme, rest) = match host.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => (Some(scheme), rest),
        _ => (None, host),
    };
    match rest.rsplit_once('@') {
        None => std::borrow::Cow::Borrowed(host),
        Some((_, after)) => std::borrow::Cow::Owned(match scheme {
            Some(scheme) => format!("{scheme}://<redacted>@{after}"),
            None => format!("<redacted>@{after}"),
        }),
    }
}

/// `host` as a log field: [`redact_userinfo`] first (it relies on the raw
/// `@`), then [`crate::error::quote_server_text`], so a line break or an ANSI
/// sequence in the string cannot start a new log line or recolour one.
pub(crate) fn log_host(host: &str) -> String {
    crate::error::quote_server_text(&redact_userinfo(host), 256)
}

/// Refuse a host that is not a bare host name or address.
///
/// A host that [`sanitize_host`] would change (it has a scheme, user info, a
/// path or a port) is refused first: the caller's string is what an
/// allowlist or a log line saw, so it must be what the request goes to. The
/// port is [`crate::WinrmConfig::port`].
///
/// The endpoint URL is built by formatting the host into
/// `scheme://HOST:PORT/wsman`, so a host such as `win01?x` or `win01\x`
/// would end the authority early: the configured port would land in the
/// query and the request would go to the scheme's default port. Accepted:
/// a bracketed IPv6 literal (hex digits, `:` and `.` inside `[...]`), or a
/// name made of ASCII letters, digits, `-`, `_` and `.` and of any non-ASCII
/// character that is not whitespace or a control character (internationalised
/// names, converted to punycode by the URL parser).
///
/// The host must also be the form the URL parser keeps (lowercase aside), so
/// the host on the wire is the string the caller checked: `10.1`,
/// `010.0.0.1`, `167772161`, fullwidth characters, an ideographic full stop,
/// decomposed accents and an IPv6 literal not in its RFC 5952 form
/// (`[0:0::1]`, `[2001:0db8::1]`) are refused, and the error names the form
/// the parser reads. An IPv4-mapped (`[::ffff:10.0.0.1]`) or IPv4-compatible
/// (`[::10.0.0.1]`) literal, in any spelling, is refused too: it reaches an
/// IPv4 host, and the error names the dotted-quad form to pass instead.
pub(crate) fn validate_host(host: &str) -> Result<(), WinrmError> {
    if sanitize_host(host) != host {
        return Err(WinrmError::Config(format!(
            "invalid host {:?}: pass a bare host name or address, without scheme, user info, \
             path or port (the port is WinrmConfig::port)",
            crate::error::excerpt_chars(&redact_userinfo(host), 64)
        )));
    }
    let valid = if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    } else {
        !host.is_empty()
            && host.chars().all(|c| {
                if c.is_ascii() {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
                } else {
                    !c.is_whitespace() && !c.is_control()
                }
            })
    };
    if !valid {
        return Err(WinrmError::Config(format!(
            // Debug form: shows whitespace and control characters.
            "invalid host {:?}: expected a host name, an IPv4 address or a bracketed IPv6 \
             literal (letters, digits, '-', '_' and '.')",
            crate::error::excerpt_chars(host, 64)
        )));
    }
    check_parser_keeps_host(host)
}

/// The IPv4 address an IPv6 address stands for: an IPv4-mapped address
/// (`::ffff:a.b.c.d`), or an IPv4-compatible one (`::a.b.c.d`, other than
/// `::` and `::1`). `None` for any other address.
pub(super) fn embedded_ipv4(addr: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(v4) = addr.to_ipv4_mapped() {
        return Some(v4);
    }
    let compatible = matches!(addr.segments(), [0, 0, 0, 0, 0, 0, _, _])
        && !addr.is_unspecified()
        && !addr.is_loopback();
    if compatible { addr.to_ipv4() } else { None }
}

/// Refuse a host the URL parser would rewrite, so the host on the wire is
/// the string the caller checked, and an IPv6 literal that stands for an
/// IPv4 address ([`embedded_ipv4`]).
///
/// The parser reads `10.1`, `0x0a.0.0.1`, `167772161` and fullwidth digits as
/// `10.0.0.1`, maps fullwidth letters, `U+3002` and decomposed accents to
/// other characters, and writes an IPv6 literal in its RFC 5952 form
/// (`[0:0::1]` as `[::1]`, `[::ffff:10.0.0.1]` as `[::ffff:a00:1]`). An ASCII
/// host (a bracketed literal included) must come back as its lowercase self.
/// A non-ASCII host must not become an IPv4 address, and must equal the
/// Unicode form of what the parser produced (lowercase, composed). The IPv6
/// check reads the address the parser produced, so no spelling of the input
/// can avoid it.
fn check_parser_keeps_host(host: &str) -> Result<(), WinrmError> {
    let refuse = |read_as: &str| {
        WinrmError::Config(format!(
            "invalid host {:?}: the URL parser reads it as {:?}; pass that form",
            crate::error::excerpt_chars(host, 64),
            crate::error::excerpt_chars(read_as, 64)
        ))
    };
    let parsed = reqwest::Url::parse(&endpoint_url(false, host, 1))
        .map_err(|e| refuse(&format!("an unparsable URL ({e})")))?;
    let read_as = parsed.host_str().unwrap_or_default();
    if let Some(literal) = read_as
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        // Fails closed: the parser's own output must read back as an address.
        let addr = literal
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| refuse(read_as))?;
        if let Some(v4) = embedded_ipv4(addr) {
            return Err(WinrmError::Config(format!(
                "invalid host {:?}: an IPv6 literal that stands for the IPv4 address {v4}; \
                 pass {:?}",
                crate::error::excerpt_chars(host, 64),
                v4.to_string()
            )));
        }
    }
    let kept = if host.is_ascii() {
        read_as == host.to_ascii_lowercase()
    } else {
        let (unicode, result) = idna::domain_to_unicode(read_as);
        read_as.parse::<std::net::Ipv4Addr>().is_err()
            && result.is_ok()
            && unicode == host.to_lowercase()
    };
    if kept { Ok(()) } else { Err(refuse(read_as)) }
}
