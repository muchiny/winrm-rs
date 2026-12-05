//! SOAP envelope builders for WS-Management shell lifecycle operations.

use std::borrow::Cow;
use std::fmt::Write;

use uuid::Uuid;

use super::namespaces::{
    ACTION_COMMAND, ACTION_CREATE, ACTION_DELETE, ACTION_DISCONNECT, ACTION_ENUMERATE, ACTION_PULL,
    ACTION_RECEIVE, ACTION_RECONNECT, ACTION_SEND, ACTION_SIGNAL, REPLY_TO_ANONYMOUS,
    RESOURCE_URI_CMD, RESOURCE_URI_WMI, SIGNAL_CTRL_C, SIGNAL_PSRP_CTRL_C, SIGNAL_TERMINATE,
    WQL_DIALECT,
};

/// Whether `c` is a legal XML 1.0 character (W3C XML 1.0 §2.2).
///
/// Rust's `char` already excludes UTF-16 surrogates (`U+D800..=U+DFFF`), so the
/// only disallowed scalar values are C0 controls other than TAB, LF, CR
/// (`U+0000..=U+0008`, `U+000B`, `U+000C`, `U+000E..=U+001F`) and the two
/// noncharacters `U+FFFE` and `U+FFFF`.
pub(crate) const fn is_valid_xml_1_0_char(c: char) -> bool {
    !matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{FFFE}'
            | '\u{FFFF}'
    )
}

/// Reject text carrying a character disallowed by W3C XML 1.0 §2.2.
///
/// Used at fallible `WinrmClient` and `Shell` boundaries so a caller never
/// silently runs a command or query with characters replaced by `U+FFFD`.
pub(crate) fn validate_xml_1_0_text(
    field: &str,
    value: &str,
) -> Result<(), crate::error::WinrmError> {
    if let Some(bad) = value.chars().find(|&c| !is_valid_xml_1_0_char(c)) {
        return Err(crate::error::WinrmError::Config(format!(
            "{field} contains illegal XML 1.0 character U+{:04X}",
            u32::from(bad)
        )));
    }
    Ok(())
}

/// Escape special XML characters to prevent injection in SOAP envelopes,
/// replacing any character disallowed by W3C XML 1.0 §2.2 with `U+FFFD`.
pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if !is_valid_xml_1_0_char(c) => out.push(char::REPLACEMENT_CHARACTER),
            _ => out.push(c),
        }
    }
    out
}

/// XML namespace declarations used in envelopes that include the shell namespace.
const NS_DECL_WITH_RSP: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:wsmv="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell""#;

/// XML namespace declarations without the shell namespace (used by Delete).
const NS_DECL_NO_RSP: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:wsmv="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd""#;

/// Target endpoint URL and optional `wsmv:SessionId` stamped directly into
/// `<s:Header>` when building a [`SoapRequest`].
///
/// Production callers pass [`SoapEndpoint::with_session`], avoiding any
/// post-build XML splicing. Tests and fuzz wrappers can pass a bare `&str`
/// endpoint via `From<&str>` (`session_id: None`).
#[derive(Clone, Copy)]
pub(crate) struct SoapEndpoint<'a> {
    pub(crate) url: &'a str,
    pub(crate) session_id: Option<&'a str>,
}

impl<'a> SoapEndpoint<'a> {
    pub(crate) const fn with_session(url: &'a str, session_id: &'a str) -> Self {
        Self {
            url,
            session_id: Some(session_id),
        }
    }
}

impl<'a> From<&'a str> for SoapEndpoint<'a> {
    fn from(url: &'a str) -> Self {
        Self {
            url,
            session_id: None,
        }
    }
}

impl<'a> From<&'a String> for SoapEndpoint<'a> {
    fn from(url: &'a String) -> Self {
        Self::from(url.as_str())
    }
}

/// A built WS-Management SOAP request carrying its `wsa:Action`,
/// `wsa:MessageID`, and serialised XML `body` across the SOAP→transport
/// boundary.
///
/// Carrying `action` and `message_id` directly lets the transport feed the
/// `before_send` hook and verify Kerberos `RelatesTo` response binding without
/// re-parsing the XML on every send, and building with
/// [`SoapEndpoint::with_session`] writes `<wsmv:SessionId>` once into
/// `<s:Header>` with no string-splicing copy.
#[derive(Debug, Clone)]
pub(crate) struct SoapRequest {
    action: &'static str,
    message_id: Option<String>,
    body: String,
    has_session_id: bool,
}

impl SoapRequest {
    fn built(action: &'static str, message_id: String, body: String, has_session_id: bool) -> Self {
        Self {
            action,
            message_id: Some(message_id),
            body,
            has_session_id,
        }
    }

    /// The `wsa:Action` URI of this request.
    pub(crate) const fn action(&self) -> &'static str {
        self.action
    }

    /// The `wsa:MessageID` of this request, if present.
    pub(crate) fn message_id(&self) -> Option<&str> {
        self.message_id.as_deref()
    }

    /// The serialised SOAP XML body of this request.
    pub(crate) fn body(&self) -> &str {
        &self.body
    }

    /// Consume this request and return its serialised SOAP XML body.
    #[cfg(feature = "__internal")]
    pub(crate) fn into_body(self) -> String {
        self.body
    }

    /// Ensure `wsmv:SessionId` is stamped in `<s:Header>`.
    ///
    /// A zero-cost no-op for requests built with [`SoapEndpoint::with_session`];
    /// falls back to [`with_session_id`] only for raw test payloads or requests
    /// built without a session id.
    pub(crate) fn ensure_session_id(mut self, session_id: &str) -> Self {
        if !self.has_session_id {
            self.body = with_session_id(&self.body, session_id);
            self.has_session_id = true;
        }
        self
    }

    /// Whether `wsmv:SessionId` was written into `<s:Header>` at construction.
    #[cfg(test)]
    pub(crate) const fn has_session_id(&self) -> bool {
        self.has_session_id
    }
}

#[cfg(test)]
fn known_action(action: Option<&str>) -> &'static str {
    match action {
        Some(ACTION_CREATE) => ACTION_CREATE,
        Some(ACTION_COMMAND) => ACTION_COMMAND,
        Some(ACTION_RECEIVE) => ACTION_RECEIVE,
        Some(ACTION_SEND) => ACTION_SEND,
        Some(ACTION_SIGNAL) => ACTION_SIGNAL,
        Some(ACTION_DELETE) => ACTION_DELETE,
        Some(ACTION_DISCONNECT) => ACTION_DISCONNECT,
        Some(ACTION_RECONNECT) => ACTION_RECONNECT,
        Some(ACTION_ENUMERATE) => ACTION_ENUMERATE,
        Some(ACTION_PULL) => ACTION_PULL,
        _ => "",
    }
}

#[cfg(test)]
impl From<String> for SoapRequest {
    fn from(body: String) -> Self {
        let action = known_action(request_action(&body));
        let message_id = crate::soap::parser::message_id(&body);
        let has_session_id = body.contains("<wsmv:SessionId");
        Self {
            action,
            message_id,
            body,
            has_session_id,
        }
    }
}

#[cfg(test)]
impl From<&str> for SoapRequest {
    fn from(body: &str) -> Self {
        Self::from(body.to_owned())
    }
}

#[cfg(test)]
impl std::ops::Deref for SoapRequest {
    type Target = str;

    fn deref(&self) -> &str {
        &self.body
    }
}

#[cfg(test)]
impl std::fmt::Display for SoapRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.body)
    }
}

/// Stamp the client's `wsmv:SessionId` header (MS-WSMV 2.2.4.x) into a
/// built envelope that did not receive one at construction.
pub(crate) fn with_session_id(envelope: &str, session_id: &str) -> String {
    let element = format!(
        "\n    <wsmv:SessionId s:mustUnderstand=\"false\">{}</wsmv:SessionId>\n  </s:Header>",
        xml_escape(session_id)
    );
    envelope.replacen("</s:Header>", &element, 1)
}

/// Opening tag of the header's `wsa:Action`. Only [`build_header_for`]
/// writes it, after values that are all escaped, so tests can read the
/// action back from a captured envelope.
const ACTION_TAG_OPEN: &str = r#"<wsa:Action s:mustUnderstand="true">"#;

/// The `wsa:Action` URI of an envelope built by this module: the text
/// between the first [`ACTION_TAG_OPEN`] and the next `</wsa:Action>`.
/// `None` when either is missing.
#[cfg(test)]
pub(crate) fn request_action(envelope: &str) -> Option<&str> {
    envelope
        .split_once(ACTION_TAG_OPEN)?
        .1
        .split_once("</wsa:Action>")
        .map(|(action, _)| action)
}

/// Parameters for [`build_header_for`].
struct HeaderSpec<'a> {
    endpoint: SoapEndpoint<'a>,
    action: &'static str,
    resource_uri: &'a str,
    shell_id: Option<&'a str>,
    option_set: Option<&'a str>,
    timeout_secs: u64,
    max_envelope_size: u32,
}

/// Build the common SOAP envelope header for a given `ResourceURI`, returning
/// `(header_xml, message_id)`.
///
/// Writes `SelectorSet`, optional `OptionSet`, and optional `wsmv:SessionId`
/// in one `format!` pass with no post-build string splicing.
fn build_header_for(spec: &HeaderSpec<'_>) -> (String, String) {
    let message_id = format!("uuid:{}", Uuid::new_v4());
    let selector = if let Some(sid) = spec.shell_id {
        let escaped_sid = xml_escape(sid);
        format!(
            r#"
    <wsman:SelectorSet>
      <wsman:Selector Name="ShellId">{escaped_sid}</wsman:Selector>
    </wsman:SelectorSet>"#
        )
    } else {
        String::new()
    };
    let option_set = spec.option_set.map_or_default(|opts| format!("\n{opts}"));
    let session_id = spec.endpoint.session_id.map_or_default(|sid| {
        format!(
            "\n    <wsmv:SessionId s:mustUnderstand=\"false\">{}</wsmv:SessionId>",
            xml_escape(sid)
        )
    });
    let escaped_endpoint = xml_escape(spec.endpoint.url);
    // The resource URI is caller-influenced: `run_wql` splices the WMI
    // namespace into it and the PSRP builders take a configuration name.
    // Escape it like every other interpolated value.
    let escaped_resource_uri = xml_escape(spec.resource_uri);
    let action = spec.action;
    let max_envelope_size = spec.max_envelope_size;
    let timeout_secs = spec.timeout_secs;
    let header = format!(
        r#"  <s:Header>
    <wsa:To>{escaped_endpoint}</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">{escaped_resource_uri}</wsman:ResourceURI>
    <wsa:ReplyTo>
      <wsa:Address s:mustUnderstand="true">{REPLY_TO_ANONYMOUS}</wsa:Address>
    </wsa:ReplyTo>
    {ACTION_TAG_OPEN}{action}</wsa:Action>
    <wsman:MaxEnvelopeSize s:mustUnderstand="true">{max_envelope_size}</wsman:MaxEnvelopeSize>
    <wsa:MessageID>{message_id}</wsa:MessageID>
    <wsman:Locale xml:lang="en-US" s:mustUnderstand="false"/>
    <wsman:OperationTimeout>PT{timeout_secs}S</wsman:OperationTimeout>{selector}{option_set}{session_id}
  </s:Header>"#
    );
    (header, message_id)
}

/// Build a WS-Management Create Shell SOAP envelope (MS-WSMV 3.1.4.1).
///
/// The returned XML creates a `cmd` shell with configurable codepage, optional
/// working directory, environment variables, and idle timeout. Each request gets
/// a unique `MessageID` (UUID v4).
///
/// # Arguments
/// * `endpoint` -- full WinRM URL, e.g. `http://host:5985/wsman`
/// * `config` -- WinRM configuration containing shell options
pub(crate) fn create_shell_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    config: &crate::config::WinrmConfig,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let codepage = config.codepage;
    let option_set = format!(
        r#"    <wsman:OptionSet xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <wsman:Option Name="WINRS_NOPROFILE">TRUE</wsman:Option>
      <wsman:Option Name="WINRS_CODEPAGE">{codepage}</wsman:Option>
    </wsman:OptionSet>"#
    );
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_CREATE,
        resource_uri: RESOURCE_URI_CMD,
        shell_id: None,
        option_set: Some(&option_set),
        timeout_secs: config.operation_timeout_secs,
        max_envelope_size: config.max_envelope_size,
    });

    let working_dir = config.working_directory.as_deref().map_or_default(|dir| {
        format!(
            "\n      <rsp:WorkingDirectory>{}</rsp:WorkingDirectory>",
            xml_escape(dir)
        )
    });

    let env_block = if config.env_vars.is_empty() {
        String::new()
    } else {
        let mut buf = String::from("\n      <rsp:Environment>");
        for (key, val) in &config.env_vars {
            let _ = write!(
                buf,
                "\n        <rsp:Variable Name=\"{}\">{}</rsp:Variable>",
                xml_escape(key),
                xml_escape(val),
            );
        }
        buf.push_str("\n      </rsp:Environment>");
        buf
    };

    let idle_timeout = config
        .idle_timeout_secs
        .map_or_default(|secs| format!("\n      <rsp:IdleTimeOut>PT{secs}S</rsp:IdleTimeOut>"));

    let body = format!(
        r"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Shell>
      <rsp:InputStreams>stdin</rsp:InputStreams>
      <rsp:OutputStreams>stdout stderr</rsp:OutputStreams>{working_dir}{env_block}{idle_timeout}
    </rsp:Shell>
  </s:Body>
</s:Envelope>"
    );
    SoapRequest::built(
        ACTION_CREATE,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Create Shell envelope for **PSRP** (PowerShell
/// Remoting Protocol).
///
/// The key differences from `create_shell_request` (used for CMD shells):
/// * Resource URI is `http://schemas.microsoft.com/powershell/Microsoft.PowerShell`
///   (or a custom configuration endpoint).
/// * The body contains `<creationXml>` with base64-encoded PSRP opening
///   fragments (`SessionCapability` + `InitRunspacePool`).
/// * Streams are `stdin stdout stderr` via `pr` (PowerShell Remoting) not
///   `rsp` (Remote Shell Protocol).
pub(crate) fn create_psrp_shell_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    config: &crate::config::WinrmConfig,
    creation_xml_b64: &str,
    ps_resource_uri: &str,
    shell_id: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header_with_options, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_CREATE,
        resource_uri: ps_resource_uri,
        shell_id: None,
        option_set: Some(
            r#"    <wsman:OptionSet s:mustUnderstand="true">
      <wsman:Option Name="protocolversion" MustComply="true">2.3</wsman:Option>
    </wsman:OptionSet>"#,
        ),
        timeout_secs: config.operation_timeout_secs,
        max_envelope_size: config.max_envelope_size,
    });
    let idle_timeout = config
        .idle_timeout_secs
        .map_or_default(|secs| format!("\n      <rsp:IdleTimeOut>PT{secs}S</rsp:IdleTimeOut>"));
    // Escape ShellId defensively. The crate generates ShellIds via
    // uuid::Uuid::new_v4() so the value is currently always ASCII
    // [0-9a-f-], but escaping costs nothing and survives future
    // refactors that might let a caller-supplied id leak into here.
    let escaped_shell_id = xml_escape(shell_id);
    // Valid base64 has no character that `xml_escape` changes, so the wire
    // bytes of a well-formed value are identical.
    let escaped_creation_xml = xml_escape(creation_xml_b64);
    let body = format!(
        r#"<s:Envelope {NS_DECL_WITH_RSP}>
{header_with_options}
  <s:Body>
    <rsp:Shell ShellId="{escaped_shell_id}">
      <rsp:InputStreams>stdin pr</rsp:InputStreams>
      <rsp:OutputStreams>stdout</rsp:OutputStreams>{idle_timeout}
      <creationXml xmlns="http://schemas.microsoft.com/powershell">{escaped_creation_xml}</creationXml>
    </rsp:Shell>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(
        ACTION_CREATE,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Man Execute Command envelope with a caller-specified `CommandId`.
///
/// Used by PSRP where the `CommandId` must be the pipeline's UUID and
/// the first pipeline fragment is passed as a base64 argument.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per field of the request, as in the other builders"
)]
pub(crate) fn execute_command_with_id_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command: &str,
    args: &[&str],
    command_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_COMMAND,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let mut args_xml = String::new();
    for a in args {
        let _ = write!(
            args_xml,
            "\n      <rsp:Arguments>{}</rsp:Arguments>",
            xml_escape(a)
        );
    }
    let escaped_command = xml_escape(command);
    let escaped_id = xml_escape(command_id);
    let body = format!(
        r#"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:CommandLine CommandId="{escaped_id}">
      <rsp:Command>{escaped_command}</rsp:Command>{args_xml}
    </rsp:CommandLine>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(
        ACTION_COMMAND,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a PSRP-specific Receive SOAP envelope (stdout only, optional `CommandId`).
pub(crate) fn receive_psrp_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: Option<&str>,
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header_with_opts, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_RECEIVE,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: Some(
            r#"    <wsman:OptionSet s:mustUnderstand="true">
      <wsman:Option Name="WSMAN_CMDSHELL_OPTION_KEEPALIVE">True</wsman:Option>
    </wsman:OptionSet>"#,
        ),
        timeout_secs,
        max_envelope_size,
    });
    let stream = match command_id {
        Some(cid) => format!(
            "<rsp:DesiredStream CommandId=\"{}\">stdout</rsp:DesiredStream>",
            xml_escape(cid)
        ),
        None => "<rsp:DesiredStream>stdout</rsp:DesiredStream>".into(),
    };
    let body = format!(
        r"<s:Envelope {NS_DECL_WITH_RSP}>
{header_with_opts}
  <s:Body>
    <rsp:Receive>
      {stream}
    </rsp:Receive>
  </s:Body>
</s:Envelope>"
    );
    SoapRequest::built(
        ACTION_RECEIVE,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Execute Command SOAP envelope (MS-WSMV 3.1.4.5).
///
/// Runs the given command with optional arguments inside an existing shell
/// identified by `shell_id`. Returns XML containing the command line and
/// arguments as `<rsp:Arguments>` elements.
#[cfg(any(test, feature = "__internal"))]
pub(crate) fn execute_command_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command: &str,
    args: &[&str],
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    execute_command_request_with_uri(
        endpoint,
        shell_id,
        command,
        args,
        timeout_secs,
        max_envelope_size,
        RESOURCE_URI_CMD,
    )
}

pub(crate) fn execute_command_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command: &str,
    args: &[&str],
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_COMMAND,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let mut args_xml = String::new();
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            args_xml.push('\n');
        }
        let _ = write!(
            args_xml,
            "      <rsp:Arguments>{}</rsp:Arguments>",
            xml_escape(a)
        );
    }
    let escaped_command = xml_escape(command);
    let body = format!(
        r"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:CommandLine>
      <rsp:Command>{escaped_command}</rsp:Command>
{args_xml}
    </rsp:CommandLine>
  </s:Body>
</s:Envelope>"
    );
    SoapRequest::built(
        ACTION_COMMAND,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Receive (poll output) SOAP envelope (MS-WSMV 3.1.4.7).
///
/// Requests stdout and stderr stream data for the given `command_id` within
/// `shell_id`. The server returns base64-encoded stream chunks and a
/// `CommandState` indicating whether the command has finished.
#[cfg(any(test, feature = "__internal"))]
pub(crate) fn receive_output_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    receive_output_request_with_uri(
        endpoint,
        shell_id,
        command_id,
        timeout_secs,
        max_envelope_size,
        RESOURCE_URI_CMD,
    )
}

pub(crate) fn receive_output_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_RECEIVE,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let escaped_command_id = xml_escape(command_id);
    let body = format!(
        r#"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Receive>
      <rsp:DesiredStream CommandId="{escaped_command_id}">stdout stderr</rsp:DesiredStream>
    </rsp:Receive>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(
        ACTION_RECEIVE,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Signal (terminate) SOAP envelope (MS-WSMV 3.1.4.9).
///
/// Sends a terminate signal to the command identified by `command_id` within
/// `shell_id`. This is a best-effort request typically sent before deleting
/// the shell.
#[cfg(any(test, feature = "__internal"))]
pub(crate) fn signal_terminate_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    signal_terminate_request_with_uri(
        endpoint,
        shell_id,
        command_id,
        RESOURCE_URI_CMD,
        timeout_secs,
        max_envelope_size,
    )
}

/// Build a WS-Management Signal (terminate) SOAP envelope for a specific
/// `ResourceURI`.
pub(crate) fn signal_terminate_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    resource_uri: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    signal_request(
        endpoint.into(),
        shell_id,
        command_id,
        SIGNAL_TERMINATE,
        resource_uri,
        timeout_secs,
        max_envelope_size,
    )
}

/// Build a WS-Management Delete Shell SOAP envelope (MS-WSMV 3.1.4.3) for a
/// specific `ResourceURI`.
///
/// Deletes the remote shell identified by `shell_id`, releasing all
/// server-side resources. This is the WS-Transfer Delete operation.
///
/// Delete is addressed to a plugin, exactly like Create, Receive and Send. A
/// PSRP shell lives under the PowerShell `ResourceURI`, so deleting it with the
/// `cmd` URI makes the server answer `InvalidSelectors: the shell was not
/// found` — and leave the PSRP shell running. Those orphans accumulate until
/// `MaxShellsPerUser` is reached and every later Create fails with
/// `InternalError`.
pub(crate) fn delete_shell_request_for<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    resource_uri: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_DELETE,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let body = format!(
        r"<s:Envelope {NS_DECL_NO_RSP}>
{header}
  <s:Body/>
</s:Envelope>"
    );
    SoapRequest::built(
        ACTION_DELETE,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Disconnect Shell SOAP envelope (MS-WSMV 3.1.4.26).
///
/// Disconnects the client from a running shell while leaving the shell
/// alive on the server so it can be reconnected later.
pub(crate) fn disconnect_shell_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_DISCONNECT,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    // No IdleTimeOut in the body: the shell keeps the one it was created
    // with. Recycling the operation timeout here sent 20 s, and Windows
    // refuses anything under 60 s (`IdleTimeout of 20000 is outside the
    // allowed range`), which killed every Disconnect. pypsrp sends the bare
    // element too.
    let body = format!(
        r"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Disconnect/>
  </s:Body>
</s:Envelope>"
    );
    SoapRequest::built(
        ACTION_DISCONNECT,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Reconnect Shell SOAP envelope (MS-WSMV 3.1.4.27).
///
/// Rejoins a previously disconnected shell identified by `shell_id`.
pub(crate) fn reconnect_shell_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_RECONNECT,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let body = format!(
        r"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Reconnect/>
  </s:Body>
</s:Envelope>"
    );
    SoapRequest::built(
        ACTION_RECONNECT,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Management Send Input SOAP envelope (MS-WSMV 3.1.4.6).
///
/// Sends stdin data to a running command. The data is base64-encoded
/// in the request body. Set `end_of_stream` to `true` to signal EOF.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per field of the request, as in the other builders"
)]
pub(crate) fn send_input_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    data: &[u8],
    end_of_stream: bool,
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;

    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_SEND,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let encoded_data = B64.encode(data);
    let end_attr = if end_of_stream { r#" End="true""# } else { "" };
    let escaped_command_id = xml_escape(command_id);
    let body = format!(
        r#"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Send>
      <rsp:Stream Name="stdin" CommandId="{escaped_command_id}"{end_attr}>{encoded_data}</rsp:Stream>
    </rsp:Send>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(ACTION_SEND, message_id, body, endpoint.session_id.is_some())
}

/// Build a PSRP-specific Send SOAP envelope (no `CommandId` on the stream).
pub(crate) fn send_psrp_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    data: &[u8],
    timeout_secs: u64,
    max_envelope_size: u32,
    resource_uri: &str,
) -> SoapRequest {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;

    let endpoint = endpoint.into();
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_SEND,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let encoded_data = B64.encode(data);
    let body = format!(
        r#"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Send>
      <rsp:Stream Name="stdin">{encoded_data}</rsp:Stream>
    </rsp:Send>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(ACTION_SEND, message_id, body, endpoint.session_id.is_some())
}

/// Build a WS-Management Signal (Ctrl+C) SOAP envelope for the default `cmd`
/// `ResourceURI`.
///
/// Sends a Ctrl+C signal to the command identified by `command_id` within
/// `shell_id`, requesting graceful interruption.
#[cfg(test)]
pub(crate) fn signal_ctrl_c_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    signal_ctrl_c_request_with_uri(
        endpoint,
        shell_id,
        command_id,
        RESOURCE_URI_CMD,
        timeout_secs,
        max_envelope_size,
    )
}

/// Build a WS-Management Signal (Ctrl+C) SOAP envelope for a specific
/// `ResourceURI`.
pub(crate) fn signal_ctrl_c_request_with_uri<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    resource_uri: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    signal_request(
        endpoint.into(),
        shell_id,
        command_id,
        SIGNAL_CTRL_C,
        resource_uri,
        timeout_secs,
        max_envelope_size,
    )
}

/// Build the Signal envelope that stops a **PSRP** pipeline.
///
/// A PSRP shell lives under the PowerShell `ResourceURI`, not under `cmd`
/// (a Signal addressed to `cmd` finds no such `ShellId`), and the code is the
/// PSRP one (MS-PSRP 3.1.5.3.9).
pub(crate) fn signal_psrp_ctrl_c_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    shell_id: &str,
    command_id: &str,
    resource_uri: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    signal_request(
        endpoint.into(),
        shell_id,
        command_id,
        SIGNAL_PSRP_CTRL_C,
        resource_uri,
        timeout_secs,
        max_envelope_size,
    )
}

fn signal_request(
    endpoint: SoapEndpoint<'_>,
    shell_id: &str,
    command_id: &str,
    code: &str,
    resource_uri: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_SIGNAL,
        resource_uri,
        shell_id: Some(shell_id),
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let escaped_command_id = xml_escape(command_id);
    let body = format!(
        r#"<s:Envelope {NS_DECL_WITH_RSP}>
{header}
  <s:Body>
    <rsp:Signal CommandId="{escaped_command_id}">
      <rsp:Code>{code}</rsp:Code>
    </rsp:Signal>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(
        ACTION_SIGNAL,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build the WMI wildcard `ResourceURI` for `wql_namespace` (`root/cimv2`
/// when `None`).
fn wmi_resource_uri(wql_namespace: Option<&str>) -> Cow<'static, str> {
    match wql_namespace {
        Some(ns) => Cow::Owned(format!(
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/{ns}/*"
        )),
        None => Cow::Borrowed(RESOURCE_URI_WMI),
    }
}

/// Build a WS-Enumeration Enumerate request with a WQL filter (MS-WSMV).
///
/// Used to query WMI classes via WQL (e.g., `SELECT * FROM Win32_Service`).
/// The `wql_namespace` defaults to `root/cimv2` if `None`.
pub(crate) fn enumerate_wql_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    wql_query: &str,
    wql_namespace: Option<&str>,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let resource_uri = wmi_resource_uri(wql_namespace);
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_ENUMERATE,
        resource_uri: &resource_uri,
        shell_id: None,
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let escaped_query = xml_escape(wql_query);
    let body = format!(
        r#"<s:Envelope {NS_DECL_NO_RSP}
  xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
{header}
  <s:Body>
    <n:Enumerate>
      <wsman:OptimizeEnumeration/>
      <wsman:MaxElements>32000</wsman:MaxElements>
      <wsman:Filter Dialect="{WQL_DIALECT}">{escaped_query}</wsman:Filter>
    </n:Enumerate>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(
        ACTION_ENUMERATE,
        message_id,
        body,
        endpoint.session_id.is_some(),
    )
}

/// Build a WS-Enumeration Pull request to continue a WQL enumeration in the
/// default `root/cimv2` namespace.
#[cfg(any(test, feature = "__internal"))]
pub(crate) fn pull_request<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    enumeration_context: &str,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    pull_request_for(
        endpoint,
        enumeration_context,
        None,
        timeout_secs,
        max_envelope_size,
    )
}

/// Build a WS-Enumeration Pull request to continue a WQL enumeration in the
/// given WMI namespace (`root/cimv2` when `None`).
pub(crate) fn pull_request_for<'a>(
    endpoint: impl Into<SoapEndpoint<'a>>,
    enumeration_context: &str,
    wql_namespace: Option<&str>,
    timeout_secs: u64,
    max_envelope_size: u32,
) -> SoapRequest {
    let endpoint = endpoint.into();
    let resource_uri = wmi_resource_uri(wql_namespace);
    let (header, message_id) = build_header_for(&HeaderSpec {
        endpoint,
        action: ACTION_PULL,
        resource_uri: &resource_uri,
        shell_id: None,
        option_set: None,
        timeout_secs,
        max_envelope_size,
    });
    let escaped_ctx = xml_escape(enumeration_context);
    let body = format!(
        r#"<s:Envelope {NS_DECL_NO_RSP}
  xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
{header}
  <s:Body>
    <n:Pull>
      <n:EnumerationContext>{escaped_ctx}</n:EnumerationContext>
      <n:MaxElements>32000</n:MaxElements>
    </n:Pull>
  </s:Body>
</s:Envelope>"#
    );
    SoapRequest::built(ACTION_PULL, message_id, body, endpoint.session_id.is_some())
}

#[cfg(test)]
mod tests;
