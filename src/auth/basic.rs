// HTTP Basic authentication transport for WinRM.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use zeroize::Zeroizing;

use crate::auth::AuthTransport;
use crate::error::WinrmError;

/// Basic authentication transport.
///
/// Sends credentials as a base64-encoded `Authorization: Basic` header on
/// every request. Only safe over HTTPS. The pre-formatted `Basic <b64>` header
/// value is kept in a [`Zeroizing`] buffer so it is wiped on drop and never
/// re-allocated per request.
pub(crate) struct BasicAuth {
    pub(crate) auth_header: Zeroizing<String>,
    /// Largest response body read (see `transport::max_response_bytes`).
    pub(crate) max_response_bytes: usize,
}

impl BasicAuth {
    /// Create a new `BasicAuth` from username and password, reading
    /// response bodies up to `max_response_bytes`.
    ///
    /// Rejects a `:` in `username` per RFC 7617 §2 (the colon separates
    /// user-id from password in Basic auth).
    pub(crate) fn new(
        username: &str,
        password: &str,
        max_response_bytes: usize,
    ) -> Result<Self, WinrmError> {
        const PREFIX: &str = "Basic ";
        if username.contains(':') {
            return Err(WinrmError::Config(
                "Basic auth username must not contain ':' (RFC 7617 section 2)".into(),
            ));
        }
        // Build "user:pass" and "Basic <base64>" directly inside Zeroizing
        // buffers sized to their exact final lengths so no unwiped copy or
        // reallocation residue lingers in memory.
        let raw_len = username
            .len()
            .saturating_add(1)
            .saturating_add(password.len());
        let mut raw = Zeroizing::new(String::with_capacity(raw_len));
        raw.push_str(username);
        raw.push(':');
        raw.push_str(password);
        let b64_len = base64::encoded_len(raw.len(), true).ok_or_else(|| {
            WinrmError::Config("Basic auth credentials exceed maximum length".into())
        })?;
        let mut auth_header =
            Zeroizing::new(String::with_capacity(PREFIX.len().saturating_add(b64_len)));
        auth_header.push_str(PREFIX);
        B64.encode_string(raw.as_bytes(), &mut auth_header);
        Ok(Self {
            auth_header,
            max_response_bytes,
        })
    }
}

impl AuthTransport for BasicAuth {
    async fn send_authenticated(
        &self,
        http: &reqwest::Client,
        url: &str,
        body: String,
    ) -> Result<String, WinrmError> {
        let resp = http
            .post(url)
            .header(CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            .header(
                AUTHORIZATION,
                crate::auth::authorization_value(&self.auth_header)?,
            )
            .body(body)
            .send()
            .await
            .map_err(crate::auth::send_error)?;

        let status = resp.status();
        let body = crate::auth::read_text_capped(resp, self.max_response_bytes).await?;
        if !status.is_success() {
            return Err(crate::auth::error_for_status(
                status.as_u16(),
                &body,
                || format!("HTTP {status} from WinRM: {}", crate::auth::excerpt(&body)),
            ));
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn new_encodes_credentials_base64() {
        let auth = BasicAuth::new("admin", "p@ss:word", 1 << 20).unwrap();
        let b64 = auth.auth_header.strip_prefix("Basic ").unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        assert_eq!(decoded, b"admin:p@ss:word");
    }

    #[test]
    fn new_rejects_colon_in_username() {
        let err = BasicAuth::new("adm:in", "pass", 1 << 20)
            .err()
            .expect("colon in username must be rejected");
        assert!(
            matches!(&err, WinrmError::Config(m) if m.contains("RFC 7617")),
            "expected Config error, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn send_success_returns_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("Authorization", "Basic YWRtaW46cGFzcw=="))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ok/>"))
            .mount(&server)
            .await;

        let http = crate::transport::test_http_client();
        let auth = BasicAuth::new("admin", "pass", 1 << 20).unwrap();
        let result = auth
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await;
        assert_eq!(result.unwrap(), "<ok/>");
    }

    #[tokio::test]
    async fn send_403_keeps_its_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden"))
            .mount(&server)
            .await;

        let http = crate::transport::test_http_client();
        let auth = BasicAuth::new("user", "wrong", 1 << 20).unwrap();
        let err = auth
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await
            .unwrap_err();
        assert!(
            matches!(err, WinrmError::HttpStatus { status: 403, .. }),
            "expected HttpStatus, got: {err}"
        );
    }

    #[tokio::test]
    async fn send_401_is_the_refusal_of_the_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
            .mount(&server)
            .await;

        let http = crate::transport::test_http_client();
        let auth = BasicAuth::new("user", "wrong", 1 << 20).unwrap();
        let err = auth
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, WinrmError::AuthRejected(m) if m.starts_with("HTTP 401")),
            "expected AuthRejected, got: {err}"
        );
    }

    #[tokio::test]
    async fn send_500_with_soap_fault_returns_soap_error() {
        let server = MockServer::start().await;
        let fault_body = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
          <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code>
          <s:Reason><s:Text>boom</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_string(fault_body))
            .mount(&server)
            .await;

        let http = crate::transport::test_http_client();
        let auth = BasicAuth::new("user", "pass", 1 << 20).unwrap();
        let err = auth
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await
            .unwrap_err();
        assert!(
            matches!(err, WinrmError::Soap(_)),
            "expected Soap error, got: {err}"
        );
    }

    #[tokio::test]
    async fn send_500_without_soap_fault_keeps_its_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Error"))
            .mount(&server)
            .await;

        let http = crate::transport::test_http_client();
        let auth = BasicAuth::new("user", "pass", 1 << 20).unwrap();
        let err = auth
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await
            .unwrap_err();
        assert!(
            matches!(err, WinrmError::HttpStatus { status: 500, .. }),
            "expected HttpStatus, got: {err}"
        );
    }

    #[tokio::test]
    async fn send_refuses_a_body_over_the_cap() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("b".repeat(65)))
            .mount(&server)
            .await;
        let http = crate::transport::test_http_client();
        let err = BasicAuth::new("user", "pass", 64)
            .unwrap()
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("exceeds 64 bytes"), "{err}");
    }

    /// An error answer is quoted in part: the first 512 characters and the
    /// size, not the whole body.
    #[tokio::test]
    async fn send_error_quotes_an_excerpt_of_the_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(403).set_body_string("d".repeat(2000)))
            .mount(&server)
            .await;
        let http = crate::transport::test_http_client();
        let err = BasicAuth::new("user", "pass", 1 << 20)
            .unwrap()
            .send_authenticated(&http, &server.uri(), "<soap/>".into())
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("[2000 bytes in total]"), "{msg}");
        assert!(!msg.contains(&"d".repeat(513)), "whole body quoted");
    }
}
