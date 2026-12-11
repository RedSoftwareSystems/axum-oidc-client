//! Client authentication at the token endpoint (RFC 6749 §2.3.1), and how
//! its error responses (RFC 6749 §5.2) are classified.

use reqwest::RequestBuilder;

use crate::authentication::ClientAuthMethod;
use crate::errors::Error;

/// Authenticate a token-endpoint request as `client_id`.
///
/// - `SecretBasic` with a client secret: HTTP Basic, where the client id and
///   secret are each `application/x-www-form-urlencoded` before being joined
///   with `:` and base64-encoded, as RFC 6749 §2.3.1 requires.
/// - `SecretPost`: no `Authorization` header; the caller adds `client_id` and
///   `client_secret` to the form with [`client_auth_params`].
/// - Without a secret (public client): no `Authorization` header; the caller
///   adds the `client_id` form parameter with [`client_auth_params`].
pub(crate) fn apply_client_auth(
    request: RequestBuilder,
    client_id: &str,
    client_secret: &str,
    method: ClientAuthMethod,
) -> RequestBuilder {
    if client_secret.is_empty() || method == ClientAuthMethod::SecretPost {
        return request;
    }
    request.basic_auth(
        form_urlencode(client_id),
        Some(form_urlencode(client_secret)),
    )
}

/// Form parameters that identify and authenticate the client at the token
/// endpoint for `method`.
///
/// `client_id` is always included (public clients identify themselves this
/// way). `client_secret` is added for [`ClientAuthMethod::SecretPost`] when a
/// secret is set; for [`ClientAuthMethod::SecretBasic`] it travels in the
/// `Authorization` header instead.
pub(crate) fn client_auth_params<'a>(
    method: ClientAuthMethod,
    client_id: &'a str,
    client_secret: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut params = vec![("client_id", client_id)];
    if method == ClientAuthMethod::SecretPost && !client_secret.is_empty() {
        params.push(("client_secret", client_secret));
    }
    params
}

/// `application/x-www-form-urlencoded` encoding of a single value.
fn form_urlencode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                encoded.push(byte as char)
            }
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// Error codes that report a client misconfiguration (wrong credentials,
/// grant not allowed, redirect URI not registered) rather than a bad
/// authorization code or a dead refresh token.
const CLIENT_ERROR_CODES: &[&str] = &[
    // RFC 6749 §5.2
    "invalid_client",
    "unauthorized_client",
    "unsupported_grant_type",
    // GitHub
    "incorrect_client_credentials",
    "redirect_uri_mismatch",
    // Slack (also Salesforce: `invalid_client_id`)
    "invalid_client_id",
    "bad_client_secret",
    "bad_redirect_uri",
    "oauth_authorization_url_mismatch",
    "invalid_grant_type",
    "pkce_not_allowed",
];

/// Error codes, sent with status `200`, that mean the authorization code or
/// the refresh token is dead: the login must start again.
///
/// Only these are treated like a `400`. Any other code in a `200` body
/// (client misconfiguration, Slack's `ratelimited` / `internal_error`, codes
/// not known here) is treated as a provider failure, so a refresh keeps the
/// session instead of logging the user out.
const DEAD_GRANT_CODES: &[&str] = &[
    // RFC 6749 §5.2
    "invalid_grant",
    // GitHub
    "bad_verification_code",
    "bad_refresh_token",
    "unverified_user_email",
    // Slack
    "invalid_code",
    "invalid_code_verifier",
    "invalid_refresh_token",
    "token_revoked",
    "token_expired",
];

/// The `error` member of a token-endpoint error body, when `body` is a JSON
/// object with a string `error`.
fn error_code(body: &serde_json::Value) -> Option<&str> {
    body.get("error")?.as_str()
}

/// Whether `body` is a token-endpoint error about the client rather than the
/// grant (see [`CLIENT_ERROR_CODES`]).
pub(crate) fn is_client_error(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .as_ref()
        .and_then(error_code)
        .is_some_and(|code| CLIENT_ERROR_CODES.contains(&code))
}

/// A token-endpoint error sent with status `200`.
///
/// GitHub (`{"error":"bad_refresh_token",…}`) and Slack
/// (`{"ok":false,"error":"invalid_code"}`) answer token requests with
/// `200 OK` and an error body. A `200` body that is a JSON object without
/// `access_token` and with a string `error` (or `"ok": false`) is such an
/// error:
/// - a code meaning the code or refresh token is dead ([`DEAD_GRANT_CODES`])
///   becomes [`Error::BadRequest`], as a real `400` would;
/// - any other code becomes [`Error::BadGateway`], a provider failure.
///
/// `None` for anything else (a token response, or a body that is not JSON,
/// left to the caller's decoding).
pub(crate) fn error_in_ok_body(body: &str) -> Option<Error> {
    let value = serde_json::from_str::<serde_json::Value>(body).ok()?;
    if value.get("access_token").is_some() {
        return None;
    }
    let code = error_code(&value);
    let not_ok = value.get("ok") == Some(&serde_json::Value::Bool(false));
    if code.is_none() && !not_ok {
        return None;
    }
    let summary = error_summary(code, &value);
    if code.is_some_and(|code| DEAD_GRANT_CODES.contains(&code)) {
        return Some(Error::BadRequest(summary));
    }
    Some(Error::BadGateway(summary))
}

/// Longest `error_description` kept from a `200` error body, in characters.
const MAX_DESCRIPTION_CHARS: usize = 256;

/// What the error keeps of a `200` error body (and what ends up in the logs):
/// `error` and a capped `error_description`, re-serialised as single-line
/// JSON, so a large or multi-line body cannot flood or forge log lines.
fn error_summary(code: Option<&str>, value: &serde_json::Value) -> String {
    let description = value
        .get("error_description")
        .and_then(serde_json::Value::as_str)
        .map(|text| text.chars().take(MAX_DESCRIPTION_CHARS).collect::<String>());
    serde_json::json!({ "error": code, "error_description": description }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ok_body_with_a_dead_grant_code_is_a_bad_request() {
        for code in DEAD_GRANT_CODES {
            let body = format!(r#"{{"error":"{code}","error_description":"x"}}"#);
            let Some(Error::BadRequest(summary)) = error_in_ok_body(&body) else {
                panic!("{code}: dead grant");
            };
            let value: serde_json::Value = serde_json::from_str(&summary).unwrap();
            assert_eq!(value["error"], *code);
            assert_eq!(value["error_description"], "x");
        }
        let slack = r#"{"ok":false,"error":"invalid_refresh_token"}"#;
        assert!(matches!(
            error_in_ok_body(slack),
            Some(Error::BadRequest(_))
        ));
    }

    #[test]
    fn an_ok_body_with_any_other_code_is_a_provider_failure() {
        let other = [
            "ratelimited",
            "internal_error",
            "temporarily_unavailable",
            "some_future_code",
        ];
        for code in CLIENT_ERROR_CODES.iter().chain(other.iter()) {
            let body = format!(r#"{{"error":"{code}"}}"#);
            assert!(
                matches!(error_in_ok_body(&body), Some(Error::BadGateway(_))),
                "{code}"
            );
        }
        for body in [r#"{"ok":false}"#, r#"{"ok":false,"error":{"code":1}}"#] {
            assert!(
                matches!(error_in_ok_body(body), Some(Error::BadGateway(_))),
                "{body}"
            );
        }
    }

    /// The error keeps `error` and a capped `error_description` on one line:
    /// a pretty-printed or huge body does not reach the logs as is.
    #[test]
    fn the_error_keeps_a_single_line_summary_of_the_body() {
        let long = "x".repeat(10_000);
        let body = format!(
            "{{\n  \"error\": \"bad_refresh_token\",\n  \"error_description\": \"line1\\nline2 {long}\",\n  \"extra\": \"{long}\"\n}}"
        );

        let Some(Error::BadRequest(summary)) = error_in_ok_body(&body) else {
            panic!("dead grant");
        };

        assert!(!summary.contains('\n'), "{summary}");
        assert!(summary.len() < 400, "{}", summary.len());
        assert!(!is_client_error(&summary));
        let value: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(value["error"], "bad_refresh_token");
        assert!(
            value["error_description"]
                .as_str()
                .unwrap()
                .starts_with("line1\nline2")
        );
    }

    #[test]
    fn client_error_codes_are_client_errors() {
        for code in CLIENT_ERROR_CODES {
            assert!(
                is_client_error(&format!(r#"{{"error":"{code}"}}"#)),
                "{code}"
            );
        }
    }

    #[test]
    fn token_responses_and_other_bodies_are_not_errors() {
        for body in [
            r#"{"access_token":"a","token_type":"Bearer"}"#,
            // A member named `error` next to a token is not an error response.
            r#"{"access_token":"a","token_type":"Bearer","error":"x"}"#,
            // `error` that is not a string (e.g. an object).
            r#"{"error":{"message":"x","code":190}}"#,
            r#"{"error":null}"#,
            r#"{"ok":true,"access_token":"a","token_type":"bot"}"#,
            r#"{"ok":true}"#,
            "access_token=a&token_type=bearer",
            "",
            r#"["error"]"#,
        ] {
            assert!(error_in_ok_body(body).is_none(), "{body}");
        }
    }

    #[test]
    fn grant_errors_are_not_client_errors() {
        for body in [
            r#"{"error":"invalid_grant"}"#,
            r#"{"error":"bad_refresh_token"}"#,
            r#"{"error":{"code":"invalid_client"}}"#,
            "invalid_client",
        ] {
            assert!(!is_client_error(body), "{body}");
        }
    }

    fn authorization(
        method: ClientAuthMethod,
        client_id: &str,
        client_secret: &str,
    ) -> Option<String> {
        let request = apply_client_auth(
            reqwest::Client::new().post("http://localhost/token"),
            client_id,
            client_secret,
            method,
        )
        .build()
        .unwrap();
        request
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .map(|value| value.to_str().unwrap().to_string())
    }

    #[test]
    fn credentials_are_form_urlencoded_before_base64() {
        let header = authorization(ClientAuthMethod::SecretBasic, "my client", "s%e+c:r/t")
            .expect("basic auth");
        // Same header as Basic over the pre-encoded pair.
        let expected = reqwest::Client::new()
            .post("http://localhost/token")
            .basic_auth("my+client", Some("s%25e%2Bc%3Ar%2Ft"))
            .build()
            .unwrap();
        assert_eq!(header, expected.headers()[reqwest::header::AUTHORIZATION]);
    }

    #[test]
    fn public_clients_send_no_authorization_header() {
        assert_eq!(
            authorization(ClientAuthMethod::SecretBasic, "public-client", ""),
            None
        );
        assert_eq!(
            authorization(ClientAuthMethod::SecretPost, "public-client", ""),
            None
        );
    }

    #[test]
    fn secret_post_sends_no_authorization_header() {
        assert_eq!(
            authorization(ClientAuthMethod::SecretPost, "client", "secret"),
            None
        );
    }

    #[test]
    fn client_auth_params_identify_the_client() {
        assert_eq!(
            client_auth_params(ClientAuthMethod::SecretBasic, "client", "secret"),
            vec![("client_id", "client")]
        );
        assert_eq!(
            client_auth_params(ClientAuthMethod::SecretPost, "client", "secret"),
            vec![("client_id", "client"), ("client_secret", "secret")]
        );
        assert_eq!(
            client_auth_params(ClientAuthMethod::SecretPost, "public", ""),
            vec![("client_id", "public")]
        );
    }

    #[test]
    fn unreserved_characters_are_kept() {
        assert_eq!(form_urlencode("Az09*-._"), "Az09*-._");
    }
}
