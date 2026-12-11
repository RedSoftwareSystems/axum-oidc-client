//! HTTP client construction for axum-oidc-client.
//!
//! This module is the single source of truth for building [`reqwest::Client`]
//! instances used throughout the crate.  All outbound HTTP requests — OIDC
//! discovery, token exchange, and token refresh — go through
//! [`build_http_client`] so that custom CA certificate support is applied
//! uniformly without duplication.
//!
//! # Custom CA certificates
//!
//! When a path is supplied and a reqwest TLS feature is enabled, the PEM file
//! is read from disk, parsed as an X.509 certificate, and added to the client's
//! trust store via [`reqwest::ClientBuilder::add_root_certificate`].  When the
//! `reqwest-rustls-tls` feature is enabled, [`use_rustls_tls()`] is set to
//! guarantee a consistent TLS backend across all call sites.
//!
//! # Disabling certificate verification
//!
//! When `danger_accept_invalid_certs` is enabled and a reqwest TLS feature is
//! active, [`reqwest::ClientBuilder::tls_danger_accept_invalid_certs`] is set.
//! This disables **all** certificate validation, including hostname and expiry
//! checks, and is intended for local development against self-signed providers
//! only.  It takes precedence over any custom CA certificate.
//!
//! # Timeouts
//!
//! reqwest applies no timeout by default, so a provider that accepts the
//! connection and never answers would block a request (and, for JWKS
//! refreshes, every request waiting on the refresh) forever. Every client
//! gets the connect and total timeouts of [`HttpTimeouts`].
//!
//! # Errors
//!
//! [`build_http_client`] returns [`Error::InvalidResponse`] (rather than
//! panicking) when:
//! - A custom CA certificate is configured without a reqwest TLS feature.
//! - `danger_accept_invalid_certs` is enabled without a reqwest TLS feature.
//! - The certificate file cannot be read from the given path.
//! - The file contents cannot be parsed as a PEM-encoded X.509 certificate.
//! - The [`reqwest::ClientBuilder`] fails to produce a client (this is
//!   exceedingly rare but possible if TLS initialisation fails).

use std::time::Duration;

use reqwest::Client;

use crate::errors::Error;

/// Timeouts applied to every outbound HTTP request made by the crate (OIDC
/// discovery, token exchange, token refresh, JWKS fetch and refresh).
///
/// Set them with `OAuthConfigurationBuilder::with_http_timeouts` or
/// `JwtConfigurationBuilder::with_http_timeouts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpTimeouts {
    /// Maximum time to establish a connection. Default: 10 s.
    pub connect: Duration,
    /// Maximum time for a whole request, from connecting until the response
    /// body is read. Default: 30 s.
    pub request: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            request: Duration::from_secs(30),
        }
    }
}

/// Build a [`reqwest::Client`] with optional custom CA trust and optional
/// certificate-verification bypass.
///
/// This is the **only** place in the crate where `reqwest::Client` instances
/// are constructed.  Using it everywhere ensures:
///
/// - Custom CA certificates and the verification bypass are honoured for every
///   outbound request (OIDC discovery, token exchange, token refresh, JWKS).
/// - The TLS backend is consistent: `use_rustls_tls()` is set whenever a
///   custom certificate is provided.
/// - Errors are reported cleanly via [`Error`] instead of panicking.
///
/// # Arguments
///
/// * `custom_ca_cert` – Optional path to a PEM-encoded X.509 CA certificate
///   file.  Pass `None` to build a default client that trusts the system root
///   store.
/// * `danger_accept_invalid_certs` – When `true`, disables all TLS certificate
///   validation.  Intended for local development only; it takes precedence
///   over `custom_ca_cert`.
/// * `timeouts` – Connect and total request timeouts.
///
/// # Errors
///
/// Returns [`Error::InvalidResponse`] if a custom CA certificate or
/// `danger_accept_invalid_certs` is configured without a reqwest TLS feature,
/// if the certificate file cannot be read or parsed, or if the underlying
/// [`reqwest::ClientBuilder::build`] call fails.
///
/// # Examples
///
/// This is an internal helper used by authentication and JWT discovery flows.
pub(crate) fn build_http_client(
    custom_ca_cert: Option<&str>,
    danger_accept_invalid_certs: bool,
    timeouts: HttpTimeouts,
) -> Result<Client, Error> {
    let builder = match custom_ca_cert {
        Some(path) => {
            #[cfg(not(any(
                feature = "reqwest-rustls-tls",
                feature = "reqwest-native-tls",
                feature = "reqwest-native-tls-vendored"
            )))]
            {
                return Err(Error::InvalidResponse(format!(
                    "Custom CA certificate '{path}' requires one reqwest TLS feature: \
                     `reqwest-rustls-tls`, `reqwest-native-tls`, or `reqwest-native-tls-vendored`"
                )));
            }

            #[cfg(any(
                feature = "reqwest-rustls-tls",
                feature = "reqwest-native-tls",
                feature = "reqwest-native-tls-vendored"
            ))]
            build_http_client_with_custom_ca(path)?
        }
        None => reqwest::ClientBuilder::new(),
    };

    #[cfg(any(
        feature = "reqwest-rustls-tls",
        feature = "reqwest-native-tls",
        feature = "reqwest-native-tls-vendored"
    ))]
    let builder = if danger_accept_invalid_certs {
        builder.tls_danger_accept_invalid_certs(true)
    } else {
        builder
    };

    #[cfg(not(any(
        feature = "reqwest-rustls-tls",
        feature = "reqwest-native-tls",
        feature = "reqwest-native-tls-vendored"
    )))]
    if danger_accept_invalid_certs {
        return Err(Error::InvalidResponse(
            "danger_accept_invalid_certs requires one reqwest TLS feature: \
             `reqwest-rustls-tls`, `reqwest-native-tls`, or `reqwest-native-tls-vendored`"
                .to_string(),
        ));
    }

    builder
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.request)
        .build()
        .map_err(|e| Error::InvalidResponse(format!("Failed to build HTTP client: {e}")))
}

#[cfg(any(
    feature = "reqwest-rustls-tls",
    feature = "reqwest-native-tls",
    feature = "reqwest-native-tls-vendored"
))]
fn build_http_client_with_custom_ca(path: &str) -> Result<reqwest::ClientBuilder, Error> {
    let pem = std::fs::read(path).map_err(|e| {
        Error::InvalidResponse(format!(
            "Failed to read custom CA certificate from '{path}': {e}"
        ))
    })?;

    // reqwest's rustls backend defers PEM validation to connection
    // time, so Certificate::from_pem always succeeds regardless of
    // content.  Validate eagerly here: a valid PEM certificate file
    // must contain at least one "-----BEGIN CERTIFICATE-----" block.
    let pem_text = std::str::from_utf8(&pem).unwrap_or("");
    if !pem_text.contains("-----BEGIN CERTIFICATE-----") {
        return Err(Error::InvalidResponse(format!(
            "Failed to parse custom CA certificate from '{path}': \
             no PEM certificate block found"
        )));
    }

    let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
        Error::InvalidResponse(format!(
            "Failed to parse custom CA certificate from '{path}': {e}"
        ))
    })?;

    let builder = reqwest::ClientBuilder::new().add_root_certificate(cert);

    #[cfg(feature = "reqwest-rustls-tls")]
    let builder = builder.use_rustls_tls();

    Ok(builder)
}

/// Convert a `reqwest` error into [`Error::Request`].
///
/// A free function because `Error` is defined in `oidc-session-core`, which has
/// no `reqwest` dependency, so it cannot offer this as a constructor.
pub(crate) fn request_error(err: reqwest::Error) -> Error {
    Error::Request(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_http_client_no_cert() {
        let result = build_http_client(None, false, HttpTimeouts::default());
        assert!(result.is_ok(), "default client should build without error");
    }

    #[test]
    fn test_build_http_client_danger_accept_invalid_certs() {
        let result = build_http_client(None, true, HttpTimeouts::default());

        #[cfg(any(
            feature = "reqwest-rustls-tls",
            feature = "reqwest-native-tls",
            feature = "reqwest-native-tls-vendored"
        ))]
        assert!(
            result.is_ok(),
            "danger flag should build when a TLS feature is enabled"
        );

        #[cfg(not(any(
            feature = "reqwest-rustls-tls",
            feature = "reqwest-native-tls",
            feature = "reqwest-native-tls-vendored"
        )))]
        match result {
            Err(Error::InvalidResponse(msg)) => {
                assert!(
                    msg.contains("danger_accept_invalid_certs"),
                    "error message should mention the flag"
                );
            }
            _ => panic!("danger flag without a TLS feature should return InvalidResponse"),
        }
    }

    #[test]
    fn test_build_http_client_missing_cert_file() {
        let result = build_http_client(
            Some("/nonexistent/path/ca.pem"),
            false,
            HttpTimeouts::default(),
        );
        assert!(
            matches!(result, Err(Error::InvalidResponse(_))),
            "missing cert file should return InvalidResponse"
        );
        if let Err(Error::InvalidResponse(msg)) = result {
            assert!(
                msg.contains("/nonexistent/path/ca.pem"),
                "error message should contain the cert path"
            );
        }
    }

    #[test]
    fn test_build_http_client_invalid_pem() {
        // Write a temp file with plain text content (no PEM headers).
        // The early validation in build_http_client detects the missing
        // "-----BEGIN CERTIFICATE-----" block and returns an error before
        // handing the bytes to reqwest (whose rustls backend would otherwise
        // defer validation to connection time and succeed here).
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().expect("tempfile");
        tmp.write_all(b"not a valid pem certificate")
            .expect("write");
        let path = tmp.path().to_str().expect("path");

        let result = build_http_client(Some(path), false, HttpTimeouts::default());
        assert!(
            matches!(result, Err(Error::InvalidResponse(_))),
            "invalid PEM should return InvalidResponse"
        );
        if let Err(Error::InvalidResponse(msg)) = result {
            assert!(
                msg.contains(path),
                "error message should contain the cert path"
            );
        }
    }

    /// A server that accepts connections and never answers must not hang a
    /// request forever.
    #[tokio::test]
    async fn requests_to_a_silent_server_time_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _accepting = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket); // keep the connection open, never reply
            }
        });

        let client = build_http_client(
            None,
            false,
            HttpTimeouts {
                connect: Duration::from_secs(1),
                request: Duration::from_millis(200),
            },
        )
        .unwrap();

        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://{addr}/")).send(),
        )
        .await
        .expect("the client's own timeout must fire first");

        assert!(result.unwrap_err().is_timeout());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn default_timeouts_are_bounded() {
        let timeouts = HttpTimeouts::default();
        assert_eq!(timeouts.connect, Duration::from_secs(10));
        assert_eq!(timeouts.request, Duration::from_secs(30));
    }
}
