//! Tower [`Layer`] and [`Service`] for JWT validation on every request.
//!
//! # Overview
//!
//! [`JwtLayer<C>`] is a Tower middleware that:
//!
//! 1. Extracts the `Authorization: Bearer <token>` header from every request.
//! 2. Decodes and validates the token against the supplied
//!    [`JwtConfiguration<C>`].
//! 3. Inserts the decoded claims as a request extension so downstream handlers
//!    can extract them with [`JwtClaims<C>`](crate::jwt::JwtClaims).
//!
//! Requests **without** a `Bearer` token, or with an invalid token, are not
//! rejected by the layer — the extension is simply absent.  Handlers that
//! require authentication should use [`JwtClaims<C>`](crate::jwt::JwtClaims) directly (which returns
//! `401` when the extension is missing) or the optional variant
//! [`OptionalJwtClaims<C>`](crate::jwt::OptionalJwtClaims) for public routes that can optionally present
//! personalised content.
//!
//! # Nested layers
//!
//! Claims are stored as an extension keyed by the type `C` only. Each layer
//! first removes any `C` already present, so when several `JwtLayer<C>` with
//! the same claims type wrap a route, the **innermost** one decides: a token it
//! rejects reaches the handler without claims, even if an outer layer (for
//! example one with a different audience) accepted it. Layers with different
//! claims types do not affect each other.
//!
//! # Examples
//!
//! ```rust,no_run
//! use axum::{Router, routing::get, response::IntoResponse};
//! use axum_oidc_client::jwt::{
//!     JwtLayer, JwtConfigurationBuilder, Algorithm, DecodingKey, OidcClaims,
//! };
//! use axum_oidc_client::jwt::{JwtClaims, OptionalJwtClaims};
//! use std::sync::Arc;
//!
//! async fn protected(JwtClaims(claims): JwtClaims<OidcClaims>) -> impl IntoResponse {
//!     format!("Hello, {}!", claims.sub)
//! }
//!
//! async fn public(OptionalJwtClaims(claims): OptionalJwtClaims<OidcClaims>) -> impl IntoResponse {
//!     match claims {
//!         Some(c) => format!("Hello, {}!", c.sub),
//!         None    => "Hello, anonymous!".to_string(),
//!     }
//! }
//!
//! # async fn example() -> Result<(), axum_oidc_client::errors::Error> {
//! let key = DecodingKey::from_secret(b"my-secret").expect("non-empty secret");
//! let config = JwtConfigurationBuilder::<OidcClaims>::new()
//!     .with_decoding_key(key)
//!     .with_algorithm(Algorithm::HS256)
//!     .with_audience(vec!["my-client-id".to_string()])
//!     .with_expected_issuer("https://issuer.example.com")
//!     .build()?;
//!
//! let app: Router<()> = Router::new()
//!     .route("/protected", get(protected))
//!     .route("/public",    get(public))
//!     .layer(JwtLayer::new(Arc::new(config)));
//! # Ok(())
//! # }
//! ```

use std::marker::PhantomData;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::{body::Body, http::Request, response::Response};
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use tower::{Layer, Service};

use crate::jwt::configuration::JwtConfiguration;

// ── JwtLayer ──────────────────────────────────────────────────────────────────

/// Tower [`Layer`] that validates Bearer JWTs on every request.
///
/// Wrap your router with this layer; downstream handlers access the decoded
/// claims via the [`JwtClaims<C>`](crate::jwt::JwtClaims) extractor.
///
/// See the [module-level documentation](self) for a complete example.
#[derive(Clone)]
pub struct JwtLayer<C>
where
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    config: Arc<JwtConfiguration<C>>,
}

impl<C> JwtLayer<C>
where
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    /// Create a new [`JwtLayer`] from a shared [`JwtConfiguration`].
    pub fn new(config: Arc<JwtConfiguration<C>>) -> Self {
        Self { config }
    }
}

impl<S, C> Layer<S> for JwtLayer<C>
where
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    type Service = JwtMiddleware<S, C>;

    fn layer(&self, inner: S) -> Self::Service {
        JwtMiddleware {
            inner,
            config: self.config.clone(),
        }
    }
}

// ── JwtMiddleware ─────────────────────────────────────────────────────────────

/// Tower [`Service`] produced by [`JwtLayer`].
///
/// You will not normally interact with this type directly; use [`JwtLayer`]
/// to wrap your router instead.
#[derive(Clone)]
pub struct JwtMiddleware<S, C>
where
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    inner: S,
    config: Arc<JwtConfiguration<C>>,
}

impl<S, C> Service<Request<Body>> for JwtMiddleware<S, C>
where
    S: Service<Request<Body>, Response = Response> + Send + Clone + 'static,
    S::Future: Send + 'static,
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        let config = self.config.clone();
        // Call the instance `poll_ready` was called on, which holds any
        // reserved capacity (e.g. a `ConcurrencyLimit` permit), and keep a
        // fresh clone for the next request. Calling a clone instead would
        // use a service that was never polled ready.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            // Claims are keyed by type only. Drop any `C` an outer
            // `JwtLayer<C>` inserted, so this layer's verdict is the one
            // downstream extractors see: a token this layer rejects must not
            // reach the handler with the outer layer's claims.
            request.extensions_mut().remove::<C>();
            request.extensions_mut().remove::<JwtKeysUnavailable<C>>();

            // Extract the Bearer token from the Authorization header.
            if let Some(token) = bearer_token(request.headers()) {
                // Attempt to decode.  On success inject the claims; on failure
                // leave the extension absent — the extractor decides whether to
                // reject the request. When the key set itself is unavailable,
                // record that, so the extractor can answer 503 instead of 401.
                match decode_with_config::<C>(&token, &config).await {
                    Ok(claims) => {
                        request.extensions_mut().insert(claims);
                    }
                    Err(DecodeError::KeysUnavailable(err)) => {
                        // The JWKS store logs the outage at `warn`.
                        tracing::debug!(error = %err, "Bearer token not verified: no usable key set");
                        request
                            .extensions_mut()
                            .insert(JwtKeysUnavailable::<C>::default());
                    }
                    Err(DecodeError::Invalid(err)) => {
                        tracing::debug!(error = %err, "Bearer token rejected");
                    }
                }
            }

            inner.call(request).await
        })
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// Extract the raw token string from `Authorization: Bearer <token>`.
///
/// The scheme is case-insensitive (RFC 7235 §2.1) and may be followed by
/// several spaces.
pub(crate) fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.trim_start().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

/// Decode a JWT using the provided [`JwtConfiguration`].
///
/// When the configuration was built from a JWKS:
/// 1. The token is verified against the cached signing keys: the key whose
///    `kid` matches the token's `kid`, or — for tokens without a `kid` — every
///    key compatible with the configured algorithm.
/// 2. If no cached key matches, or every candidate rejected the signature, the
///    JWKS is refreshed (single-flight, throttled) and the fresh set is tried.
///    Other failures (expired token, wrong audience, …) never trigger a
///    refresh.
/// 3. If the refresh fails, the result from the cached keys is returned.
///
/// This handles providers rotating their signing keys (the cached set no
/// longer contains the key that signed the token) without trusting an
/// unrelated key for an unknown `kid`.
async fn decode_with_config<C>(token: &str, config: &JwtConfiguration<C>) -> Result<C, DecodeError>
where
    C: DeserializeOwned,
{
    use crate::errors::Error;

    // ── Static key (no JWKS) — straight decode, no refresh logic needed ───────
    let Some(store) = &config.jwks else {
        return jsonwebtoken::decode::<C>(token, &config.decoding_key, &config.validation)
            .map(|td| td.claims)
            .map_err(|e| Error::InvalidResponse(format!("JWT validation failed: {e}")).into());
    };

    // Read only the header to extract the kid — no claims deserialisation needed
    // at this step, which avoids any schema-mismatch errors on the partial parse.
    let header = jsonwebtoken::decode_header(token)
        .map_err(|e| Error::InvalidResponse(format!("JWT header decode failed: {e}")))?;
    let kid = header.kid.as_deref();
    let Some(&algorithm) = config.validation.algorithms.first() else {
        return Err(Error::InvalidResponse(
            "JWT validation has no algorithm configured".to_string(),
        )
        .into());
    };

    let current = store
        .current_or_refresh()
        .await
        .map_err(DecodeError::KeysUnavailable)?;
    let cached = try_decode_with_keys::<C>(token, &current.signing_keys(kid, algorithm), config);
    let first_error = match cached {
        Ok(claims) => return Ok(claims),
        Err(KeyedDecodeError::Other(err)) => return Err(err.into()),
        Err(KeyedDecodeError::NoKeyVerified(err)) => err,
    };

    tracing::debug!(
        kid = ?kid,
        "no cached key verified the token; attempting JWKS refresh"
    );
    match store.refresh().await {
        Some(Ok(fresh)) if !Arc::ptr_eq(&fresh, &current) => {
            tracing::debug!(
                kid = ?kid,
                jwks_uri = ?config.jwks_uri,
                "JWKS refreshed; retrying decode with fresh key set"
            );
            try_decode_with_keys::<C>(token, &fresh.signing_keys(kid, algorithm), config)
                .map_err(|err| err.into_error().into())
        }
        // Throttled (same set) or no endpoint: the cached result stands.
        Some(Ok(_)) | None => Err(first_error.into()),
        Some(Err(refresh_err)) => {
            // The store already logged the failed fetch at `warn`.
            tracing::debug!(
                error = %refresh_err,
                "JWKS refresh failed; keeping the result from the cached keys"
            );
            Err(first_error.into())
        }
    }
}

/// Why [`decode_with_config`] did not produce claims.
enum DecodeError {
    /// No usable key set: the cached set is stale, past its grace period, and
    /// could not be refreshed. Not the token's fault (answered with 503).
    KeysUnavailable(crate::errors::Error),
    /// The token is malformed, not signed by a known key, or fails
    /// validation (answered with 401).
    Invalid(crate::errors::Error),
}

impl From<crate::errors::Error> for DecodeError {
    fn from(err: crate::errors::Error) -> Self {
        Self::Invalid(err)
    }
}

/// Request extension set by [`JwtLayer<C>`] when a Bearer token could not be
/// verified because no usable JWKS key set was available. Keyed by the
/// claims type, like the claims themselves, so nested layers do not see each
/// other's marker. [`JwtClaims<C>`](crate::jwt::JwtClaims) answers `503`
/// when it is present.
pub(crate) struct JwtKeysUnavailable<C>(PhantomData<fn() -> C>);

impl<C> Default for JwtKeysUnavailable<C> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<C> Clone for JwtKeysUnavailable<C> {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Why a token could not be decoded with a list of candidate keys.
enum KeyedDecodeError {
    /// No candidate key, or every candidate rejected the signature: a JWKS
    /// refresh may help.
    NoKeyVerified(crate::errors::Error),
    /// The signature verified (or the token is malformed) but validation
    /// failed, e.g. expired or wrong audience: a refresh cannot help.
    Other(crate::errors::Error),
}

impl KeyedDecodeError {
    fn into_error(self) -> crate::errors::Error {
        match self {
            Self::NoKeyVerified(err) | Self::Other(err) => err,
        }
    }
}

fn try_decode_with_keys<C>(
    token: &str,
    keys: &[jsonwebtoken::DecodingKey],
    config: &JwtConfiguration<C>,
) -> Result<C, KeyedDecodeError>
where
    C: DeserializeOwned,
{
    use crate::errors::Error;
    use jsonwebtoken::errors::ErrorKind;

    let mut last_error = Error::InvalidResponse("no JWKS key matches the token".to_string());
    for key in keys {
        match jsonwebtoken::decode::<C>(token, key, &config.validation) {
            Ok(data) => return Ok(data.claims),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::InvalidSignature | ErrorKind::InvalidKeyFormat
                ) =>
            {
                last_error = Error::InvalidResponse(format!("JWT validation failed: {err}"));
            }
            Err(err) => {
                return Err(KeyedDecodeError::Other(Error::InvalidResponse(format!(
                    "JWT validation failed: {err}"
                ))));
            }
        }
    }
    Err(KeyedDecodeError::NoKeyVerified(last_error))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::configuration::JwtConfigurationBuilder;
    use crate::jwt::jwt_decoder::{Algorithm, DecodingKey, EncodingKey};
    use crate::jwt::oidc::OidcClaims;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::IntoResponse;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn make_token(sub: &str, secret: &[u8]) -> String {
        make_token_for(sub, secret, "https://example.com", "test-client")
    }

    fn make_token_for(sub: &str, secret: &[u8], iss: &str, aud: &str) -> String {
        let claims = OidcClaims {
            sub: sub.to_string(),
            iss: iss.to_string(),
            aud: vec![aud.to_string()],
            exp: now() + 3600,
            iat: now(),
            nbf: None,
            jti: None,
            nonce: None,
            azp: None,
            at_hash: None,
            c_hash: None,
            auth_time: None,
            email: None,
            email_verified: None,
            name: None,
            given_name: None,
            family_name: None,
            picture: None,
            locale: None,
            zoneinfo: None,
            extra: Default::default(),
        };
        let key = EncodingKey::from_secret(secret).expect("non-empty secret");
        jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key).unwrap()
    }

    fn config(secret: &[u8]) -> Arc<JwtConfiguration<OidcClaims>> {
        let cfg = JwtConfigurationBuilder::<OidcClaims>::new()
            .with_decoding_key(DecodingKey::from_secret(secret).expect("non-empty secret"))
            .with_algorithm(Algorithm::HS256)
            .with_audience(vec!["test-client".to_string()])
            .with_expected_issuer("https://example.com")
            .with_exp_validation(true)
            .build()
            .unwrap();
        Arc::new(cfg)
    }

    fn oct_jwks(kid: &str, secret: &[u8]) -> String {
        use base64::Engine as _;
        let k = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
        format!(r#"{{"keys":[{{"kty":"oct","kid":"{kid}","k":"{k}"}}]}}"#)
    }

    /// Public P-256 coordinates from RFC 7515 Appendix A.3.
    const EC_PUB_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const EC_PUB_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

    fn ec_key() -> String {
        format!(r#"{{"kty":"EC","crv":"P-256","x":"{EC_PUB_X}","y":"{EC_PUB_Y}"}}"#)
    }

    fn make_token_with_kid(kid: &str, secret: &[u8]) -> String {
        let token = make_token("user-1", secret);
        let claims = jsonwebtoken::dangerous::insecure_decode::<OidcClaims>(&token)
            .expect("decode own token")
            .claims;
        let mut header = jsonwebtoken::Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        let key = EncodingKey::from_secret(secret).expect("non-empty secret");
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    #[tokio::test]
    async fn test_rotated_jwks_is_persisted_and_refreshes_are_throttled() {
        let mut server = mockito::Server::new_async().await;
        let initial = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(oct_jwks("old", b"old-secret"))
            .create_async()
            .await;

        let cfg = Arc::new(
            JwtConfigurationBuilder::<OidcClaims>::new()
                .with_algorithm(Algorithm::HS256)
                .with_jwks_uri(&format!("{}/jwks", server.url()))
                .await
                .expect("initial JWKS fetch")
                .with_audience(vec!["test-client".to_string()])
                .with_expected_issuer("https://example.com")
                .build()
                .unwrap(),
        );
        initial.remove_async().await;

        // The provider rotates its key.
        let rotated = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(oct_jwks("new", b"new-secret"))
            .expect_at_least(0)
            .create_async()
            .await;

        let token = make_token_with_kid("new", b"new-secret");
        for _ in 0..3 {
            assert!(decode_with_config(&token, &cfg).await.is_ok());
        }
        // Tokens with unknown kids must not trigger more fetches.
        for i in 0..5 {
            let bogus = make_token_with_kid(&format!("bogus-{i}"), b"whatever");
            assert!(decode_with_config(&bogus, &cfg).await.is_err());
        }

        rotated.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn mixed_key_types_without_kid_uses_the_compatible_key() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(
            r#"{{"keys":[{},{}]}}"#,
            ec_key(),
            oct_key(None, b"secret", "")
        );
        let (cfg, _initial) = jwks_config(&mut server, body).await;

        // No `kid`: every compatible key is tried. The EC key comes first and
        // must not abort verification of the oct key.
        let token = make_token("user-1", b"secret");
        assert!(decode_with_config(&token, &cfg).await.is_ok());
    }

    #[tokio::test]
    async fn try_decode_with_keys_skips_keys_of_the_wrong_family() {
        let ec = DecodingKey::from_ec_components(EC_PUB_X, EC_PUB_Y).expect("valid EC key");
        let oct = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let keys = [ec, oct];
        let cfg = config(b"secret");
        let token = make_token("user-1", b"secret");

        assert!(
            try_decode_with_keys::<OidcClaims>(&token, &keys, &cfg).is_ok(),
            "an incompatible key must not abort the loop"
        );
    }

    /// Router with one route that requires `JwtClaims<OidcClaims>`.
    fn protected_router(cfg: Arc<JwtConfiguration<OidcClaims>>) -> axum::Router {
        async fn handler(
            crate::jwt::JwtClaims(claims): crate::jwt::JwtClaims<OidcClaims>,
        ) -> String {
            claims.sub
        }
        axum::Router::new()
            .route("/", axum::routing::get(handler))
            .layer(JwtLayer::new(cfg))
    }

    fn bearer(token: &str) -> Request<Body> {
        Request::builder()
            .uri("/")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn unavailable_key_set_answers_503() {
        let mut server = mockito::Server::new_async().await;
        let initial = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(oct_jwks("k1", b"secret"))
            .create_async()
            .await;
        let cfg = Arc::new(
            JwtConfigurationBuilder::<OidcClaims>::new()
                .with_algorithm(Algorithm::HS256)
                .with_jwks_uri(&format!("{}/jwks", server.url()))
                .await
                .expect("initial JWKS fetch")
                .with_audience(vec!["test-client".to_string()])
                .with_expected_issuer("https://example.com")
                .with_jwks_min_refresh_interval(Duration::ZERO)
                .with_jwks_max_age(Duration::from_millis(1))
                .with_jwks_stale_grace(Duration::ZERO)
                .build()
                .unwrap(),
        );
        initial.remove_async().await;
        // The provider goes down.
        server
            .mock("GET", "/jwks")
            .with_status(500)
            .expect_at_least(1)
            .create_async()
            .await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        let token = make_token_with_kid("k1", b"secret");
        let resp = protected_router(cfg).oneshot(bearer(&token)).await.unwrap();

        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a valid token that cannot be verified because of an outage is not a 401"
        );
    }

    #[tokio::test]
    async fn bad_signature_with_a_fresh_key_set_is_still_401() {
        let mut server = mockito::Server::new_async().await;
        let (cfg, _initial) = jwks_config(&mut server, oct_jwks("k1", b"secret")).await;

        let forged = make_token_with_kid("k1", b"wrong-secret");
        let resp = protected_router(cfg)
            .oneshot(bearer(&forged))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()[header::WWW_AUTHENTICATE],
            r#"Bearer error="invalid_token""#
        );
    }

    #[tokio::test]
    async fn stale_key_set_rejects_token_signed_by_removed_key() {
        let mut server = mockito::Server::new_async().await;
        let initial = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(oct_jwks("old", b"old-secret"))
            .create_async()
            .await;

        let cfg = Arc::new(
            JwtConfigurationBuilder::<OidcClaims>::new()
                .with_algorithm(Algorithm::HS256)
                .with_jwks_uri(&format!("{}/jwks", server.url()))
                .await
                .expect("initial JWKS fetch")
                .with_audience(vec!["test-client".to_string()])
                .with_expected_issuer("https://example.com")
                .with_jwks_min_refresh_interval(Duration::ZERO)
                .with_jwks_max_age(Duration::from_millis(1))
                .build()
                .unwrap(),
        );
        initial.remove_async().await;

        // The provider removes the old key and publishes only the new one.
        let rotated = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(oct_jwks("new", b"new-secret"))
            .expect_at_least(1)
            .create_async()
            .await;

        let old_token = make_token_with_kid("old", b"old-secret");
        assert!(
            decode_with_config(&old_token, &cfg).await.is_ok(),
            "the old key is trusted while the set is fresh"
        );

        tokio::time::sleep(Duration::from_millis(10)).await;

        assert!(
            decode_with_config(&old_token, &cfg).await.is_err(),
            "a removed key must not be trusted after max_age"
        );
        rotated.expect_at_least(1).assert_async().await;
    }

    #[tokio::test]
    async fn test_token_from_other_issuer_is_rejected() {
        let secret = b"test-secret";
        let token = make_token_for("user-1", secret, "https://evil.example.com", "test-client");
        let cfg = config(secret);

        assert!(decode_with_config(&token, &cfg).await.is_err());
    }

    #[tokio::test]
    async fn test_token_for_other_audience_is_rejected() {
        let secret = b"test-secret";
        let token = make_token_for("user-1", secret, "https://example.com", "other-client");
        let cfg = config(secret);

        assert!(decode_with_config(&token, &cfg).await.is_err());
    }

    /// A minimal inner service that checks whether the OidcClaims extension
    /// is present and returns 200 with the sub, or 401 if absent.
    async fn claims_service(req: Request<Body>) -> Result<Response, std::convert::Infallible> {
        let sub = req.extensions().get::<OidcClaims>().map(|c| c.sub.clone());
        let response = match sub {
            Some(s) => (StatusCode::OK, s).into_response(),
            None => StatusCode::UNAUTHORIZED.into_response(),
        };
        Ok(response)
    }

    #[tokio::test]
    async fn test_valid_bearer_injects_claims() {
        let secret = b"test-secret";
        let token = make_token("alice", secret);

        let svc = JwtLayer::new(config(secret)).layer(tower::service_fn(claims_service));

        let req = Request::builder()
            .uri("/")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();

        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_float_exp_token_injects_claims() {
        let secret = b"test-secret";
        let claims = serde_json::json!({
            "sub": "alice",
            "iss": "https://example.com",
            "aud": "test-client",
            "exp": now() as f64 + 3600.5,
            "iat": now() as f64 + 0.5,
        });
        let key = EncodingKey::from_secret(secret).expect("non-empty secret");
        let token = jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key).unwrap();

        let svc = JwtLayer::new(config(secret)).layer(tower::service_fn(claims_service));

        let resp = svc.oneshot(bearer(&token)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Back-pressure services reserve capacity in `poll_ready` and expect it
    /// in `call`: the layer must call the instance it polled ready.
    #[tokio::test]
    async fn works_in_front_of_a_concurrency_limit() {
        let secret = b"test-secret";
        let token = make_token("alice", secret);
        let mut svc = tower::ServiceBuilder::new()
            .layer(JwtLayer::new(config(secret)))
            .concurrency_limit(1)
            .service_fn(claims_service);

        for _ in 0..3 {
            let resp = svc
                .ready()
                .await
                .unwrap()
                .call(bearer(&token))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn works_in_front_of_a_buffer() {
        let secret = b"test-secret";
        let token = make_token("alice", secret);
        let mut svc = tower::ServiceBuilder::new()
            .layer(JwtLayer::new(config(secret)))
            .buffer(1)
            .service_fn(claims_service);

        for _ in 0..3 {
            let resp = svc
                .ready()
                .await
                .unwrap()
                .call(bearer(&token))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }

    /// HS256 configuration for `audience`, issuer `https://example.com`.
    fn config_for_audience(secret: &[u8], audience: &str) -> Arc<JwtConfiguration<OidcClaims>> {
        let cfg = JwtConfigurationBuilder::<OidcClaims>::new()
            .with_decoding_key(DecodingKey::from_secret(secret).expect("non-empty secret"))
            .with_algorithm(Algorithm::HS256)
            .with_audience(vec![audience.to_string()])
            .with_expected_issuer("https://example.com")
            .build()
            .unwrap();
        Arc::new(cfg)
    }

    /// Outer layer for audience `api`, inner layer for audience `admin-api`,
    /// both on `OidcClaims`, as in a router where `/admin` adds its own layer.
    fn nested_layers(
        secret: &[u8],
    ) -> impl tower::Service<Request<Body>, Response = Response, Error = std::convert::Infallible>
    {
        let inner = JwtLayer::new(config_for_audience(secret, "admin-api"))
            .layer(tower::service_fn(claims_service));
        JwtLayer::new(config_for_audience(secret, "api")).layer(inner)
    }

    fn bearer_request(token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri("/admin");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn inner_layer_rejection_overrides_outer_claims() {
        let secret = b"test-secret";
        // Valid for the outer audience only.
        let token = make_token_for("alice", secret, "https://example.com", "api");

        let resp = nested_layers(secret)
            .oneshot(bearer_request(Some(&token)))
            .await
            .unwrap();

        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "the inner layer rejected the token: the outer claims must not leak through"
        );
    }

    #[tokio::test]
    async fn nested_layers_accept_token_valid_for_both() {
        let secret = b"test-secret";
        let claims = serde_json::json!({
            "sub": "alice",
            "iss": "https://example.com",
            "aud": ["api", "admin-api"],
            "exp": now() + 3600,
            "iat": now(),
        });
        let key = EncodingKey::from_secret(secret).expect("non-empty secret");
        let token = jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key).unwrap();

        let resp = nested_layers(secret)
            .oneshot(bearer_request(Some(&token)))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn layer_drops_claims_present_before_it_without_a_token() {
        let secret = b"test-secret";
        let svc = JwtLayer::new(config(secret)).layer(tower::service_fn(claims_service));
        let mut req = bearer_request(None);
        // Claims left by something earlier in the stack (e.g. an outer layer).
        let stale: OidcClaims = serde_json::from_value(serde_json::json!({
            "sub": "stale",
            "iss": "https://example.com",
            "aud": ["test-client"],
            "exp": now() + 3600,
            "iat": now(),
        }))
        .unwrap();
        req.extensions_mut().insert(stale);

        let resp = svc.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_no_header_does_not_inject_claims() {
        let secret = b"test-secret";

        let svc = JwtLayer::new(config(secret)).layer(tower::service_fn(claims_service));

        let req = Request::builder().uri("/").body(Body::empty()).unwrap();

        let resp = svc.oneshot(req).await.unwrap();
        // No extension → inner service returns 401.
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_invalid_token_does_not_inject_claims() {
        let secret = b"test-secret";

        let svc = JwtLayer::new(config(secret)).layer(tower::service_fn(claims_service));

        let req = Request::builder()
            .uri("/")
            .header(header::AUTHORIZATION, "Bearer not.a.valid.token")
            .body(Body::empty())
            .unwrap();

        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_wrong_secret_does_not_inject_claims() {
        let signing_secret = b"correct-secret";
        let verify_secret = b"wrong-secret";
        let token = make_token("bob", signing_secret);

        let svc = JwtLayer::new(config(verify_secret)).layer(tower::service_fn(claims_service));

        let req = Request::builder()
            .uri("/")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();

        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_bearer_token_extraction() {
        // Ensure helper strips prefix correctly.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer my.test.token".parse().unwrap(),
        );
        assert_eq!(bearer_token(&headers).as_deref(), Some("my.test.token"));
    }

    #[test]
    fn test_bearer_token_missing() {
        let headers = axum::http::HeaderMap::new();
        assert!(bearer_token(&headers).is_none());
    }

    #[test]
    fn test_bearer_token_non_bearer_scheme() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
        assert!(bearer_token(&headers).is_none());
    }

    #[test]
    fn test_bearer_scheme_is_case_insensitive() {
        for value in [
            "bearer my.test.token",
            "BEARER   my.test.token",
            " Bearer my.test.token ",
        ] {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            assert_eq!(
                bearer_token(&headers).as_deref(),
                Some("my.test.token"),
                "{value:?}"
            );
        }
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer   ".parse().unwrap());
        assert!(bearer_token(&headers).is_none(), "empty token");
    }

    fn oct_key(kid: Option<&str>, secret: &[u8], extra: &str) -> String {
        use base64::Engine as _;
        let k = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
        let kid = kid
            .map(|kid| format!(r#","kid":"{kid}""#))
            .unwrap_or_default();
        format!(r#"{{"kty":"oct","k":"{k}"{kid}{extra}}}"#)
    }

    /// Serve `body` as the JWKS and build a JWKS-backed configuration.
    async fn jwks_config(
        server: &mut mockito::ServerGuard,
        body: String,
    ) -> (Arc<JwtConfiguration<OidcClaims>>, mockito::Mock) {
        let initial = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect_at_least(1)
            .create_async()
            .await;
        let cfg = JwtConfigurationBuilder::<OidcClaims>::new()
            .with_algorithm(Algorithm::HS256)
            .with_jwks_uri(&format!("{}/jwks", server.url()))
            .await
            .expect("initial JWKS fetch")
            .with_audience(vec!["test-client".to_string()])
            .with_expected_issuer("https://example.com")
            .build()
            .unwrap();
        (Arc::new(cfg), initial)
    }

    #[tokio::test]
    async fn test_kidless_token_is_verified_against_every_cached_key_without_refresh() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(
            r#"{{"keys":[{},{}]}}"#,
            oct_key(None, b"first-secret", ""),
            oct_key(None, b"second-secret", "")
        );
        let (cfg, initial) = jwks_config(&mut server, body).await;

        // Signed by the second key; the token has no kid.
        let token = make_token("user-1", b"second-secret");
        assert!(decode_with_config(&token, &cfg).await.is_ok());

        // Only the builder's initial fetch: no refresh was needed.
        initial.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn test_unknown_kid_is_never_verified_with_another_key() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(
            r#"{{"keys":[{}]}}"#,
            oct_key(Some("a"), b"shared-secret", "")
        );
        let (cfg, _initial) = jwks_config(&mut server, body).await;

        // Same secret, but the kid names a key that is not in the set.
        let token = make_token_with_kid("unknown", b"shared-secret");
        assert!(decode_with_config(&token, &cfg).await.is_err());
    }

    #[tokio::test]
    async fn test_refresh_failure_keeps_the_cached_key_result() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(r#"{{"keys":[{}]}}"#, oct_key(None, b"cached-secret", ""));
        let (cfg, initial) = jwks_config(&mut server, body).await;
        initial.remove_async().await;
        let _down = server
            .mock("GET", "/jwks")
            .with_status(503)
            .expect_at_least(0)
            .create_async()
            .await;

        // A kid-less token signed by the cached key is accepted without any
        // fetch, even while the JWKS endpoint is down.
        let token = make_token("user-1", b"cached-secret");
        assert!(decode_with_config(&token, &cfg).await.is_ok());
    }

    #[tokio::test]
    async fn test_encryption_keys_and_other_algorithms_are_never_used() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(
            r#"{{"keys":[{},{},{}]}}"#,
            oct_key(None, b"enc-secret", r#","use":"enc""#),
            oct_key(None, b"hs512-secret", r#","alg":"HS512""#),
            oct_key(None, b"sig-secret", r#","use":"sig","alg":"HS256""#)
        );
        let (cfg, _initial) = jwks_config(&mut server, body).await;

        assert!(
            decode_with_config(&make_token("user-1", b"enc-secret"), &cfg)
                .await
                .is_err(),
            "a use=enc key must not verify signatures"
        );
        assert!(
            decode_with_config(&make_token("user-1", b"hs512-secret"), &cfg)
                .await
                .is_err(),
            "a key restricted to another algorithm must not be used"
        );
        assert!(
            decode_with_config(&make_token("user-1", b"sig-secret"), &cfg)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_expired_token_does_not_trigger_a_refresh() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(r#"{{"keys":[{}]}}"#, oct_key(Some("a"), b"secret-a", ""));
        let (cfg, initial) = jwks_config(&mut server, body).await;

        let fresh = make_token_with_kid("a", b"secret-a");
        let mut claims = jsonwebtoken::dangerous::insecure_decode::<OidcClaims>(&fresh)
            .unwrap()
            .claims;
        claims.exp = now() - 3600;
        let mut header = jsonwebtoken::Header::new(Algorithm::HS256);
        header.kid = Some("a".to_string());
        let expired = jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_secret(b"secret-a").unwrap(),
        )
        .unwrap();

        assert!(decode_with_config(&expired, &cfg).await.is_err());
        initial.expect(1).assert_async().await;
    }
}
