//! JWT claim extractors for Axum route handlers.
//!
//! These extractors read the decoded JWT claims that [`JwtLayer`](crate::jwt::JwtLayer) injects as a
//! request extension.  They work for any claims type `C` that implements
//! [`serde::de::DeserializeOwned`] + [`Clone`] + [`Send`] + [`Sync`] +
//! `'static` — use [`OidcClaims`] for standard OIDC tokens or a custom struct
//! for application-specific claims.
//!
//! | Extractor | Behaviour when token is absent or invalid |
//! |-----------|------------------------------------------|
//! | [`JwtClaims<C>`] | Returns `401 Unauthorized` |
//! | [`OptionalJwtClaims<C>`] | Returns `None`; never rejects |
//!
//! # Prerequisites
//!
//! The [`JwtLayer`](crate::jwt::JwtLayer) middleware must be applied to the
//! router *before* these extractors are used.  The layer validates the Bearer
//! token and inserts the decoded claims as a request extension; the extractors
//! simply read that extension.
//!
//! [`OidcClaims`]: crate::jwt::OidcClaims

use std::ops::Deref;

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;

use crate::jwt::layer::{JwtKeysUnavailable, bearer_token};

// ── JwtClaims ─────────────────────────────────────────────────────────────────

/// Axum extractor that yields the decoded JWT claims for the current request.
///
/// Returns `401 Unauthorized` when:
/// - no `Authorization: Bearer` header is present, or
/// - the token is invalid (expired, wrong audience, bad signature, …).
///
/// The rejection carries a `WWW-Authenticate` challenge (RFC 6750 §3):
/// `Bearer` when no token was sent, `Bearer error="invalid_token"` when a
/// token was sent but not accepted. The body never includes the validation
/// error.
///
/// Returns `503 Service Unavailable` instead when the token could not be
/// verified because no usable JWKS key set was available (the cached set is
/// stale, past its grace period, and the provider could not be reached):
/// that is an outage, not a bad token.
///
/// [`JwtLayer`](crate::jwt::JwtLayer) must be applied to the router for this
/// extractor to work.  Use [`OptionalJwtClaims<C>`] on routes that serve both
/// authenticated and anonymous users.
///
/// # Example
///
/// ```rust,no_run
/// use axum_oidc_client::jwt::JwtClaims;
/// use axum_oidc_client::jwt::OidcClaims;
///
/// async fn handler(JwtClaims(claims): JwtClaims<OidcClaims>) -> String {
///     format!("Hello, {}!", claims.sub)
/// }
/// ```
pub struct JwtClaims<C>(pub C);

impl<C> Deref for JwtClaims<C> {
    type Target = C;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S, C> FromRequestParts<S> for JwtClaims<C>
where
    S: Send + Sync,
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    type Rejection = Response;

    #[allow(refining_impl_trait)]
    fn from_request_parts<'a>(
        parts: &'a mut Parts,
        _state: &S,
    ) -> BoxFuture<'a, Result<Self, Self::Rejection>> {
        Box::pin(async move {
            parts
                .extensions
                .get::<C>()
                .cloned()
                .map(JwtClaims)
                .ok_or_else(|| {
                    if parts.extensions.get::<JwtKeysUnavailable<C>>().is_some() {
                        keys_unavailable()
                    } else {
                        unauthorized(&parts.headers)
                    }
                })
        })
    }
}

/// `401 Unauthorized` with the RFC 6750 §3 `WWW-Authenticate` challenge.
///
/// Without a Bearer token the challenge carries no error code (§3.1: the
/// request simply lacked authentication); with one, `invalid_token`.
fn unauthorized(headers: &HeaderMap) -> Response {
    let challenge = if bearer_token(headers).is_some() {
        r#"Bearer error="invalid_token""#
    } else {
        "Bearer"
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
        "Missing or invalid Bearer token",
    )
        .into_response()
}

/// `503 Service Unavailable`: the token could not be verified because no
/// usable signing key set was available. Generic body; details are logged by
/// the JWKS store.
fn keys_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Token verification is temporarily unavailable",
    )
        .into_response()
}

// ── OptionalJwtClaims ─────────────────────────────────────────────────────────

/// Axum extractor that yields `Some(claims)` when a valid Bearer token is
/// present, or `None` for unauthenticated requests.
///
/// Unlike [`JwtClaims<C>`] this extractor never rejects a request, making it
/// suitable for public routes that can optionally display personalised content.
///
/// [`JwtLayer`](crate::jwt::JwtLayer) must be applied to the router for this
/// extractor to find injected claims.
///
/// # Example
///
/// ```rust,no_run
/// use axum_oidc_client::jwt::OptionalJwtClaims;
/// use axum_oidc_client::jwt::OidcClaims;
///
/// async fn handler(OptionalJwtClaims(claims): OptionalJwtClaims<OidcClaims>) -> String {
///     match claims {
///         Some(c) => format!("Hello, {}!", c.sub),
///         None    => "Hello, anonymous!".to_string(),
///     }
/// }
/// ```
pub struct OptionalJwtClaims<C>(pub Option<C>);

impl<C> Deref for OptionalJwtClaims<C> {
    type Target = Option<C>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S, C> FromRequestParts<S> for OptionalJwtClaims<C>
where
    S: Send + Sync,
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    type Rejection = std::convert::Infallible;

    #[allow(refining_impl_trait)]
    fn from_request_parts<'a>(
        parts: &'a mut Parts,
        _state: &S,
    ) -> BoxFuture<'a, Result<Self, Self::Rejection>> {
        Box::pin(async move {
            let claims = parts.extensions.get::<C>().cloned();
            if claims.is_none() && parts.extensions.get::<JwtKeysUnavailable<C>>().is_some() {
                // Never reject, but do not let an outage look like an
                // anonymous request without a trace.
                tracing::warn!("JWT key set unavailable; treating the request as unauthenticated");
            }
            Ok(OptionalJwtClaims(claims))
        })
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, serde::Deserialize)]
    struct TestClaims {
        sub: String,
    }

    fn parts_with_claims(claims: TestClaims) -> Parts {
        let mut req = axum::http::Request::new(());
        req.extensions_mut().insert(claims);
        req.into_parts().0
    }

    fn parts_empty() -> Parts {
        axum::http::Request::new(()).into_parts().0
    }

    #[tokio::test]
    async fn test_jwt_claims_present() {
        let mut parts = parts_with_claims(TestClaims {
            sub: "user-1".to_string(),
        });

        let result = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &()).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().sub, "user-1");
    }

    #[tokio::test]
    async fn test_jwt_claims_absent_returns_401() {
        let mut parts = parts_empty();

        let result = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &()).await;
        assert!(result.is_err());
        assert_eq!(result.err().unwrap().status(), StatusCode::UNAUTHORIZED);
    }

    fn www_authenticate(response: &Response) -> &str {
        response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("ASCII challenge")
    }

    #[tokio::test]
    async fn missing_token_sets_bearer_challenge() {
        let mut parts = parts_empty();

        let rejection = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &())
            .await
            .err()
            .expect("no claims");

        assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(www_authenticate(&rejection), "Bearer");
    }

    #[tokio::test]
    async fn invalid_token_sets_invalid_token_error() {
        // A Bearer token was sent, but the layer did not accept it (no claims).
        let mut parts = axum::http::Request::builder()
            .header(header::AUTHORIZATION, "Bearer not.a.valid.token")
            .body(())
            .unwrap()
            .into_parts()
            .0;

        let rejection = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &())
            .await
            .err()
            .expect("no claims");

        assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            www_authenticate(&rejection),
            r#"Bearer error="invalid_token""#
        );
    }

    #[tokio::test]
    async fn non_bearer_authorization_is_treated_as_no_token() {
        let mut parts = axum::http::Request::builder()
            .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(())
            .unwrap()
            .into_parts()
            .0;

        let rejection = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &())
            .await
            .err()
            .expect("no claims");

        assert_eq!(www_authenticate(&rejection), "Bearer");
    }

    fn parts_with_keys_unavailable() -> Parts {
        let mut parts = axum::http::Request::builder()
            .header(header::AUTHORIZATION, "Bearer some.signed.token")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        parts
            .extensions
            .insert(JwtKeysUnavailable::<TestClaims>::default());
        parts
    }

    #[tokio::test]
    async fn unavailable_key_set_gives_503() {
        let mut parts = parts_with_keys_unavailable();

        let rejection = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &())
            .await
            .err()
            .expect("no claims");

        assert_eq!(rejection.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            rejection.headers().get(header::WWW_AUTHENTICATE).is_none(),
            "an outage is not an authentication challenge"
        );
    }

    #[tokio::test]
    async fn unavailable_marker_for_another_claims_type_is_ignored() {
        #[derive(Clone, serde::Deserialize)]
        struct OtherClaims {}
        let mut parts = axum::http::Request::new(()).into_parts().0;
        parts
            .extensions
            .insert(JwtKeysUnavailable::<OtherClaims>::default());

        let rejection = JwtClaims::<TestClaims>::from_request_parts(&mut parts, &())
            .await
            .err()
            .expect("no claims");

        assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn optional_claims_are_none_when_key_set_unavailable() {
        let mut parts = parts_with_keys_unavailable();

        let OptionalJwtClaims(claims) =
            OptionalJwtClaims::<TestClaims>::from_request_parts(&mut parts, &())
                .await
                .unwrap();

        assert!(claims.is_none());
    }

    #[tokio::test]
    async fn test_optional_jwt_claims_present() {
        let mut parts = parts_with_claims(TestClaims {
            sub: "user-2".to_string(),
        });

        let result = OptionalJwtClaims::<TestClaims>::from_request_parts(&mut parts, &()).await;
        assert!(result.is_ok());
        let OptionalJwtClaims(inner) = result.unwrap();
        assert_eq!(inner.unwrap().sub, "user-2");
    }

    #[tokio::test]
    async fn test_optional_jwt_claims_absent_returns_none() {
        let mut parts = parts_empty();

        let result = OptionalJwtClaims::<TestClaims>::from_request_parts(&mut parts, &()).await;
        assert!(result.is_ok());
        let OptionalJwtClaims(inner) = result.unwrap();
        assert!(inner.is_none());
    }

    #[test]
    fn test_jwt_claims_deref() {
        let claims = JwtClaims(TestClaims {
            sub: "deref-test".to_string(),
        });
        assert_eq!(claims.sub, "deref-test");
    }

    #[test]
    fn test_optional_jwt_claims_deref() {
        let claims = OptionalJwtClaims(Some(TestClaims {
            sub: "deref-test".to_string(),
        }));
        assert!(claims.is_some());
    }
}
