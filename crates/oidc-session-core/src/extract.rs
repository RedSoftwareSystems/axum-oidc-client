//! Axum extractor support for [`AuthSession`] (feature `axum`).
//!
//! `AuthSession` implements [`FromRequestParts`], so a handler can take it as an
//! argument:
//!
//! ```no_run
//! use axum_core::response::IntoResponse;
//! use oidc_session_core::session::AuthSession;
//!
//! async fn profile(session: AuthSession) -> impl IntoResponse {
//!     format!("token type: {}", session.token_type)
//! }
//! ```
//!
//! The extractor itself does not know how to find the session: that needs the
//! cookie key, the cache and, when a token has expired, the HTTP client and the
//! provider configuration, which belong to the web integration. It asks a
//! [`SessionResolver`] that the integration (for example `axum-oidc-client`'s
//! `AuthenticationLayer`) registers in the request extensions as an
//! `Arc<dyn SessionResolver>`.
//!
//! A request that reaches the extractor without a registered resolver is
//! rejected with [`Error::AuthCacheNotConfigured`].

use std::sync::Arc;

use axum_core::extract::FromRequestParts;
use axum_core::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use http::request::Parts;

use crate::errors::Error;
use crate::session::AuthSession;

/// Finds the [`AuthSession`] of the current request.
///
/// Implemented by the web integration and registered in the request
/// extensions as an `Arc<dyn SessionResolver>`. It may refresh expired tokens
/// and update the cache, so it takes the request parts mutably.
pub trait SessionResolver: Send + Sync {
    /// Resolve the session for the request described by `parts`.
    ///
    /// Return the same errors the extractor should reject with, for example
    /// [`Error::SessionNotFound`] when there is no session cookie.
    fn resolve<'a>(&'a self, parts: &'a mut Parts) -> BoxFuture<'a, Result<AuthSession, Error>>;
}

impl<S> FromRequestParts<S> for AuthSession
where
    S: Send + Sync,
{
    type Rejection = Response;

    #[allow(refining_impl_trait)]
    fn from_request_parts<'a>(
        parts: &'a mut Parts,
        _state: &S,
    ) -> BoxFuture<'a, Result<Self, Self::Rejection>> {
        Box::pin(async move {
            let resolver = parts
                .extensions
                .get::<Arc<dyn SessionResolver>>()
                .cloned()
                .ok_or(Error::AuthCacheNotConfigured)
                .map_err(IntoResponse::into_response)?;
            resolver
                .resolve(parts)
                .await
                .map_err(IntoResponse::into_response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_core::body::Body;
    use http::{Request, StatusCode};

    struct Fixed(Result<AuthSession, fn() -> Error>);

    impl SessionResolver for Fixed {
        fn resolve<'a>(
            &'a self,
            _parts: &'a mut Parts,
        ) -> BoxFuture<'a, Result<AuthSession, Error>> {
            let result = match &self.0 {
                Ok(session) => Ok(session.clone()),
                Err(make) => Err(make()),
            };
            Box::pin(async move { result })
        }
    }

    fn session() -> AuthSession {
        AuthSession {
            id_token: None,
            access_token: "access".into(),
            token_type: "Bearer".into(),
            refresh_token: None,
            scope: None,
            expires: None,
        }
    }

    fn parts_with(resolver: Option<Arc<dyn SessionResolver>>) -> Parts {
        let mut request = Request::new(Body::empty());
        if let Some(resolver) = resolver {
            request.extensions_mut().insert(resolver);
        }
        request.into_parts().0
    }

    #[tokio::test]
    async fn a_registered_resolver_provides_the_session() {
        let resolver: Arc<dyn SessionResolver> = Arc::new(Fixed(Ok(session())));
        let mut parts = parts_with(Some(resolver));
        let extracted = AuthSession::from_request_parts(&mut parts, &())
            .await
            .expect("session");
        assert!(extracted == session());
    }

    #[tokio::test]
    async fn the_resolvers_error_becomes_the_rejection() {
        let resolver: Arc<dyn SessionResolver> = Arc::new(Fixed(Err(|| Error::SessionNotFound)));
        let mut parts = parts_with(Some(resolver));
        let rejection = AuthSession::from_request_parts(&mut parts, &())
            .await
            .expect_err("rejected");
        assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn without_a_resolver_the_request_is_rejected_as_not_configured() {
        let mut parts = parts_with(None);
        let rejection = AuthSession::from_request_parts(&mut parts, &())
            .await
            .expect_err("rejected");
        assert_eq!(rejection.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
