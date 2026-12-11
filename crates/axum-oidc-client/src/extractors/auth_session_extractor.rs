use axum::{extract::FromRequestParts, http::request::Parts};
use futures_util::future::BoxFuture;
use oidc_session_core::extract::SessionResolver;
use std::ops::Deref;
use std::sync::{Arc, LazyLock};

use super::shared::extract_auth_session;
use crate::authentication::session::AuthSession;
use crate::errors::Error;

/// The resolver `AuthenticationLayer` registers in every request's extensions.
///
/// `AuthSession` is defined in `oidc-session-core`, which implements the
/// extractor and asks this resolver for the session: it needs the cache, the
/// provider configuration and the HTTP client that the layer also registers.
struct LayerSessionResolver;

impl SessionResolver for LayerSessionResolver {
    fn resolve<'a>(&'a self, parts: &'a mut Parts) -> BoxFuture<'a, Result<AuthSession, Error>> {
        Box::pin(extract_auth_session(parts))
    }
}

/// The shared resolver, as stored in the request extensions.
pub(crate) fn session_resolver() -> Arc<dyn SessionResolver> {
    static RESOLVER: LazyLock<Arc<dyn SessionResolver>> =
        LazyLock::new(|| Arc::new(LayerSessionResolver));
    RESOLVER.clone()
}

/// Optional extractor for AuthSession that can be used in route handlers
/// This extracts the authenticated user's session if present,
/// returning None if the user is not authenticated
pub struct OptionalAuthSession(pub Option<AuthSession>);

impl Deref for OptionalAuthSession {
    type Target = Option<AuthSession>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for OptionalAuthSession
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    #[allow(refining_impl_trait)]
    fn from_request_parts<'a>(
        parts: &'a mut Parts,
        _state: &S,
    ) -> BoxFuture<'a, Result<Self, Self::Rejection>> {
        Box::pin(async move {
            let session = crate::extractors::shared::optional(extract_auth_session(parts).await);
            Ok(OptionalAuthSession(session))
        })
    }
}
