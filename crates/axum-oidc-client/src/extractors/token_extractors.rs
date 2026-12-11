use axum::{
    extract::FromRequestParts,
    http::request::Parts,
    response::{IntoResponse, Response},
};
use axum_extra::extract::PrivateCookieJar;
use futures_util::future::BoxFuture;
use reqwest::Client;
use std::{ops::Deref, sync::Arc};

use super::shared::extract_and_refresh_session;
use crate::{
    authentication::{OAuthConfiguration, SESSION_KEY, cache::AuthCache},
    errors::Error,
};

/// Shared extraction logic for refreshable tokens (access_token and id_token only)
async fn extract_refreshable_token<F>(
    parts: &mut Parts,
    field_extractor: F,
) -> Result<String, Error>
where
    F: FnOnce(&crate::auth_session::AuthSession) -> Result<String, Error>,
{
    // Clone everything we need upfront to avoid lifetime issues
    let cache = parts
        .extensions
        .get::<Arc<dyn AuthCache + Send + Sync>>()
        .cloned();

    let config = parts.extensions.get::<Arc<OAuthConfiguration>>().cloned();

    let client = parts.extensions.get::<Arc<Client>>().cloned();

    let headers = parts.headers.clone();

    // Check cache, config, and client
    let cache = cache.ok_or(Error::AuthCacheNotConfigured)?;

    let config = config.ok_or(Error::OAuthConfigNotConfigured)?;

    let client = client.ok_or(Error::HttpClientNotConfigured)?;

    // Extract the session ID from the private cookie jar
    let jar = PrivateCookieJar::from_headers(&headers, config.private_cookie_key.clone());

    let session_id = jar
        .get(SESSION_KEY)
        .map(|cookie| cookie.value().to_string())
        .ok_or(Error::SessionNotFound)?;

    // Use shared logic to extract and refresh session if needed
    let session = extract_and_refresh_session(&cache, &config, &client, &session_id).await?;

    field_extractor(&session)
}

/// Extractor for access token that can be used in route handlers
/// This extracts the access token from the authenticated user's session
/// and automatically refreshes it if expired using OAuth2 refresh token flow
pub struct AccessToken(String);

impl Deref for AccessToken {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for AccessToken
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
            let token =
                extract_refreshable_token(parts, |session| Ok(session.access_token.clone()))
                    .await
                    .map_err(IntoResponse::into_response)?;
            Ok(AccessToken(token))
        })
    }
}

fn id_token_of(session: &crate::auth_session::AuthSession) -> Result<String, Error> {
    session.id_token.clone().ok_or(Error::MissingIdToken)
}

/// Extractor for ID token that can be used in route handlers
/// This extracts the ID token from the authenticated user's session
/// and automatically refreshes it if expired using OAuth2 refresh token flow.
///
/// Rejects with `500` ([`Error::MissingIdToken`]) when the session has no ID
/// token, i.e. the provider is plain OAuth2 and issues none: that is an
/// application configuration problem, not an authentication failure. Use
/// [`OptionalIdToken`] to handle that case.
pub struct IdToken(pub String);

impl Deref for IdToken {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for IdToken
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
            let token = extract_refreshable_token(parts, id_token_of)
                .await
                .map_err(IntoResponse::into_response)?;
            Ok(IdToken(token))
        })
    }
}

/// Optional extractor for access token that can be used in route handlers
/// This extracts the access token from the authenticated user's session if present,
/// returning None if the user is not authenticated
pub struct OptionalAccessToken(pub Option<String>);

impl Deref for OptionalAccessToken {
    type Target = Option<String>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for OptionalAccessToken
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
            let token = crate::extractors::shared::optional(
                extract_refreshable_token(parts, |session| Ok(session.access_token.clone())).await,
            );
            Ok(OptionalAccessToken(token))
        })
    }
}

/// Optional extractor for ID token that can be used in route handlers
/// This extracts the ID token from the authenticated user's session if present,
/// returning None if the user is not authenticated or the provider issued no
/// ID token
pub struct OptionalIdToken(pub Option<String>);

impl Deref for OptionalIdToken {
    type Target = Option<String>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for OptionalIdToken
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
            let token = crate::extractors::shared::optional(
                extract_refreshable_token(parts, id_token_of).await,
            );
            Ok(OptionalIdToken(token))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_session::AuthSession;

    fn session(id_token: Option<&str>) -> AuthSession {
        AuthSession {
            id_token: id_token.map(str::to_string),
            access_token: "access".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            scope: None,
            expires: None,
        }
    }

    #[test]
    fn id_token_of_returns_the_token() {
        assert_eq!(id_token_of(&session(Some("id"))).unwrap(), "id");
    }

    #[test]
    fn id_token_of_rejects_sessions_without_id_token() {
        assert!(matches!(
            id_token_of(&session(None)),
            Err(Error::MissingIdToken)
        ));
    }
}
