use crate::authentication::router::redirect::{meta_refresh_html, query_redirect};
use crate::{
    authentication::{LogoutHandler, OAuthConfiguration, SESSION_KEY, cache::AuthCache},
    errors::Error,
};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::{PrivateCookieJar, cookie::Cookie};
use futures_util::future::BoxFuture;
use http::request::Parts;
use std::sync::Arc;

/// Default logout handler implementation
#[derive(Clone)]
pub struct DefaultLogoutHandler;

impl LogoutHandler for DefaultLogoutHandler {
    fn handle_logout<'a>(
        &'a self,
        parts: &'a mut Parts,
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
    ) -> BoxFuture<'a, Result<Response, Error>> {
        Box::pin(async move {
            let jar = PrivateCookieJar::from_headers(
                &parts.headers,
                configuration.private_cookie_key.to_owned(),
            );

            // Get session ID from cookie
            if let Some(session_cookie) = jar.get(SESSION_KEY) {
                let session_id = session_cookie.value();

                // Invalidate the session in cache. A cache failure must not
                // keep the user logged in: log it and still clear the cookie.
                if let Err(err) = cache.invalidate_auth_session(session_id).await {
                    tracing::error!(
                        error = %err,
                        "failed to invalidate the session on logout; clearing the cookie anyway"
                    );
                }
            }

            // Remove the session cookie
            let jar = jar.remove(
                Cookie::build(SESSION_KEY)
                    .path("/")
                    .http_only(true)
                    .same_site(axum_extra::extract::cookie::SameSite::Strict)
                    .secure(true),
            );

            let target = query_redirect(
                &parts.uri,
                "redirect",
                &configuration.post_logout_redirect_uri,
            );

            Ok((jar, meta_refresh_html(&target)).into_response())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::router::test_helpers::{
        FailingCache, MockCache, create_test_config, parts_with_session_cookie,
        removes_session_cookie,
    };

    #[tokio::test]
    async fn a_cache_failure_still_clears_the_session_cookie() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_session_cookie(&config, "session-1");

        let response = DefaultLogoutHandler
            .handle_logout(&mut parts, config, Arc::new(FailingCache))
            .await
            .expect("logout must not fail on a cache error");

        assert!(response.status().is_success());
        assert!(removes_session_cookie(&response));
    }

    /// A cross-site `POST` arrives without the `SameSite=Strict` session
    /// cookie: the response must not delete it (the cookie crate only emits a
    /// removal for a cookie the request carried).
    #[tokio::test]
    async fn a_request_without_the_session_cookie_does_not_remove_it() {
        let config = Arc::new(create_test_config());
        let mut parts = http::Request::builder()
            .method(http::Method::POST)
            .uri("/auth/logout")
            .body(())
            .unwrap()
            .into_parts()
            .0;

        let response = DefaultLogoutHandler
            .handle_logout(&mut parts, config, Arc::new(MockCache))
            .await
            .expect("logout");

        assert!(response.status().is_success());
        assert!(!removes_session_cookie(&response));
    }

    async fn body(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        String::from_utf8(bytes.to_vec()).expect("utf-8 body")
    }

    fn parts_with_redirect(config: &OAuthConfiguration, redirect: &str) -> http::request::Parts {
        let mut parts = parts_with_session_cookie(config, "session-1");
        parts.uri = format!("/auth/logout?redirect={redirect}")
            .parse()
            .expect("valid uri");
        parts
    }

    #[tokio::test]
    async fn honours_a_safe_redirect() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_redirect(&config, "%2Fdashboard%3Ftab%3D1");

        let response = DefaultLogoutHandler
            .handle_logout(&mut parts, config, Arc::new(MockCache))
            .await
            .expect("logout");

        assert!(body(response).await.contains("URL=/dashboard?tab=1"));
    }

    #[tokio::test]
    async fn ignores_unsafe_redirects() {
        for redirect in ["%2F%2Fevil.com", "%2F%5Cevil.com", "%2F..%2F%2Fevil.com"] {
            let config = Arc::new(create_test_config());
            let mut parts = parts_with_redirect(&config, redirect);

            let response = DefaultLogoutHandler
                .handle_logout(&mut parts, config, Arc::new(MockCache))
                .await
                .expect("logout");

            let body = body(response).await;
            assert!(body.contains("URL=/"), "{redirect}: {body}");
            assert!(!body.contains("evil.com"), "{redirect}: {body}");
        }
    }

    #[tokio::test]
    async fn falls_back_without_a_redirect() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_session_cookie(&config, "session-1");

        let response = DefaultLogoutHandler
            .handle_logout(&mut parts, config, Arc::new(MockCache))
            .await
            .expect("logout");

        assert!(body(response).await.contains("URL=/"));
    }
}
