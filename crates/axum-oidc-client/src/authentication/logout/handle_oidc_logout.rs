use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::{PrivateCookieJar, cookie::Cookie};
use futures_util::future::BoxFuture;
use http::request::Parts;
use std::sync::Arc;

use crate::{
    authentication::{
        LogoutHandler, OAuthConfiguration, SESSION_KEY,
        cache::AuthCache,
        router::redirect::{meta_refresh_html, query_redirect_param},
    },
    errors::Error,
};

/// Build the RP-initiated logout URL. Parameters are appended to any query
/// string the endpoint already has, and properly encoded.
fn end_session_url(
    endpoint: &str,
    id_token_hint: &str,
    post_logout_redirect_uri: &str,
    state: Option<&str>,
) -> Result<String, Error> {
    let mut params = vec![
        ("id_token_hint", id_token_hint),
        ("post_logout_redirect_uri", post_logout_redirect_uri),
    ];
    if let Some(state) = state {
        params.push(("state", state));
    }

    let url = reqwest::Url::parse_with_params(endpoint, params)
        .map_err(|_| Error::NotValidUri(endpoint.to_string()))?;
    Ok(url.into())
}

/// Logout handler for OIDC RP-Initiated Logout: clears the local session,
/// then redirects to the provider's end-session endpoint with
/// `id_token_hint` and `post_logout_redirect_uri`.
#[derive(Clone)]
pub struct OidcLogoutHandler {
    /// Explicit end-session endpoint; `None` uses
    /// `OAuthConfiguration::end_session_endpoint` at request time.
    oidc_logout_endpoint: Option<String>,
}

impl OidcLogoutHandler {
    /// Use the given end-session endpoint.
    pub fn new(oidc_logout_endpoint: &str) -> Self {
        Self {
            oidc_logout_endpoint: Some(oidc_logout_endpoint.to_string()),
        }
    }

    /// Use the `end_session_endpoint` of the [`OAuthConfiguration`] (filled in
    /// by `OAuthConfigurationBuilder::with_issuer` discovery or set with
    /// `with_end_session_endpoint`). When the configuration has none, logout
    /// is local only (same as `DefaultLogoutHandler`).
    pub fn from_discovery() -> Self {
        Self {
            oidc_logout_endpoint: None,
        }
    }
}

impl LogoutHandler for OidcLogoutHandler {
    fn handle_logout<'a>(
        &'a self,
        parts: &'a mut Parts,
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
    ) -> BoxFuture<'a, Result<Response, Error>> {
        Box::pin(async move {
            let OAuthConfiguration {
                private_cookie_key,
                post_logout_redirect_uri,
                end_session_endpoint,
                ..
            } = configuration.as_ref();
            let logout_endpoint = self
                .oidc_logout_endpoint
                .as_deref()
                .or(end_session_endpoint.as_deref());

            let jar = PrivateCookieJar::from_headers(&parts.headers, private_cookie_key.to_owned());

            let custom_redirect = query_redirect_param(&parts.uri, "redirect");
            let local_target = custom_redirect
                .as_deref()
                .unwrap_or(post_logout_redirect_uri);

            let mut id_token: Option<String> = None;

            // Get session ID from cookie
            if let Some(session_cookie) = jar.get(SESSION_KEY) {
                let session_id = session_cookie.value();

                // Get the auth session to retrieve the ID token
                if let Ok(Some(auth_session)) = cache.get_auth_session(session_id).await {
                    id_token = auth_session.id_token;
                }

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

            // If OIDC end session endpoint is configured, redirect there with id_token_hint
            if let (Some(id_token_value), Some(logout_endpoint)) = (id_token, logout_endpoint) {
                // With a registered callback URI, the custom path travels in
                // `state` and the provider redirects back to the callback.
                // Without one, the provider receives the configured
                // post-logout URI directly and the custom path is local-only.
                let (post_logout_redirect_uri, state) =
                    match configuration.logout_callback_uri.as_deref() {
                        Some(callback) => (callback, custom_redirect.as_deref()),
                        None => (post_logout_redirect_uri.as_str(), None),
                    };

                match end_session_url(
                    logout_endpoint,
                    &id_token_value,
                    post_logout_redirect_uri,
                    state,
                ) {
                    // 303 See Other: logout is reached with POST, and the
                    // browser must follow with a GET carrying the parameters
                    // in the query. A 307 would re-POST the app's logout form
                    // body to the provider, which may then ignore the query
                    // or reject the method.
                    Ok(logout_url) => {
                        return Ok((jar, Redirect::to(&logout_url)).into_response());
                    }
                    // The local session is already gone; still clear the cookie
                    // and fall back to the local post-logout page.
                    Err(err) => tracing::error!(
                        error = %err,
                        "invalid OIDC end-session endpoint; skipping provider logout"
                    ),
                }
            }

            Ok((jar, meta_refresh_html(local_target)).into_response())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::router::test_helpers::{
        FailingCache, create_test_config, parts_with_session_cookie, removes_session_cookie,
    };

    /// Cache holding one session with an ID token.
    struct SessionCache;

    impl AuthCache for SessionCache {
        fn get_code_verifier(
            &self,
            _: &str,
        ) -> futures_util::future::BoxFuture<'_, Result<Option<String>, Error>> {
            Box::pin(async { Ok(None) })
        }
        fn set_code_verifier(
            &self,
            _: &str,
            _: &str,
        ) -> futures_util::future::BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn invalidate_code_verifier(
            &self,
            _: &str,
        ) -> futures_util::future::BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn get_auth_session(
            &self,
            _: &str,
        ) -> futures_util::future::BoxFuture<
            '_,
            Result<Option<crate::authentication::session::AuthSession>, Error>,
        > {
            Box::pin(async {
                Ok(Some(crate::authentication::session::AuthSession {
                    id_token: Some("id.token.value".to_string()),
                    access_token: "access".to_string(),
                    token_type: "Bearer".to_string(),
                    refresh_token: None,
                    scope: None,
                    expires: None,
                }))
            })
        }
        fn set_auth_session(
            &self,
            _: &str,
            _: crate::authentication::session::AuthSession,
        ) -> futures_util::future::BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn invalidate_auth_session(
            &self,
            _: &str,
        ) -> futures_util::future::BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn extend_auth_session(
            &self,
            _: &str,
            _: i64,
        ) -> futures_util::future::BoxFuture<'_, Result<bool, Error>> {
            Box::pin(async { Ok(true) })
        }
    }

    #[tokio::test]
    async fn from_discovery_uses_the_configured_end_session_endpoint() {
        let mut config = create_test_config();
        config.end_session_endpoint = Some("https://idp.example.com/discovered-logout".to_string());
        let config = Arc::new(config);
        let mut parts = parts_with_session_cookie(&config, "session-1");

        let response = OidcLogoutHandler::from_discovery()
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .unwrap();

        let location = response.headers()[http::header::LOCATION].to_str().unwrap();
        assert!(
            location.starts_with("https://idp.example.com/discovered-logout?"),
            "{location}"
        );
        assert!(removes_session_cookie(&response));
    }

    #[tokio::test]
    async fn oidc_logout_redirects_with_see_other() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_session_cookie(&config, "session-1");
        parts.method = http::Method::POST;

        let response = OidcLogoutHandler::new("https://idp.example.com/logout")
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            http::StatusCode::SEE_OTHER,
            "the browser must follow the POST logout with a GET"
        );
        let location = response.headers()[http::header::LOCATION].to_str().unwrap();
        let pairs = query(location);
        assert!(
            location.starts_with("https://idp.example.com/logout?"),
            "{location}"
        );
        assert!(
            pairs.iter().any(|(key, _)| key == "id_token_hint"),
            "{location}"
        );
        assert!(
            pairs
                .iter()
                .any(|(key, _)| key == "post_logout_redirect_uri"),
            "{location}"
        );
    }

    #[tokio::test]
    async fn from_discovery_without_endpoint_logs_out_locally() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_session_cookie(&config, "session-1");

        let response = OidcLogoutHandler::from_discovery()
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .unwrap();

        assert!(response.headers().get(http::header::LOCATION).is_none());
        assert!(removes_session_cookie(&response));
    }

    #[tokio::test]
    async fn a_cache_failure_still_clears_the_session_cookie() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_session_cookie(&config, "session-1");

        let response = OidcLogoutHandler::new("https://idp.example.com/logout")
            .handle_logout(&mut parts, config, Arc::new(FailingCache))
            .await
            .expect("logout must not fail on a cache error");

        assert!(removes_session_cookie(&response));
    }

    /// A cross-site `POST` arrives without the `SameSite=Strict` session
    /// cookie: the response must not delete it (the cookie crate only emits a
    /// removal for a cookie the request carried).
    #[tokio::test]
    async fn a_request_without_the_session_cookie_does_not_remove_it() {
        let mut config = create_test_config();
        config.end_session_endpoint = Some("https://idp.example.com/logout".to_string());
        let config = Arc::new(config);
        let mut parts = http::Request::builder()
            .method(http::Method::POST)
            .uri("/auth/logout")
            .body(())
            .unwrap()
            .into_parts()
            .0;

        let response = OidcLogoutHandler::from_discovery()
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .expect("logout");

        assert!(!removes_session_cookie(&response));
    }

    fn query(url: &str) -> Vec<(String, String)> {
        reqwest::Url::parse(url)
            .expect("valid URL")
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    fn parts_with_redirect(config: &OAuthConfiguration, redirect: &str) -> http::request::Parts {
        let mut parts = parts_with_session_cookie(config, "session-1");
        parts.uri = format!("/auth/logout?redirect={redirect}")
            .parse()
            .expect("valid uri");
        parts
    }

    async fn body(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        String::from_utf8(bytes.to_vec()).expect("utf-8 body")
    }

    #[tokio::test]
    async fn with_logout_callback_uri_sends_it_and_the_state() {
        let mut config = create_test_config();
        config.end_session_endpoint = Some("https://idp.example.com/logout".to_string());
        config.logout_callback_uri =
            Some("https://app.example.com/auth/logout/callback".to_string());
        let config = Arc::new(config);
        let mut parts = parts_with_redirect(&config, "%2Fdashboard%3Ftab%3D1");

        let response = OidcLogoutHandler::from_discovery()
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .unwrap();

        let location = response.headers()[http::header::LOCATION].to_str().unwrap();
        let pairs = query(location);
        assert!(pairs.contains(&(
            "post_logout_redirect_uri".to_string(),
            "https://app.example.com/auth/logout/callback".to_string()
        )));
        assert!(pairs.contains(&("state".to_string(), "/dashboard?tab=1".to_string())));
    }

    #[tokio::test]
    async fn without_logout_callback_uri_sends_the_configured_uri() {
        let mut config = create_test_config();
        config.end_session_endpoint = Some("https://idp.example.com/logout".to_string());
        let config = Arc::new(config);
        let mut parts = parts_with_redirect(&config, "%2Fdashboard");

        let response = OidcLogoutHandler::from_discovery()
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .unwrap();

        let location = response.headers()[http::header::LOCATION].to_str().unwrap();
        let pairs = query(location);
        assert!(pairs.contains(&("post_logout_redirect_uri".to_string(), "/".to_string())));
        assert!(!pairs.iter().any(|(key, _)| key == "state"));
    }

    #[tokio::test]
    async fn local_fallback_honours_a_safe_redirect() {
        let config = Arc::new(create_test_config());
        let mut parts = parts_with_redirect(&config, "%2Fdashboard");

        let response = OidcLogoutHandler::from_discovery()
            .handle_logout(&mut parts, config, Arc::new(SessionCache))
            .await
            .unwrap();

        assert!(body(response).await.contains("URL=/dashboard"));
    }

    #[test]
    fn end_session_url_encodes_parameters() {
        let url = end_session_url(
            "https://idp.example.com/logout",
            "a.b.c",
            "https://app.example.com/bye?x=1&y=2",
            None,
        )
        .unwrap();

        assert_eq!(
            query(&url),
            vec![
                ("id_token_hint".to_string(), "a.b.c".to_string()),
                (
                    "post_logout_redirect_uri".to_string(),
                    "https://app.example.com/bye?x=1&y=2".to_string()
                ),
            ]
        );
    }

    #[test]
    fn end_session_url_encodes_state() {
        let url = end_session_url(
            "https://idp.example.com/logout",
            "a.b.c",
            "https://app.example.com/auth/logout/callback",
            Some("/dashboard?tab=1"),
        )
        .unwrap();

        assert!(
            query(&url).contains(&("state".to_string(), "/dashboard?tab=1".to_string())),
            "{url}"
        );
    }

    #[test]
    fn end_session_url_keeps_existing_query() {
        let url = end_session_url(
            "https://idp.example.com/logout?client_id=abc",
            "a.b.c",
            "/",
            None,
        )
        .unwrap();

        let pairs = query(&url);
        assert_eq!(pairs[0], ("client_id".to_string(), "abc".to_string()));
        assert_eq!(pairs.len(), 3, "{url}");
        assert!(!url.contains("??"), "{url}");
    }

    #[test]
    fn end_session_url_rejects_invalid_endpoint() {
        assert!(matches!(
            end_session_url("not a url", "a.b.c", "/", None),
            Err(Error::NotValidUri(_))
        ));
    }
}
