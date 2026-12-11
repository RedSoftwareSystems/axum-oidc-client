use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::{PrivateCookieJar, cookie::Key};
use futures_util::future::BoxFuture;

use crate::authentication::{OAuthConfiguration, SESSION_KEY, cache::AuthCache};

use super::session_cookie;

use std::sync::Arc;

/// Whether the response already carries a `Set-Cookie` for the session cookie.
fn sets_session_cookie(response: &Response) -> bool {
    let prefix = format!("{SESSION_KEY}=");
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.starts_with(&prefix))
}

pub fn handle_default<F, E>(
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    jar: PrivateCookieJar<Key>,
    session_id: Option<String>,
    future: F,
) -> BoxFuture<'static, Result<Response, E>>
where
    F: std::future::Future<Output = Result<Response, E>> + Send + 'static,
{
    let session_max_age = configuration.session_max_age;

    Box::pin(async move {
        let response = future.await?;

        let Some(id) = session_id else {
            return Ok((jar, response).into_response());
        };

        // The handler set or removed the session cookie itself (e.g. a custom
        // logout): leave it alone.
        if sets_session_cookie(&response) {
            return Ok(response);
        }

        // The handler has already run: never replace its response.
        let jar = match cache.extend_auth_session(&id, session_max_age).await {
            Ok(true) => jar.add(session_cookie(id, session_max_age)),
            // The session no longer exists (expired, invalidated or never
            // stored): don't renew its cookie, but don't remove it either.
            // The browser may already hold a newer session cookie: a re-login
            // in another tab invalidates this session and sets a new cookie
            // while this request is in flight, and a removal in this response
            // would delete the new cookie and log the user out. A dead
            // session's cookie expires on its own (`Max-Age`); logout still
            // removes it explicitly. (See DOCUMENTATION.md, "Cookies", for
            // its per-request cost and the two-tier multi-replica case.)
            Ok(false) => {
                tracing::debug!("session no longer exists; leaving its cookie to expire");
                return Ok(response);
            }
            // If the server-side TTL could not be extended, don't extend the
            // cookie either; just return the response unchanged.
            Err(err) => {
                tracing::warn!(error = %err, "failed to extend session TTL");
                return Ok(response);
            }
        };

        Ok((jar, response).into_response())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authentication::{
            cache::AuthCache, router::test_helpers::create_test_config, session::AuthSession,
        },
        errors::Error,
    };
    use axum::http::{HeaderMap, StatusCode, header::SET_COOKIE};
    use futures_util::future::BoxFuture;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingCache {
        extended_ttl: Mutex<Option<i64>>,
        fail_extend: bool,
        missing_session: bool,
        /// Set by `invalidate_auth_session`; the session then no longer exists.
        invalidated: std::sync::atomic::AtomicBool,
    }

    impl AuthCache for RecordingCache {
        fn get_code_verifier(
            &self,
            _challenge_state: &str,
        ) -> BoxFuture<'_, Result<Option<String>, Error>> {
            Box::pin(async { Ok(None) })
        }

        fn set_code_verifier(
            &self,
            _challenge_state: &str,
            _code_verifier: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn invalidate_code_verifier(
            &self,
            _challenge_state: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn get_auth_session(&self, _id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            Box::pin(async { Ok(None) })
        }

        fn set_auth_session(
            &self,
            _id: &str,
            _session: AuthSession,
        ) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn invalidate_auth_session(&self, _id: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.invalidated
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn extend_auth_session(&self, _id: &str, ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
            if self.fail_extend {
                return Box::pin(async { Err(Error::CacheError("unavailable".to_string())) });
            }
            *self.extended_ttl.lock().unwrap() = Some(ttl);
            let exists = !self.missing_session
                && !self.invalidated.load(std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Ok(exists) })
        }
    }

    #[tokio::test]
    async fn extends_session_with_ttl_and_cookie_in_seconds() {
        let config = Arc::new(create_test_config()); // session_max_age = 1800 seconds
        let cache = Arc::new(RecordingCache::default());
        let jar =
            PrivateCookieJar::from_headers(&HeaderMap::new(), config.private_cookie_key.clone());

        let response = handle_default(
            config,
            cache.clone(),
            jar,
            Some("session-id".to_string()),
            async { Ok::<_, std::convert::Infallible>(StatusCode::OK.into_response()) },
        )
        .await
        .expect("handle_default should succeed");

        assert_eq!(*cache.extended_ttl.lock().unwrap(), Some(1800));

        let set_cookie = response
            .headers()
            .get(SET_COOKIE)
            .expect("session cookie should be set")
            .to_str()
            .expect("cookie header should be valid UTF-8");
        assert!(
            set_cookie.contains("Max-Age=1800"),
            "unexpected Set-Cookie header: {set_cookie}"
        );
    }

    #[tokio::test]
    async fn keeps_handler_response_when_session_extension_fails() {
        let config = Arc::new(create_test_config());
        let cache = Arc::new(RecordingCache {
            fail_extend: true,
            ..RecordingCache::default()
        });
        let jar =
            PrivateCookieJar::from_headers(&HeaderMap::new(), config.private_cookie_key.clone());

        let response = handle_default(config, cache, jar, Some("session-id".to_string()), async {
            Ok::<_, std::convert::Infallible>((StatusCode::CREATED, "handler body").into_response())
        })
        .await
        .expect("handle_default should succeed");

        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(
            response.headers().get(SET_COOKIE).is_none(),
            "session cookie must not be extended when the cache TTL was not"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        assert_eq!(&body[..], b"handler body");
    }

    /// The browser's (encrypted) session cookie for `id`, as request headers.
    fn jar_with_session_cookie(config: &OAuthConfiguration, id: &str) -> PrivateCookieJar<Key> {
        let issued = (
            PrivateCookieJar::new(config.private_cookie_key.clone())
                .add(session_cookie(id.to_string(), 30)),
            StatusCode::OK,
        )
            .into_response();
        let pair = issued.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::COOKIE, pair.parse().unwrap());
        PrivateCookieJar::from_headers(&headers, config.private_cookie_key.clone())
    }

    fn session_set_cookies(response: &Response) -> Vec<String> {
        response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter(|value| value.starts_with(&format!("{SESSION_KEY}=")))
            .map(str::to_string)
            .collect()
    }

    #[tokio::test]
    async fn leaves_the_cookie_alone_when_the_session_no_longer_exists() {
        let config = Arc::new(create_test_config());
        let cache = Arc::new(RecordingCache {
            missing_session: true,
            ..RecordingCache::default()
        });
        let jar = jar_with_session_cookie(&config, "dead-id");

        let response = handle_default(config, cache, jar, Some("dead-id".to_string()), async {
            Ok::<_, std::convert::Infallible>(StatusCode::OK.into_response())
        })
        .await
        .expect("handle_default should succeed");

        assert!(
            session_set_cookies(&response).is_empty(),
            "a dead session's cookie must be neither renewed nor removed: {:?}",
            session_set_cookies(&response)
        );
    }

    /// The browser's `AUTH_SESSION` value after applying `set_cookies` in
    /// order (a `Max-Age=0` cookie deletes it), starting from `initial`.
    fn browser_session_cookie(initial: Option<String>, set_cookies: &[String]) -> Option<String> {
        set_cookies.iter().fold(initial, |current, set_cookie| {
            let Some(pair) = set_cookie.split(';').next() else {
                return current;
            };
            let Some(value) = pair.strip_prefix(&format!("{SESSION_KEY}=")) else {
                return current;
            };
            if set_cookie.contains("Max-Age=0") {
                None
            } else {
                Some(value.to_string())
            }
        })
    }

    /// A request still in flight with the old cookie while the user logs in
    /// again (in another tab): the callback invalidates the old session and
    /// sets a new cookie, then this request's response arrives. The browser
    /// must still hold the new cookie.
    #[tokio::test]
    async fn a_request_spanning_a_re_login_does_not_touch_the_new_cookie() {
        let config = Arc::new(create_test_config());
        let cache = Arc::new(RecordingCache::default());
        let jar = jar_with_session_cookie(&config, "old-id");

        // The login callback's response, which sets the new session cookie.
        let login_response = (
            PrivateCookieJar::new(config.private_cookie_key.clone())
                .add(session_cookie("new-id".to_string(), 30)),
            StatusCode::OK,
        )
            .into_response();
        let login_cookies = session_set_cookies(&login_response);
        assert_eq!(login_cookies.len(), 1);

        let relogin_cache = cache.clone();
        let in_flight_response = handle_default(
            config,
            cache.clone(),
            jar,
            Some("old-id".to_string()),
            async move {
                // The re-login invalidates the old session while the handler runs.
                relogin_cache
                    .invalidate_auth_session("old-id")
                    .await
                    .unwrap();
                Ok::<_, std::convert::Infallible>(StatusCode::OK.into_response())
            },
        )
        .await
        .expect("handle_default should succeed");

        // The browser applies the login response, then the in-flight one.
        let applied: Vec<String> = login_cookies
            .iter()
            .cloned()
            .chain(session_set_cookies(&in_flight_response))
            .collect();
        let new_cookie = browser_session_cookie(None, &login_cookies);
        assert!(new_cookie.is_some());
        assert_eq!(
            browser_session_cookie(Some("old-cookie".to_string()), &applied),
            new_cookie,
            "the browser must keep the new session cookie"
        );
    }

    #[tokio::test]
    async fn keeps_a_session_cookie_set_by_the_handler() {
        let config = Arc::new(create_test_config());
        let cache = Arc::new(RecordingCache::default());
        let jar =
            PrivateCookieJar::from_headers(&HeaderMap::new(), config.private_cookie_key.clone());

        let response = handle_default(config, cache.clone(), jar, Some("id".to_string()), async {
            let mut response = StatusCode::OK.into_response();
            response.headers_mut().append(
                SET_COOKIE,
                "AUTH_SESSION=; Path=/; Max-Age=0".parse().unwrap(),
            );
            Ok::<_, std::convert::Infallible>(response)
        })
        .await
        .expect("handle_default should succeed");

        let cookies: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
        assert_eq!(
            cookies.len(),
            1,
            "the handler's cookie must not be overridden"
        );
        assert_eq!(cookies[0], "AUTH_SESSION=; Path=/; Max-Age=0");
        assert_eq!(*cache.extended_ttl.lock().unwrap(), None);
    }
}
