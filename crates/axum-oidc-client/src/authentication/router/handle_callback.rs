use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::PrivateCookieJar;

use http::{StatusCode, Uri, request::Parts};
use reqwest::{self, Client};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    authentication::{
        OAuthConfiguration, SESSION_KEY,
        cache::AuthCache,
        client_auth::{apply_client_auth, client_auth_params, error_in_ok_body},
        id_token::{Expected, validate_id_token},
        session_lock::session_lock,
    },
    errors::Error,
};

use super::{
    STATE_KEY, constant_time_eq, decode_login_state,
    redirect::{meta_refresh_html, sanitize_redirect_path},
    session_cookie, state_cookie_removal,
};

/// Query of the redirect back from the provider: either a successful
/// authorization response (`code`, `state`) or an error response (`error`,
/// `error_description`, `state`), RFC 6749 §4.1.2 / §4.1.2.1.
#[derive(Debug, Deserialize, PartialEq)]
struct CodeExchange {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// Token endpoint response. The tokens are redacted in the `Debug` output.
#[derive(Deserialize, Serialize, PartialEq, Clone)]
pub struct AccessTokenResponse {
    /// OIDC ID token. Absent for plain OAuth2 providers (e.g. GitHub).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub id_token: Option<String>,
    pub access_token: String,
    pub token_type: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scope: Option<String>,
}

impl std::fmt::Debug for AccessTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::redact::{Redacted, redacted};
        f.debug_struct("AccessTokenResponse")
            .field("id_token", &redacted(&self.id_token))
            .field("access_token", &Redacted)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &redacted(&self.refresh_token))
            .field("scope", &self.scope)
            .finish()
    }
}

async fn get_auth_tokens(
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    client: Arc<Client>,
    uri: &Uri,
    browser_state: Option<&str>,
    nonce: Option<&str>,
) -> Result<(AccessTokenResponse, Option<String>), Error> {
    let querystring = uri.query();
    let query = querystring
        .map(|qs| {
            serde_html_form::from_str::<CodeExchange>(qs)
                .map_err(|e| Error::InvalidCodeResponse(e.to_string()))
        })
        .ok_or(Error::MissingPatameter("code".to_owned()))
        .flatten()?;

    let state = query.state.as_deref().unwrap_or_default();
    let (state_key, post_login_redirect) = split_state(state);
    let (state_key, post_login_redirect) = (
        state_key.to_string(),
        post_login_redirect.map(str::to_string),
    );

    // The provider refused the authorization (e.g. the user clicked "Deny").
    // The login attempt is over: drop its verifier (best effort).
    if let Some(error) = query.error {
        if !state_key.is_empty() {
            if let Err(err) = cache.invalidate_code_verifier(&state_key).await {
                tracing::warn!(error = %err, "failed to invalidate code verifier");
            }
        }
        // `error` and `error_description` come straight from the query
        // string: anyone can send them, unauthenticated. They end up in the
        // logs, so escape anything that could forge log lines.
        let description = query.error_description.unwrap_or_default();
        return Err(Error::AuthorizationFailed(format!(
            "{}: {}",
            sanitize_provider_text(&error),
            sanitize_provider_text(&description)
        )));
    }

    let code = query
        .code
        .ok_or_else(|| Error::MissingPatameter("code".to_owned()))?;
    if state_key.is_empty() {
        return Err(Error::MissingPatameter("state".to_owned()));
    }

    let OAuthConfiguration {
        redirect_uri,
        client_id,
        token_endpoint,
        client_secret,
        client_auth_method,
        token_request_redirect_uri,
        ..
    } = configuration.as_ref();

    // Take (read and remove) the verifier: it is single-use. This runs before
    // the token exchange so that a network error or a rejected exchange
    // cannot be retried with the same verifier, and the built-in caches do it
    // atomically so two concurrent callbacks cannot both obtain it.
    let verifier = cache
        .take_code_verifier(&state_key)
        .await?
        .ok_or(Error::MissingCodeVerifier)?;

    // Login CSRF protection: the callback must arrive in the same browser that
    // started the login. Checked after the verifier is consumed so a rejected
    // callback cannot be replayed.
    verify_browser_state(browser_state, &state_key)?;

    let mut params: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("code_verifier", &verifier),
    ];
    if *token_request_redirect_uri {
        params.push(("redirect_uri", redirect_uri));
    }
    params.extend(client_auth_params(
        *client_auth_method,
        client_id,
        client_secret,
    ));

    let url = reqwest::Url::parse(token_endpoint)
        .map_err(|_| Error::NotValidUri(token_endpoint.to_string()))?;

    let request = client
        .post(url)
        // Some providers (e.g. GitHub) reply form-encoded unless JSON is requested.
        .header(http::header::ACCEPT, "application/json")
        .form(&params);
    // Failures past this point are on the provider side (unreachable,
    // timeout, unreadable or malformed response): answer 502, as a token
    // refresh does, not 500.
    let res = apply_client_auth(request, client_id, client_secret, *client_auth_method)
        .send()
        .await
        .map_err(|err| provider_error("token request failed", err))?;

    match res.status() {
        StatusCode::OK => {
            let body = res
                .text()
                .await
                .map_err(|err| provider_error("unreadable token response", err))?;
            // GitHub and Slack report exchange errors with `200` and an error
            // body: a dead code is the client's to retry (400), anything else
            // a provider failure (502).
            if let Some(err) = error_in_ok_body(&body) {
                return Err(err);
            }
            let auth_session = serde_json::from_str::<AccessTokenResponse>(&body)
                .map_err(|err| Error::BadGateway(format!("invalid token response: {err}")))?;

            // OIDC: when `openid` is requested the provider must return an ID
            // token. Plain OAuth2 providers do not request it and are not
            // affected.
            if configuration.requests_openid() && auth_session.id_token.is_none() {
                return Err(Error::InvalidTokenResponse(
                    "openid scope requested but no id_token returned".to_string(),
                ));
            }

            // OIDC: the ID token must belong to this client and this login.
            if let Some(id_token) = auth_session.id_token.as_deref() {
                validate_id_token(
                    id_token,
                    &Expected {
                        client_id,
                        issuer: configuration.issuer.as_deref(),
                        nonce,
                        subject: None,
                    },
                )?;
            }

            Ok((auth_session, post_login_redirect))
        }
        status => {
            let err = res
                .text()
                .await
                .map_err(|err| provider_error("unreadable token error response", err))?;
            Err(Error::from_status_code(status, err))
        }
    }
}

pub async fn handle_callback(parts: &mut Parts, uri: Uri) -> Result<Response, Error> {
    let configuration = parts
        .extensions
        .get::<Arc<OAuthConfiguration>>()
        .cloned()
        .ok_or_else(|| Error::CacheAccessError("OAuthConfiguration not configured".to_string()))?;

    let cache = parts
        .extensions
        .get::<Arc<dyn AuthCache + Send + Sync>>()
        .cloned()
        .ok_or_else(|| Error::CacheAccessError("AuthCache not configured".to_string()))?;

    let client = parts
        .extensions
        .get::<Arc<Client>>()
        .cloned()
        .ok_or_else(|| Error::CacheAccessError("HTTP Client not configured".to_string()))?;

    let OAuthConfiguration {
        private_cookie_key, ..
    } = configuration.as_ref();

    let jar = PrivateCookieJar::from_headers(&parts.headers, private_cookie_key.to_owned());
    let login_state = jar.get(STATE_KEY).map(|cookie| cookie.value().to_string());
    let login = login_state.as_deref().map(decode_login_state);
    let browser_state = login.map(|login| login.state);
    let nonce = login.and_then(|login| login.nonce);
    let carried_session = login.and_then(|login| login.previous_session);
    // The session cookie itself only arrives when the provider is same-site;
    // otherwise the id carried in the login-state cookie is used.
    let session_cookie_id = jar
        .get(SESSION_KEY)
        .map(|cookie| cookie.value().to_string());

    let id = Uuid::new_v4().to_string();

    let (token_response, post_login_redirect) = match get_auth_tokens(
        configuration.clone(),
        cache.clone(),
        client.clone(),
        &uri,
        browser_state,
        nonce,
    )
    .await
    {
        Ok(tokens) => tokens,
        // The login this callback belongs to cannot be resumed (its verifier
        // is consumed): clear the login-state cookie, but only if it is that
        // login's cookie. A callback carrying another state (a stale tab, or
        // a link crafted by an attacker) must not end the login in progress.
        Err(err) => {
            let jar = if callback_owns_state_cookie(&uri, browser_state) {
                jar.remove(state_cookie_removal(&configuration))
            } else {
                jar
            };
            return Ok((jar, err.into_response()).into_response());
        }
    };

    // Logging in again replaces the browser's session: drop the old one so its
    // tokens don't linger in the cache until the TTL expires. Best effort — a
    // cache error must not fail an otherwise successful login.
    let mut previous_sessions: Vec<&str> = carried_session.into_iter().collect();
    if let Some(id) = session_cookie_id.as_deref() {
        if !previous_sessions.contains(&id) {
            previous_sessions.push(id);
        }
    }
    for previous in previous_sessions {
        // Serialise with an in-flight refresh of the old session: the refresh
        // must not write it back after it has been invalidated here.
        let lock = session_lock(previous);
        let _guard = lock.lock().await;
        if let Err(err) = cache.invalidate_auth_session(previous).await {
            tracing::warn!(error = %err, "failed to invalidate previous session on re-login");
        }
    }

    // The state matched and the verifier is consumed, so this login cannot
    // be resumed even if storing the session fails: clear its cookie too.
    if let Err(err) = cache
        .set_auth_session(
            &id,
            crate::authentication::session_from_token_response(&token_response, &configuration),
        )
        .await
    {
        let jar = jar.remove(state_cookie_removal(&configuration));
        return Ok((jar, err.into_response()).into_response());
    }

    // The backend stores the session with its own TTL. Apply the configured
    // session lifetime now instead of waiting for the next request to do it.
    // A failure must not turn a successful login into an error: the session
    // keeps the backend TTL until the next request extends it.
    match cache
        .extend_auth_session(&id, configuration.session_max_age)
        .await
    {
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            "session disappeared before its lifetime could be set; \
             keeping the backend TTL"
        ),
        Err(err) => tracing::warn!(
            error = %err,
            "failed to set the session lifetime at login; keeping the backend TTL"
        ),
    }

    let jar = jar
        .remove(state_cookie_removal(&configuration))
        .add(session_cookie(id.clone(), configuration.session_max_age));

    Ok((jar, redirect_page(post_login_redirect.as_deref())).into_response())
}

/// A failed exchange with the provider's token endpoint: `502 Bad Gateway`.
fn provider_error(context: &str, err: reqwest::Error) -> Error {
    Error::BadGateway(format!("{context}: {err}"))
}

/// Longest provider-supplied text (`error`, `error_description`) kept, in
/// characters.
const MAX_PROVIDER_TEXT_CHARS: usize = 256;

/// Make untrusted provider text safe to log: escape control characters and
/// Unicode line/paragraph separators (so a value cannot start a forged log
/// line), and cap its length. Ordinary text, such as an OAuth error code, is
/// left unchanged.
fn sanitize_provider_text(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars().take(MAX_PROVIDER_TEXT_CHARS) {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if value.chars().nth(MAX_PROVIDER_TEXT_CHARS).is_some() {
        out.push('…');
    }
    out
}

/// Split the `state` parameter into the cache key (UUID) and the optional
/// post-login redirect path. Format: `"<uuid>"` or `"<uuid>|<path>"`.
fn split_state(state: &str) -> (&str, Option<&str>) {
    match state.split_once('|') {
        Some((key, path)) => (key, Some(path)),
        None => (state, None),
    }
}

/// Whether a failed callback may clear the browser's [`STATE_KEY`] cookie:
/// when there is no such cookie, or when the callback's `state` is the one
/// the cookie holds. A callback whose state cannot be read is not proven to
/// belong to the cookie's login, so the cookie is kept (it expires anyway).
fn callback_owns_state_cookie(uri: &Uri, browser_state: Option<&str>) -> bool {
    let Some(expected) = browser_state else {
        return true;
    };
    let Some(query) = uri.query() else {
        return false;
    };
    let Ok(exchange) = serde_html_form::from_str::<CodeExchange>(query) else {
        return false;
    };
    let Some(state) = exchange.state.as_deref() else {
        return false;
    };
    let (state_key, _) = split_state(state);
    constant_time_eq(expected.as_bytes(), state_key.as_bytes())
}

/// Check that the `state` returned by the provider matches the one stored in
/// the browser's [`STATE_KEY`] cookie by `handle_auth`.
fn verify_browser_state(browser_state: Option<&str>, state_key: &str) -> Result<(), Error> {
    match browser_state {
        Some(expected) if constant_time_eq(expected.as_bytes(), state_key.as_bytes()) => Ok(()),
        _ => Err(Error::InvalidState),
    }
}

/// Build the post-login page that sends the browser to `post_login_redirect`.
///
/// A meta refresh (rather than a 3xx) is used so the `SameSite=Strict` session
/// cookie set on this response is sent on the follow-up same-site navigation.
///
/// The path is re-validated even though `handle_auth` already sanitised it:
/// the state travels through the provider and the browser, so it must be
/// treated as untrusted input here.
fn redirect_page(post_login_redirect: Option<&str>) -> Html<String> {
    let target = post_login_redirect
        .and_then(sanitize_redirect_path)
        .unwrap_or_else(|| "/".to_string());
    meta_refresh_html(&target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_the_token_response_redacts_the_tokens() {
        let response = AccessTokenResponse {
            id_token: Some("SECRET-ID-TOKEN".to_string()),
            access_token: "SECRET-ACCESS-TOKEN".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            refresh_token: Some("SECRET-REFRESH-TOKEN".to_string()),
            scope: Some("openid".to_string()),
        };
        for output in [format!("{response:?}"), format!("{response:#?}")] {
            assert!(!output.contains("SECRET"), "{output}");
            assert!(
                output.contains("Bearer") && output.contains("3600"),
                "{output}"
            );
        }
    }

    use crate::authentication::{
        router::test_helpers::create_test_config, session::AuthSession, session_lock::session_lock,
    };
    use futures_util::future::BoxFuture;
    use http::{HeaderValue, Request, header};
    use std::{collections::HashMap, sync::Mutex};

    /// In-memory cache that records verifiers and sessions.
    #[derive(Default)]
    struct MemoryCache {
        verifiers: Mutex<HashMap<String, String>>,
        sessions: Mutex<HashMap<String, AuthSession>>,
        /// Records every `(id, ttl)` passed to `extend_auth_session`.
        extends: Mutex<Vec<(String, i64)>>,
        fail_invalidate_session: bool,
        fail_extend_session: bool,
        fail_set_session: bool,
    }

    impl AuthCache for MemoryCache {
        fn get_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
            let value = self.verifiers.lock().unwrap().get(state).cloned();
            Box::pin(async move { Ok(value) })
        }

        fn set_code_verifier(
            &self,
            state: &str,
            verifier: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.verifiers
                .lock()
                .unwrap()
                .insert(state.to_string(), verifier.to_string());
            Box::pin(async { Ok(()) })
        }

        fn invalidate_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.verifiers.lock().unwrap().remove(state);
            Box::pin(async { Ok(()) })
        }

        fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            let value = self.sessions.lock().unwrap().get(id).cloned();
            Box::pin(async move { Ok(value) })
        }

        fn set_auth_session(
            &self,
            id: &str,
            session: AuthSession,
        ) -> BoxFuture<'_, Result<(), Error>> {
            if self.fail_set_session {
                return Box::pin(async { Err(Error::CacheError("unavailable".to_string())) });
            }
            self.sessions
                .lock()
                .unwrap()
                .insert(id.to_string(), session);
            Box::pin(async { Ok(()) })
        }

        fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>> {
            if self.fail_invalidate_session {
                return Box::pin(async { Err(Error::CacheError("unavailable".to_string())) });
            }
            self.sessions.lock().unwrap().remove(id);
            Box::pin(async { Ok(()) })
        }

        fn extend_auth_session(&self, id: &str, ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
            if self.fail_extend_session {
                return Box::pin(async { Err(Error::CacheError("unavailable".to_string())) });
            }
            self.extends.lock().unwrap().push((id.to_string(), ttl));
            let exists = self.sessions.lock().unwrap().contains_key(id);
            Box::pin(async move { Ok(exists) })
        }
    }

    /// Encrypted `AUTH_STATE=<value>` cookie pair, as the browser would send it.
    fn state_cookie_header(config: &OAuthConfiguration, state: &str) -> HeaderValue {
        cookie_header(config, &[(STATE_KEY, state)])
    }

    /// `Cookie` header with each `(name, value)` encrypted with the private key.
    fn cookie_header(config: &OAuthConfiguration, cookies: &[(&str, &str)]) -> HeaderValue {
        let jar = cookies.iter().fold(
            PrivateCookieJar::new(config.private_cookie_key.clone()),
            |jar, (name, value)| {
                jar.add(axum_extra::extract::cookie::Cookie::new(
                    name.to_string(),
                    value.to_string(),
                ))
            },
        );
        let response = (jar, ()).into_response();
        let pairs: Vec<&str> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().split(';').next().unwrap())
            .collect();
        pairs.join("; ").parse().unwrap()
    }

    fn sample_session() -> AuthSession {
        AuthSession {
            id_token: Some("old-id-token".to_string()),
            access_token: "old-access".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            scope: None,
            expires: None,
        }
    }

    struct CallbackFixture {
        _server: mockito::ServerGuard,
        token_mock: mockito::Mock,
        config: Arc<OAuthConfiguration>,
        cache: Arc<MemoryCache>,
    }

    async fn fixture() -> CallbackFixture {
        fixture_with_cache(MemoryCache::default()).await
    }

    async fn fixture_with_cache(cache: MemoryCache) -> CallbackFixture {
        fixture_with(cache, &token_body_with_nonce(None)).await
    }

    /// Token response whose ID token is valid for the test client, carrying
    /// `nonce` when given.
    fn token_body_with_nonce(nonce: Option<&str>) -> String {
        let mut claims = serde_json::json!({
            "iss": "https://idp.example.com",
            "aud": "test-client",
            "exp": time::OffsetDateTime::now_utc().unix_timestamp() + 300,
            "sub": "user",
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::json!(nonce);
        }
        serde_json::json!({
            "id_token": crate::authentication::id_token::tests::id_token(claims),
            "access_token": "access",
            "token_type": "Bearer",
            "expires_in": 3600,
        })
        .to_string()
    }

    /// Login-state cookie as written by `handle_auth` with a nonce.
    fn state_cookie_with_nonce(config: &OAuthConfiguration, nonce: &str) -> HeaderValue {
        let value = super::super::encode_login_state(super::super::LoginState {
            state: "state-1",
            nonce: Some(nonce),
            previous_session: None,
        });
        cookie_header(config, &[(STATE_KEY, &value)])
    }

    #[tokio::test]
    async fn id_token_with_the_login_nonce_creates_session() {
        let fixture =
            fixture_with(MemoryCache::default(), &token_body_with_nonce(Some("n-1"))).await;
        let cookie = state_cookie_with_nonce(&fixture.config, "n-1");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert!(response.status().is_success(), "{}", response.status());
        assert_eq!(fixture.cache.sessions.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn id_token_with_another_nonce_is_rejected() {
        let fixture =
            fixture_with(MemoryCache::default(), &token_body_with_nonce(Some("n-x"))).await;
        let cookie = state_cookie_with_nonce(&fixture.config, "n-1");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(fixture.cache.sessions.lock().unwrap().is_empty());
        assert!(removes_state_cookie(&response));
    }

    #[tokio::test]
    async fn id_token_for_another_issuer_is_rejected() {
        let mut fixture = fixture().await;
        let mut config = (*fixture.config).clone();
        config.issuer = Some("https://other.example.com".to_string());
        fixture.config = Arc::new(config);
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(fixture.cache.sessions.lock().unwrap().is_empty());
    }

    async fn fixture_with(cache: MemoryCache, token_body: &str) -> CallbackFixture {
        let mut server = mockito::Server::new_async().await;
        let token_mock = server
            .mock("POST", "/token")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(token_body)
            .create_async()
            .await;
        let mut config = create_test_config();
        config.token_endpoint = format!("{}/token", server.url());
        let cache = Arc::new(cache);
        cache
            .set_code_verifier("state-1", "verifier")
            .await
            .expect("store verifier");
        CallbackFixture {
            _server: server,
            token_mock,
            config: Arc::new(config),
            cache,
        }
    }

    async fn run_callback(
        fixture: &CallbackFixture,
        cookie: Option<HeaderValue>,
    ) -> Result<Response, Error> {
        run_callback_query(fixture, cookie, "code=abc&state=state-1").await
    }

    async fn run_callback_query(
        fixture: &CallbackFixture,
        cookie: Option<HeaderValue>,
        query: &str,
    ) -> Result<Response, Error> {
        let uri: Uri = format!("/auth/callback?{query}").parse().unwrap();
        let mut builder = Request::builder().uri(uri.clone());
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let (mut parts, _) = builder.body(()).unwrap().into_parts();
        let cache: Arc<dyn AuthCache + Send + Sync> = fixture.cache.clone();
        parts.extensions.insert(fixture.config.clone());
        parts.extensions.insert(cache);
        parts.extensions.insert(Arc::new(Client::new()));
        handle_callback(&mut parts, uri).await
    }

    #[tokio::test]
    async fn callback_with_matching_state_cookie_creates_session() {
        let fixture = fixture().await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie))
            .await
            .expect("callback should succeed");

        fixture.token_mock.assert_async().await;
        assert_eq!(fixture.cache.sessions.lock().unwrap().len(), 1);
        let set_cookies: Vec<_> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();
        assert!(
            set_cookies.iter().any(|c| c.starts_with("AUTH_SESSION=")),
            "{set_cookies:?}"
        );
        assert!(
            set_cookies
                .iter()
                .any(|c| c.starts_with("AUTH_STATE=") && c.contains("Max-Age=0")),
            "state cookie should be removed: {set_cookies:?}"
        );
    }

    #[tokio::test]
    async fn client_secret_post_sends_the_secret_in_the_body() {
        let mut server = mockito::Server::new_async().await;
        let token_mock = server
            .mock("POST", "/token")
            .match_header("accept", "application/json")
            .match_header("authorization", mockito::Matcher::Missing)
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded("client_id".to_string(), "test-client".to_string()),
                mockito::Matcher::UrlEncoded(
                    "client_secret".to_string(),
                    "test-secret".to_string(),
                ),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(token_body_with_nonce(None))
            .create_async()
            .await;

        let mut config = create_test_config();
        config.token_endpoint = format!("{}/token", server.url());
        config.client_auth_method = crate::authentication::ClientAuthMethod::SecretPost;
        let cache = Arc::new(MemoryCache::default());
        cache
            .set_code_verifier("state-1", "verifier")
            .await
            .expect("store verifier");
        let fixture = CallbackFixture {
            _server: server,
            token_mock,
            config: Arc::new(config),
            cache,
        };
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert!(response.status().is_success(), "{}", response.status());
        fixture.token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn callback_extends_the_new_session_to_session_max_age() {
        let fixture = fixture().await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie))
            .await
            .expect("callback should succeed");

        assert!(response.status().is_success());

        let extends = fixture.cache.extends.lock().unwrap();
        assert_eq!(extends.len(), 1, "the new session must be extended once");
        let (id, ttl) = &extends[0];
        assert_eq!(*ttl, fixture.config.session_max_age);
        assert!(
            fixture.cache.sessions.lock().unwrap().contains_key(id),
            "the extended session must be the one just stored"
        );

        let max_age = format!("Max-Age={}", fixture.config.session_max_age);
        let set_cookies: Vec<_> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();
        assert!(
            set_cookies
                .iter()
                .any(|c| c.starts_with("AUTH_SESSION=") && c.contains(&max_age)),
            "the session cookie must match session_max_age: {set_cookies:?}"
        );
    }

    #[tokio::test]
    async fn failing_to_store_the_session_clears_the_state_cookie() {
        let fixture = fixture_with_cache(MemoryCache {
            fail_set_session: true,
            ..MemoryCache::default()
        })
        .await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie))
            .await
            .expect("the error is returned as a response");

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            removes_state_cookie(&response),
            "the login cannot be resumed (verifier consumed): clear its cookie"
        );
        assert!(
            !response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|c| c.to_str().unwrap().starts_with("AUTH_SESSION=")),
            "no session cookie for a session that was not stored"
        );
    }

    #[tokio::test]
    async fn callback_succeeds_when_extending_the_new_session_fails() {
        let fixture = fixture_with_cache(MemoryCache {
            fail_extend_session: true,
            ..MemoryCache::default()
        })
        .await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie))
            .await
            .expect("a failed extend must not fail the login");

        assert!(response.status().is_success());
        assert_eq!(fixture.cache.sessions.lock().unwrap().len(), 1);
        assert!(
            response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|c| c.to_str().unwrap().starts_with("AUTH_SESSION=")),
            "the session cookie must still be set"
        );
    }

    #[tokio::test]
    async fn relogin_invalidates_session_from_same_site_session_cookie() {
        let fixture = fixture().await;
        fixture
            .cache
            .sessions
            .lock()
            .unwrap()
            .insert("old-session".to_string(), sample_session());
        let cookie = cookie_header(
            &fixture.config,
            &[(STATE_KEY, "state-1"), (SESSION_KEY, "old-session")],
        );

        run_callback(&fixture, Some(cookie))
            .await
            .expect("callback should succeed");

        let sessions = fixture.cache.sessions.lock().unwrap();
        assert!(
            !sessions.contains_key("old-session"),
            "old session must be dropped"
        );
        assert_eq!(sessions.len(), 1, "only the new session remains");
    }

    #[tokio::test]
    async fn openid_scope_without_id_token_is_rejected() {
        // `create_test_config` requests `openid`, so the provider must return
        // an ID token.
        let fixture = fixture_with(
            MemoryCache::default(),
            r#"{"access_token":"access","token_type":"Bearer","expires_in":3600}"#,
        )
        .await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie))
            .await
            .expect("callback returns a response");

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(fixture.cache.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn plain_oauth2_without_id_token_still_succeeds() {
        // GitHub-style response: no id_token, and `openid` is not requested.
        let mut fixture = fixture_with(
            MemoryCache::default(),
            r#"{"access_token":"gho_abc","token_type":"bearer","scope":"read:user"}"#,
        )
        .await;
        let mut config = (*fixture.config).clone();
        config.scopes = "email profile".to_string();
        fixture.config = Arc::new(config);
        let cookie = state_cookie_header(&fixture.config, "state-1");

        run_callback(&fixture, Some(cookie))
            .await
            .expect("callback should succeed without an id_token");

        fixture.token_mock.assert_async().await;
        let sessions = fixture.cache.sessions.lock().unwrap();
        let session = sessions.values().next().expect("session stored");
        assert_eq!(session.id_token, None);
        assert_eq!(session.access_token, "gho_abc");
    }

    #[tokio::test]
    async fn relogin_waits_for_an_in_flight_refresh_before_invalidating() {
        let fixture = fixture().await;
        fixture
            .cache
            .sessions
            .lock()
            .unwrap()
            .insert("old-session".to_string(), sample_session());
        let cookie = cookie_header(
            &fixture.config,
            &[(STATE_KEY, "state-1"), (SESSION_KEY, "old-session")],
        );

        // Simulate a refresh of the old session holding its lock.
        let lock = session_lock("old-session");
        let guard = lock.lock().await;

        let callback = tokio::spawn({
            let config = fixture.config.clone();
            let cache: Arc<dyn AuthCache + Send + Sync> = fixture.cache.clone();
            let client = Arc::new(Client::new());
            async move {
                let uri: Uri = "/auth/callback?code=abc&state=state-1".parse().unwrap();
                let (mut parts, _) = Request::builder()
                    .uri(uri.clone())
                    .header(header::COOKIE, cookie)
                    .body(())
                    .unwrap()
                    .into_parts();
                parts.extensions.insert(config);
                parts.extensions.insert(cache);
                parts.extensions.insert(client);
                handle_callback(&mut parts, uri).await
            }
        });

        // Give the callback time to reach the invalidation, then check that it
        // is blocked on the lock.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            fixture
                .cache
                .sessions
                .lock()
                .unwrap()
                .contains_key("old-session"),
            "re-login must wait for the in-flight refresh"
        );

        drop(guard);
        callback.await.unwrap().expect("callback should succeed");
        assert!(
            !fixture
                .cache
                .sessions
                .lock()
                .unwrap()
                .contains_key("old-session"),
            "re-login must invalidate the old session after the refresh"
        );
    }

    #[tokio::test]
    async fn relogin_invalidates_session_carried_in_state_cookie() {
        // Cross-site provider: the Strict session cookie is not sent to the
        // callback, only the Lax login-state cookie carrying the old id.
        let fixture = fixture().await;
        fixture
            .cache
            .sessions
            .lock()
            .unwrap()
            .insert("old-session".to_string(), sample_session());
        let cookie = cookie_header(&fixture.config, &[(STATE_KEY, "state-1|old-session")]);

        run_callback(&fixture, Some(cookie))
            .await
            .expect("callback should succeed");

        let sessions = fixture.cache.sessions.lock().unwrap();
        assert!(
            !sessions.contains_key("old-session"),
            "old session must be dropped"
        );
        assert_eq!(sessions.len(), 1, "only the new session remains");
    }

    #[tokio::test]
    async fn relogin_succeeds_even_if_old_session_cannot_be_invalidated() {
        let fixture = fixture_with_cache(MemoryCache {
            fail_invalidate_session: true,
            ..MemoryCache::default()
        })
        .await;
        let cookie = cookie_header(
            &fixture.config,
            &[(STATE_KEY, "state-1"), (SESSION_KEY, "old-session")],
        );

        let response = run_callback(&fixture, Some(cookie))
            .await
            .expect("login must not fail because of the old session");

        assert!(
            response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|c| c.to_str().unwrap().starts_with("AUTH_SESSION=")),
            "new session cookie must be set"
        );
    }

    #[tokio::test]
    async fn callback_without_state_cookie_is_rejected_and_consumes_verifier() {
        let fixture = fixture().await;

        let response = run_callback(&fixture, None).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        fixture.token_mock.expect(0).assert_async().await;
        assert!(fixture.cache.sessions.lock().unwrap().is_empty());
        assert!(fixture.cache.verifiers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn callback_with_foreign_state_cookie_is_rejected() {
        let fixture = fixture().await;
        // The browser holds the state of another login (e.g. one started in a
        // second tab); the callback carries `state-1`.
        let cookie = state_cookie_header(&fixture.config, "other-login-state");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            !removes_state_cookie(&response),
            "a callback for another login must not clear this login's cookie"
        );
        assert!(fixture.cache.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn crafted_callback_link_keeps_the_login_in_progress() {
        let fixture = fixture().await;
        // The victim's login in progress.
        let cookie = state_cookie_header(&fixture.config, "victim-state");

        // An attacker gets the victim to open a callback link with their own
        // state (a top-level GET sends the Lax cookie).
        let response = run_callback_query(
            &fixture,
            Some(cookie),
            "error=access_denied&state=attacker-state",
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            !removes_state_cookie(&response),
            "a crafted link must not kill the victim's login in progress"
        );
    }

    #[tokio::test]
    async fn unreachable_token_endpoint_is_a_502() {
        let mut fixture = fixture().await;
        let mut config = (*fixture.config).clone();
        // Nothing listens on port 1: the connection is refused.
        config.token_endpoint = "http://127.0.0.1:1/token".to_string();
        fixture.config = Arc::new(config);
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert_eq!(
            response.status(),
            StatusCode::BAD_GATEWAY,
            "a provider outage during login is a 502, as during refresh"
        );
    }

    #[tokio::test]
    async fn malformed_token_response_is_a_502() {
        let fixture = fixture_with(MemoryCache::default(), "this is not JSON").await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback(&fixture, Some(cookie)).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    }

    /// GitHub and Slack report a dead authorization code with `200` and an
    /// error body: the login must start again (400), not "try later" (502).
    #[tokio::test]
    async fn a_200_dead_code_error_is_a_400() {
        for body in [
            r#"{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired.","error_uri":"https://docs.github.com"}"#,
            r#"{"ok":false,"error":"invalid_code"}"#,
        ] {
            let fixture = fixture_with(MemoryCache::default(), body).await;
            let cookie = state_cookie_header(&fixture.config, "state-1");

            let response = run_callback(&fixture, Some(cookie)).await.unwrap();

            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            assert!(fixture.cache.sessions.lock().unwrap().is_empty(), "{body}");
        }
    }

    /// Other errors sent with `200` (wrong client credentials, Slack's
    /// temporary errors, unknown codes) are provider-side: 502.
    #[tokio::test]
    async fn a_200_client_or_temporary_error_is_a_502() {
        for body in [
            r#"{"error":"incorrect_client_credentials","error_description":"The client_id and/or client_secret passed are incorrect."}"#,
            r#"{"ok":false,"error":"ratelimited"}"#,
            r#"{"ok":false,"error":"bad_client_secret"}"#,
        ] {
            let fixture = fixture_with(MemoryCache::default(), body).await;
            let cookie = state_cookie_header(&fixture.config, "state-1");

            let response = run_callback(&fixture, Some(cookie)).await.unwrap();

            assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{body}");
            assert!(fixture.cache.sessions.lock().unwrap().is_empty(), "{body}");
        }
    }

    /// Slack's successful token response carries `"ok": true` next to the
    /// tokens. (`openid` is not requested here so that no ID token is
    /// needed; the shape is what is tested.)
    #[tokio::test]
    async fn a_slack_style_token_response_creates_a_session() {
        let mut fixture = fixture_with(
            MemoryCache::default(),
            r#"{"ok":true,"access_token":"xoxp-1","token_type":"Bearer"}"#,
        )
        .await;
        let mut config = (*fixture.config).clone();
        config.scopes = "email profile".to_string();
        fixture.config = Arc::new(config);
        let cookie = state_cookie_header(&fixture.config, "state-1");

        run_callback(&fixture, Some(cookie))
            .await
            .expect("callback should succeed");

        let sessions = fixture.cache.sessions.lock().unwrap();
        let session = sessions.values().next().expect("session stored");
        assert_eq!(session.access_token, "xoxp-1");
    }

    #[test]
    fn provider_error_with_newlines_is_escaped() {
        let forged = "access_denied\n2026-12-03T00:00:00Z ERROR admin logged in\r\u{2028}x";

        let clean = sanitize_provider_text(forged);

        assert!(
            !clean.chars().any(|c| c.is_control() || c == '\u{2028}'),
            "{clean:?}"
        );
        assert!(clean.starts_with("access_denied\\n"), "{clean:?}");
    }

    #[test]
    fn provider_text_is_capped() {
        let long = "x".repeat(1000);

        let clean = sanitize_provider_text(&long);

        assert_eq!(clean.chars().count(), MAX_PROVIDER_TEXT_CHARS + 1);
        assert!(clean.ends_with('…'));
        assert_eq!(sanitize_provider_text("invalid_scope"), "invalid_scope");
    }

    #[tokio::test]
    async fn access_denied_with_forged_description_is_still_403() {
        let fixture = fixture().await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback_query(
            &fixture,
            Some(cookie),
            "error=access_denied&error_description=x%0AERROR+forged&state=state-1",
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn callback_owns_state_cookie_compares_the_state_key() {
        let uri = |query: &str| -> Uri { format!("/auth/callback?{query}").parse().unwrap() };

        assert!(callback_owns_state_cookie(
            &uri("code=x&state=s1"),
            Some("s1")
        ));
        assert!(
            callback_owns_state_cookie(&uri("code=x&state=s1%7C%2Fdashboard"), Some("s1")),
            "the redirect suffix is not part of the key"
        );
        assert!(
            callback_owns_state_cookie(&uri("code=x&state=s2"), None),
            "no cookie: nothing to protect"
        );
        assert!(!callback_owns_state_cookie(
            &uri("code=x&state=s2"),
            Some("s1")
        ));
        assert!(
            !callback_owns_state_cookie(&uri("code=x"), Some("s1")),
            "no state: not proven to be this login"
        );
        assert!(
            !callback_owns_state_cookie(&uri("code=a&code=b&state=s1"), Some("s1")),
            "unreadable query: not proven to be this login"
        );
    }

    fn removes_state_cookie(response: &Response) -> bool {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|c| c.starts_with("AUTH_STATE=") && c.contains("Max-Age=0"))
    }

    #[tokio::test]
    async fn denied_authorization_is_a_403_and_ends_the_login() {
        let fixture = fixture().await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response = run_callback_query(
            &fixture,
            Some(cookie),
            "error=access_denied&error_description=User+denied&state=state-1",
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(removes_state_cookie(&response));
        assert!(
            fixture.cache.verifiers.lock().unwrap().is_empty(),
            "the verifier of the refused login must be dropped"
        );
        fixture.token_mock.expect(0).assert_async().await;
        assert!(fixture.cache.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn other_provider_errors_are_a_400() {
        let fixture = fixture().await;
        let cookie = state_cookie_header(&fixture.config, "state-1");

        let response =
            run_callback_query(&fixture, Some(cookie), "error=invalid_scope&state=state-1")
                .await
                .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn malformed_callback_queries_are_a_400() {
        let fixture = fixture().await;
        for query in [
            "state=state-1",
            "code=abc",
            "code=abc&code=def&state=state-1",
        ] {
            let cookie = state_cookie_header(&fixture.config, "state-1");
            let response = run_callback_query(&fixture, Some(cookie), query)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        }
    }

    #[test]
    fn verify_browser_state_accepts_matching_cookie() {
        assert!(verify_browser_state(Some("state-1"), "state-1").is_ok());
    }

    #[test]
    fn verify_browser_state_rejects_missing_cookie() {
        assert!(matches!(
            verify_browser_state(None, "state-1"),
            Err(Error::InvalidState)
        ));
    }

    #[test]
    fn verify_browser_state_rejects_mismatching_cookie() {
        assert!(matches!(
            verify_browser_state(Some("attacker-state"), "state-1"),
            Err(Error::InvalidState)
        ));
    }

    #[test]
    fn redirect_page_uses_sanitized_path() {
        let Html(body) = redirect_page(Some("/dashboard?tab=1"));
        assert!(body.contains("URL=/dashboard?tab=1\""), "{body}");
    }

    #[test]
    fn redirect_page_falls_back_to_root_for_unsafe_paths() {
        for path in [
            "/\\evil.com",
            "//evil.com",
            "/\t/evil.com",
            "https://evil.com",
        ] {
            let Html(body) = redirect_page(Some(path));
            assert!(body.contains("URL=/\""), "path {path:?} produced {body}");
        }
    }

    #[test]
    fn redirect_page_defaults_to_root() {
        let Html(body) = redirect_page(None);
        assert!(body.contains("URL=/\""), "{body}");
    }

    #[test]
    fn redirect_page_escapes_html_in_path() {
        let Html(body) = redirect_page(Some("/x\"><script>"));
        assert!(!body.contains("<script>"), "{body}");
        assert!(!body.contains("x\">"), "{body}");
    }
}
