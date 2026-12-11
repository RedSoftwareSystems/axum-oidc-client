//! Cross-cutting scenarios for the 0.8.0 release gate.
//!
//! Each 0.8.0 fix has unit tests for its own condition. These tests run the
//! public stack end to end — `AuthenticationLayer`, the extractors,
//! `TwoTierAuthCache` over a shared SQLite L2, a provider that rotates refresh
//! tokens, and a browser that keeps cookies — where several of those fixes
//! interact:
//!
//! - two replicas sharing one L2 while the refresh token rotates;
//! - a re-login while a request carrying the old cookie (that has just
//!   refreshed its session) is still in flight;
//! - a re-login while a response that renewed the old cookie is still on its
//!   way to the browser (a known limitation, plan 37);
//! - a refresh whose request is cancelled mid-flight, seen from another replica;
//! - `AuthenticationLayer` and `JwtLayer` behind `Buffer` and a global
//!   concurrency limit, with concurrent requests sharing one refresh.
//!
//! The replicas run in one process, so they share the per-session refresh
//! lock; a real second replica would not wait on it. The cross-process path
//! (refreshing with a token another replica already rotated) is covered by the
//! unit tests in `src/extractors/shared.rs`.
//!
//! Run with: `cargo test --features full --test release_scenarios`

#![cfg(all(feature = "moka-cache", feature = "sql-cache-sqlite", feature = "jwt"))]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::error_handling::HandleErrorLayer;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode, header};
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use axum_oidc_client::auth::AuthenticationLayer;
use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
use axum_oidc_client::auth_cache::AuthCache;
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
use axum_oidc_client::extractors::AccessToken;
use axum_oidc_client::jwt::{
    Algorithm, DecodingKey, EncodingKey, JwtClaims, JwtConfigurationBuilder, JwtLayer, OidcClaims,
};
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;
use axum_oidc_client::sql_cache::{SqlAuthCache, SqlCacheConfig};
use tokio::sync::Notify;
use tower::ServiceExt;

const COOKIE_KEY: &str = "release-scenarios-cookie-key-at-least-32-bytes";

/// Lifetime the provider gives access tokens: the session sees it as expired
/// after about one second (`expires_in - 1`).
const SHORT_EXPIRES_IN: i64 = 2;

/// Long enough for a token issued with `SHORT_EXPIRES_IN` to have expired.
const PAST_EXPIRY: Duration = Duration::from_millis(1_200);

/// Any request in these tests finishes well within this time; hitting it means
/// a deadlock.
const DEADLOCK_TIMEOUT: Duration = Duration::from_secs(10);

// ── Fake provider ───────────────────────────────────────────────────────────

/// Pauses the next refresh until the test releases it.
#[derive(Default)]
struct Hold {
    /// Notified when the held refresh request has reached the provider.
    received: Notify,
    /// Notify to let the held refresh answer.
    release: Notify,
}

#[derive(Default)]
struct ProviderState {
    issued: u32,
    /// Refresh tokens that have not been rotated yet.
    live_refresh_tokens: HashSet<String>,
    /// `code` for an authorization-code exchange, otherwise the refresh token used.
    calls: Vec<String>,
    /// Refresh tokens rejected with `invalid_grant` (already rotated).
    rejected: Vec<String>,
}

/// A token endpoint that rotates refresh tokens: each refresh token works
/// once, a reused one gets `400 invalid_grant`.
#[derive(Default)]
struct Provider {
    state: Mutex<ProviderState>,
    hold: Mutex<Option<Arc<Hold>>>,
}

impl Provider {
    fn issue(&self) -> Json<serde_json::Value> {
        let mut state = self.state.lock().unwrap();
        state.issued += 1;
        let n = state.issued;
        state.live_refresh_tokens.insert(format!("refresh-{n}"));
        Json(serde_json::json!({
            "access_token": format!("access-{n}"),
            "token_type": "Bearer",
            "expires_in": SHORT_EXPIRES_IN,
            "refresh_token": format!("refresh-{n}"),
        }))
    }

    /// Hold the next refresh request until [`Hold::release`] is notified.
    fn hold_next_refresh(&self) -> Arc<Hold> {
        let hold = Arc::new(Hold::default());
        *self.hold.lock().unwrap() = Some(hold.clone());
        hold
    }

    fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    fn rejected(&self) -> Vec<String> {
        self.state.lock().unwrap().rejected.clone()
    }
}

async fn token_endpoint(
    State(provider): State<Arc<Provider>>,
    Form(form): Form<HashMap<String, String>>,
) -> axum::response::Response {
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            provider
                .state
                .lock()
                .unwrap()
                .calls
                .push("code".to_string());
            provider.issue().into_response()
        }
        Some("refresh_token") => {
            let token = form.get("refresh_token").cloned().unwrap_or_default();
            provider.state.lock().unwrap().calls.push(token.clone());

            let hold = provider.hold.lock().unwrap().take();
            if let Some(hold) = hold {
                hold.received.notify_one();
                hold.release.notified().await;
            }

            let live = provider
                .state
                .lock()
                .unwrap()
                .live_refresh_tokens
                .remove(&token);
            if live {
                provider.issue().into_response()
            } else {
                provider.state.lock().unwrap().rejected.push(token);
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid_grant" })),
                )
                    .into_response()
            }
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// Start the provider; returns it and its token endpoint URL.
async fn start_provider() -> (Arc<Provider>, String) {
    let provider = Arc::new(Provider::default());
    let app = Router::new()
        .route("/token", post(token_endpoint))
        .with_state(provider.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (provider, url)
}

// ── Application replicas ────────────────────────────────────────────────────

/// One SQLite database shared by every replica (the L2).
async fn shared_l2(dir: &tempfile::TempDir) -> Arc<dyn AuthCache + Send + Sync> {
    let path = dir.path().join("sessions.db");
    let mut config = SqlCacheConfig::default();
    config.connection_string = format!("sqlite://{}?mode=rwc", path.display());
    let cache = SqlAuthCache::new(config).await.unwrap();
    cache.init_schema().await.unwrap();
    Arc::new(cache)
}

fn auth_layer(token_endpoint: &str, l2: Arc<dyn AuthCache + Send + Sync>) -> AuthenticationLayer {
    let config = OAuthConfigurationBuilder::default()
        .with_client_id("client")
        .with_client_secret("secret")
        .with_authorization_endpoint("http://provider.invalid/authorize")
        .with_token_endpoint(token_endpoint)
        .with_redirect_uri("http://localhost/auth/callback")
        .with_post_logout_redirect_uri("http://localhost/")
        .with_private_cookie_key(COOKIE_KEY)
        // No `openid`: plain OAuth2, so the provider needs no signed ID token.
        .with_scopes(vec!["profile"])
        .with_session_max_age(1800)
        .build()
        .unwrap();
    // Each replica has its own L1 in front of the shared L2.
    let cache = Arc::new(TwoTierAuthCache::new(Some(l2), TwoTierCacheConfig::default()).unwrap());
    AuthenticationLayer::new(Arc::new(config), cache, Arc::new(DefaultLogoutHandler)).unwrap()
}

/// Lets a test hold a `/slow` request inside its handler.
#[derive(Default)]
struct Slow {
    entered: Notify,
    release: Notify,
}

/// A replica: `/token` returns the access token, `/slow` does the same after
/// [`Slow::release`].
fn replica(token_endpoint: &str, l2: Arc<dyn AuthCache + Send + Sync>, slow: Arc<Slow>) -> Router {
    Router::new()
        .route(
            "/token",
            get(|token: AccessToken| async move { token.to_string() }),
        )
        .route(
            "/slow",
            get(move |token: AccessToken| async move {
                slow.entered.notify_one();
                slow.release.notified().await;
                token.to_string()
            }),
        )
        .layer(auth_layer(token_endpoint, l2))
}

/// Holds the response of a `/token?hold` request after the authentication
/// layer is done with it, as a slow network or a buffering proxy would.
#[derive(Default)]
struct Held {
    /// Notified when the response is ready and held.
    ready: Notify,
    /// Notify to let the response go out.
    release: Notify,
}

/// Outer middleware: runs the whole stack, then holds the response of
/// `?hold` requests until [`Held::release`].
async fn hold_response(
    State(held): State<Arc<Held>>,
    request: axum::extract::Request,
    next: Next,
) -> axum::response::Response {
    let hold = request.uri().query() == Some("hold");
    let response = next.run(request).await;
    if hold {
        held.ready.notify_one();
        held.release.notified().await;
    }
    response
}

/// A replica whose `?hold` responses are held outside the authentication layer.
fn holding_replica(
    token_endpoint: &str,
    l2: Arc<dyn AuthCache + Send + Sync>,
    held: Arc<Held>,
) -> Router {
    replica(token_endpoint, l2, Arc::new(Slow::default()))
        .layer(axum::middleware::from_fn_with_state(held, hold_response))
}

// ── Browser ─────────────────────────────────────────────────────────────────

/// Keeps cookies like a browser: a `Set-Cookie` replaces the cookie of the
/// same name, and one with `Max-Age=0` deletes it.
#[derive(Clone, Default)]
struct Browser {
    cookies: Arc<Mutex<HashMap<String, String>>>,
}

impl Browser {
    /// A copy of this browser's current cookies (e.g. an old tab).
    fn snapshot(&self) -> Browser {
        Browser {
            cookies: Arc::new(Mutex::new(self.cookies.lock().unwrap().clone())),
        }
    }

    fn request(&self, uri: &str) -> Request<Body> {
        let cookie = self
            .cookies
            .lock()
            .unwrap()
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut request = Request::builder().uri(uri);
        if !cookie.is_empty() {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::empty()).unwrap()
    }

    fn store<B>(&self, response: &Response<B>) {
        let mut cookies = self.cookies.lock().unwrap();
        for set_cookie in response.headers().get_all(header::SET_COOKIE) {
            let set_cookie = set_cookie.to_str().unwrap();
            let mut parts = set_cookie.split(';').map(str::trim);
            let (name, value) = parts.next().unwrap().split_once('=').unwrap();
            let removed = parts.any(|attr| attr.eq_ignore_ascii_case("max-age=0"));
            if removed {
                cookies.remove(name);
            } else {
                cookies.insert(name.to_string(), value.to_string());
            }
        }
    }

    /// Send a request, keep its cookies, and return status and body.
    async fn get(&self, app: &Router, uri: &str) -> (StatusCode, String) {
        let response =
            tokio::time::timeout(DEADLOCK_TIMEOUT, app.clone().oneshot(self.request(uri)))
                .await
                .expect("request timed out")
                .unwrap();
        self.store(&response);
        body_of(response).await
    }

    /// Log in through `app`: start the login, then complete the callback.
    async fn login(&self, app: &Router) {
        let response = app.clone().oneshot(self.request("/auth")).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        self.store(&response);
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        let state = reqwest::Url::parse(location)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .expect("state in the authorization URL");

        let mut callback = reqwest::Url::parse("http://localhost/auth/callback").unwrap();
        callback
            .query_pairs_mut()
            .append_pair("code", "code")
            .append_pair("state", &state);
        let uri = format!("{}?{}", callback.path(), callback.query().unwrap());
        let (status, body) = self.get(app, &uri).await;
        assert_eq!(status, StatusCode::OK, "callback failed: {body}");
    }
}

async fn body_of(response: Response<Body>) -> (StatusCode, String) {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn ok(body: &str) -> (StatusCode, String) {
    (StatusCode::OK, body.to_string())
}

// ── Scenarios ───────────────────────────────────────────────────────────────

/// Plans 26, 27 (L2 read at refresh time) with refresh-token rotation: neither
/// replica ever spends a refresh token the other has already rotated, and the
/// user is never logged out.
#[tokio::test(flavor = "multi_thread")]
async fn two_replicas_follow_refresh_token_rotation_through_the_shared_l2() {
    let (provider, token_endpoint) = start_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let l2 = shared_l2(&dir).await;
    let a = replica(&token_endpoint, l2.clone(), Arc::default());
    let b = replica(&token_endpoint, l2, Arc::default());
    let browser = Browser::default();

    browser.login(&a).await;
    // B now holds the session (access-1, refresh-1) in its own L1.
    assert_eq!(browser.get(&b, "/token").await, ok("access-1"));

    tokio::time::sleep(PAST_EXPIRY).await;
    assert_eq!(browser.get(&a, "/token").await, ok("access-2"));
    // B's L1 copy is expired and holds the rotated refresh-1: it must take
    // A's refreshed session from L2 instead of refreshing again.
    assert_eq!(browser.get(&b, "/token").await, ok("access-2"));

    tokio::time::sleep(PAST_EXPIRY).await;
    // B refreshes with the latest shared refresh token; A then follows it.
    assert_eq!(browser.get(&b, "/token").await, ok("access-3"));
    assert_eq!(browser.get(&a, "/token").await, ok("access-3"));

    assert_eq!(provider.calls(), ["code", "refresh-1", "refresh-2"]);
    assert!(provider.rejected().is_empty(), "{:?}", provider.rejected());
}

/// Plans 28 (re-login cookie race) and 26/27 (refresh): a request with the
/// old cookie refreshes its session, then is still running while the user
/// logs in again. Its late response must not touch the new cookie, and the
/// old session must be gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_re_login_during_a_request_that_refreshed_the_old_session_keeps_the_new_one() {
    let (provider, token_endpoint) = start_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let slow = Arc::new(Slow::default());
    let app = replica(&token_endpoint, shared_l2(&dir).await, slow.clone());
    let browser = Browser::default();

    browser.login(&app).await;
    let old_tab = browser.snapshot();
    tokio::time::sleep(PAST_EXPIRY).await;

    // The old request refreshes (access-2) and then waits in its handler.
    let in_flight = tokio::spawn(app.clone().oneshot(browser.request("/slow")));
    tokio::time::timeout(DEADLOCK_TIMEOUT, slow.entered.notified())
        .await
        .expect("the slow request reached its handler");

    browser.login(&app).await;

    slow.release.notify_one();
    let response = in_flight.await.unwrap().unwrap();
    // The browser applies the old request's cookies last.
    browser.store(&response);
    assert_eq!(body_of(response).await, ok("access-2"));

    assert_eq!(browser.get(&app, "/token").await, ok("access-3"));
    let (status, _) = old_tab.get(&app, "/token").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the old session must be gone"
    );

    assert_eq!(provider.calls(), ["code", "refresh-1", "code"]);
    assert!(provider.rejected().is_empty(), "{:?}", provider.rejected());
}

/// Plan 37 (known limitation, accepted): a request with the old cookie
/// finishes and renews that cookie, the user logs in again in another tab, and
/// the renewed old cookie reaches the browser after the login's. It
/// overwrites the new cookie, so the next request needs a new login. There is
/// no security impact: the old session is already invalidated.
///
/// The test pins the behaviour so a change to the ordering is noticed. If the
/// renewal is made less frequent (plan 37 option (a)), keep the scenario and
/// assert that it logs the user out only when the renewal coincides with the
/// re-login.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_in_flight_during_a_re_login_logs_the_user_out() {
    let (provider, token_endpoint) = start_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let held = Arc::new(Held::default());
    let app = holding_replica(&token_endpoint, shared_l2(&dir).await, held.clone());
    let browser = Browser::default();

    browser.login(&app).await;

    // The old request completes, extends its session and renews the cookie;
    // its response is then held on the way to the browser.
    let in_flight = tokio::spawn(app.clone().oneshot(browser.request("/token?hold")));
    tokio::time::timeout(DEADLOCK_TIMEOUT, held.ready.notified())
        .await
        .expect("the held request reached the outer layer");

    // Meanwhile the user logs in again; without the late response the new
    // session works.
    browser.login(&app).await;
    let (status, _) = browser.snapshot().get(&app, "/token").await;
    assert_eq!(status, StatusCode::OK, "the new session must work");

    held.release.notify_one();
    let response = in_flight.await.unwrap().unwrap();
    let renewed: Vec<_> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .filter(|value| value.starts_with("AUTH_SESSION=") && !value.contains("Max-Age=0"))
        .collect();
    assert_eq!(renewed.len(), 1, "the held response renews the old cookie");

    // The browser applies the late response after the login's.
    browser.store(&response);
    let (status, _) = browser.get(&app, "/token").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the renewed old cookie replaced the new one"
    );

    assert_eq!(provider.calls(), ["code", "code"]);
}

/// Plan 27 (detached refresh) with two replicas: the request that started a
/// refresh is cancelled while the token request is at the provider. The
/// rotated tokens must still reach the shared L2, so the other replica uses
/// them instead of spending the rotated refresh token.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_cancelled_mid_flight_still_reaches_the_other_replica() {
    let (provider, token_endpoint) = start_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let l2 = shared_l2(&dir).await;
    let a = replica(&token_endpoint, l2.clone(), Arc::default());
    let b = replica(&token_endpoint, l2, Arc::default());
    let browser = Browser::default();

    browser.login(&a).await;
    assert_eq!(browser.get(&b, "/token").await, ok("access-1"));
    tokio::time::sleep(PAST_EXPIRY).await;

    let hold = provider.hold_next_refresh();
    let request = tokio::spawn(a.clone().oneshot(browser.request("/token")));
    tokio::time::timeout(DEADLOCK_TIMEOUT, hold.received.notified())
        .await
        .expect("the refresh reached the provider");
    // The client goes away while the provider is answering.
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    hold.release.notify_one();

    assert_eq!(browser.get(&b, "/token").await, ok("access-2"));
    assert_eq!(browser.get(&a, "/token").await, ok("access-2"));

    assert_eq!(provider.calls(), ["code", "refresh-1"]);
    assert!(provider.rejected().is_empty(), "{:?}", provider.rejected());
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn bearer_token(secret: &[u8]) -> String {
    let claims = OidcClaims {
        sub: "alice".to_string(),
        iss: "https://issuer.example.com".to_string(),
        aud: vec!["api".to_string()],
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
    let key = EncodingKey::from_secret(secret).unwrap();
    jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key).unwrap()
}

/// Plan 29 (`poll_ready`/`call` contract) with the session layer, the JWT layer
/// and the refresh lock together: concurrent session requests behind `Buffer`
/// and a global concurrency limit share one refresh, Bearer requests pass,
/// and nothing deadlocks or panics.
#[tokio::test(flavor = "multi_thread")]
async fn both_layers_behind_buffer_and_a_concurrency_limit_share_one_refresh() {
    const SECRET: &[u8] = b"release-scenarios-jwt-secret";
    const CONCURRENT: usize = 8;

    let (provider, token_endpoint) = start_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let jwt = JwtConfigurationBuilder::<OidcClaims>::new()
        .with_decoding_key(DecodingKey::from_secret(SECRET).unwrap())
        .with_algorithm(Algorithm::HS256)
        .with_audience(vec!["api".to_string()])
        .with_expected_issuer("https://issuer.example.com")
        .build()
        .unwrap();
    let app = Router::new()
        .route(
            "/token",
            get(|token: AccessToken| async move { token.to_string() }),
        )
        .route(
            "/api",
            get(|claims: JwtClaims<OidcClaims>| async move { claims.sub.clone() }),
        )
        .layer(
            tower::ServiceBuilder::new()
                .layer(HandleErrorLayer::new(|_: tower::BoxError| async {
                    StatusCode::SERVICE_UNAVAILABLE
                }))
                .buffer(CONCURRENT)
                .layer(JwtLayer::new(Arc::new(jwt)))
                .layer(auth_layer(&token_endpoint, shared_l2(&dir).await))
                // Inside both layers, so each must call the service instance
                // it polled ready. Global: one semaphore for every route (a
                // plain `ConcurrencyLimitLayer` creates one per route).
                .layer(tower::limit::GlobalConcurrencyLimitLayer::new(2)),
        );
    let browser = Browser::default();
    browser.login(&app).await;
    tokio::time::sleep(PAST_EXPIRY).await;

    let bearer = bearer_token(SECRET);
    let mut requests = Vec::new();
    for i in 0..CONCURRENT * 2 {
        let app = app.clone();
        let request = if i % 2 == 0 {
            browser.request("/token")
        } else {
            let mut request = browser.request("/api");
            request.headers_mut().insert(
                header::AUTHORIZATION,
                format!("Bearer {bearer}").parse().unwrap(),
            );
            request
        };
        requests.push(tokio::spawn(async move {
            let response = tokio::time::timeout(DEADLOCK_TIMEOUT, app.oneshot(request))
                .await
                .expect("request timed out")
                .unwrap();
            body_of(response).await
        }));
    }

    for (i, request) in requests.into_iter().enumerate() {
        let expected = if i % 2 == 0 { "access-2" } else { "alice" };
        assert_eq!(request.await.unwrap(), ok(expected), "request {i}");
    }
    assert_eq!(provider.calls(), ["code", "refresh-1"]);
    assert!(provider.rejected().is_empty(), "{:?}", provider.rejected());
}
