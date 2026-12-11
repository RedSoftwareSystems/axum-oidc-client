//! `AuthSession` as a handler argument, through `AuthenticationLayer`.
//!
//! `AuthSession` is both the cached session and an Axum extractor. The extractor
//! asks a resolver that `AuthenticationLayer` registers in the request
//! extensions; these tests pin the observable behaviour: a session cookie
//! yields the session, no cookie is a `401`, and a route without the layer is a
//! `500` (not configured).
#![cfg(feature = "moka-cache")]

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use axum_extra::extract::{
    PrivateCookieJar,
    cookie::{Cookie, Key},
};
use axum_oidc_client::{
    auth::{AuthenticationLayer, SESSION_KEY},
    auth_builder::OAuthConfigurationBuilder,
    auth_cache::AuthCache,
    auth_session::AuthSession,
    cache::{TwoTierAuthCache, config::TwoTierCacheConfig},
    logout::handle_default_logout::DefaultLogoutHandler,
};
use tower::ServiceExt;

const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn cache() -> Arc<dyn AuthCache + Send + Sync> {
    Arc::new(TwoTierAuthCache::new(None, TwoTierCacheConfig::default()).expect("L1 cache"))
}

fn configuration() -> axum_oidc_client::auth::OAuthConfiguration {
    OAuthConfigurationBuilder::default()
        .with_authorization_endpoint("https://provider.example.com/authorize")
        .with_token_endpoint("https://provider.example.com/token")
        .with_client_id("client-id")
        .with_client_secret("client-secret")
        .with_redirect_uri("http://localhost:8080/auth/callback")
        .with_private_cookie_key(KEY)
        .with_scopes(vec!["openid"])
        .with_post_logout_redirect_uri("/")
        .with_session_max_age(1800)
        .build()
        .expect("valid configuration")
}

async fn private(session: AuthSession) -> impl IntoResponse {
    format!("{}:{}", session.token_type, session.access_token)
}

fn app_with_layer(cache: Arc<dyn AuthCache + Send + Sync>) -> Router {
    let layer = AuthenticationLayer::new(
        Arc::new(configuration()),
        cache,
        Arc::new(DefaultLogoutHandler),
    )
    .expect("layer");
    Router::new().route("/private", get(private)).layer(layer)
}

/// The `Cookie` header a browser would send for session `id`.
fn session_cookie(id: &str) -> String {
    let jar = PrivateCookieJar::new(Key::derive_from(KEY.as_bytes()))
        .add(Cookie::new(SESSION_KEY, id.to_string()));
    let response = jar.into_response();
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie")
        .to_str()
        .expect("ascii");
    set_cookie
        .split(';')
        .next()
        .expect("name=value")
        .to_string()
}

fn request(cookie: Option<String>) -> Request<Body> {
    let mut builder = Request::builder().uri("/private");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder.body(Body::empty()).expect("request")
}

async fn body(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

#[tokio::test]
async fn a_valid_session_cookie_provides_the_session() {
    let cache = cache();
    cache
        .set_auth_session(
            "session-1",
            AuthSession {
                id_token: None,
                access_token: "the-access-token".into(),
                token_type: "Bearer".into(),
                refresh_token: None,
                scope: None,
                expires: None,
            },
        )
        .await
        .expect("store session");

    let response = app_with_layer(cache)
        .oneshot(request(Some(session_cookie("session-1"))))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await, "Bearer:the-access-token");
}

#[tokio::test]
async fn no_session_cookie_is_a_401() {
    let response = app_with_layer(cache())
        .oneshot(request(None))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_cookie_for_an_unknown_session_is_a_401() {
    let response = app_with_layer(cache())
        .oneshot(request(Some(session_cookie("no-such-session"))))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Without `AuthenticationLayer` nothing registers the cache, the configuration
/// or the resolver: the extractor rejects the request as not configured.
#[tokio::test]
async fn a_route_without_the_layer_is_a_500() {
    let app = Router::new().route("/private", get(private));

    let response = app.oneshot(request(None)).await.expect("response");

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
