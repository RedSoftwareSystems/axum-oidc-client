//! `AuthenticationLayer` construction.
#![cfg(feature = "moka-cache")]

use std::sync::Arc;

use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    auth_cache::AuthCache,
    cache::{TwoTierAuthCache, config::TwoTierCacheConfig},
    errors::Error,
    logout::handle_default_logout::DefaultLogoutHandler,
};

fn builder() -> OAuthConfigurationBuilder {
    OAuthConfigurationBuilder::default()
        .with_authorization_endpoint("https://provider.example.com/authorize")
        .with_token_endpoint("https://provider.example.com/token")
        .with_client_id("client-id")
        .with_client_secret("client-secret")
        .with_redirect_uri("http://localhost:8080/auth/callback")
        .with_private_cookie_key(&"k".repeat(64))
        .with_scopes(vec!["openid"])
        .with_post_logout_redirect_uri("/")
        .with_session_max_age(1800)
}

fn cache() -> Arc<dyn AuthCache + Send + Sync> {
    Arc::new(TwoTierAuthCache::new(None, TwoTierCacheConfig::default()).expect("L1 cache"))
}

#[test]
fn new_builds_with_default_tls_settings() {
    let config = builder().build().expect("valid configuration");

    let layer = AuthenticationLayer::new(Arc::new(config), cache(), Arc::new(DefaultLogoutHandler));

    assert!(layer.is_ok());
}

#[test]
fn new_returns_error_instead_of_panicking_on_missing_ca_cert() {
    let config = builder()
        .with_custom_ca_cert("/nonexistent/path/ca.pem")
        .build()
        .expect("the CA path is only read when the HTTP client is built");

    let result =
        AuthenticationLayer::new(Arc::new(config), cache(), Arc::new(DefaultLogoutHandler));

    match result {
        Err(Error::InvalidResponse(msg)) => {
            assert!(msg.contains("/nonexistent/path/ca.pem"), "{msg}")
        }
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("a missing CA certificate must be reported as an error"),
    }
}
