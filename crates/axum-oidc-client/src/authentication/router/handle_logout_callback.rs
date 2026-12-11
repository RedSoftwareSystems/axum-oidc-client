//! Post-logout callback for the OIDC RP-initiated logout round-trip.
//!
//! When [`OAuthConfiguration::logout_callback_uri`] is configured, the
//! provider redirects here after ending the session. The custom post-logout
//! path travels in the `state` parameter; it is re-validated because it comes
//! back through the provider and the browser.

use axum::response::{IntoResponse, Response};
use http::Uri;

use crate::authentication::OAuthConfiguration;

use super::redirect::{meta_refresh_html, query_redirect};

/// Redirect the browser to the post-logout path carried in `state`.
///
/// Falls back to [`OAuthConfiguration::post_logout_redirect_uri`] when `state`
/// is absent or not a safe same-origin path.
pub(crate) fn handle_logout_callback(uri: &Uri, configuration: &OAuthConfiguration) -> Response {
    let target = query_redirect(uri, "state", &configuration.post_logout_redirect_uri);
    meta_refresh_html(&target).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::router::test_helpers::create_test_config;

    async fn body(uri: &str) -> String {
        let configuration = create_test_config();
        let response = handle_logout_callback(&uri.parse().unwrap(), &configuration);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        String::from_utf8(bytes.to_vec()).expect("utf-8 body")
    }

    #[tokio::test]
    async fn redirects_to_the_state_path() {
        let body = body("/auth/logout/callback?state=%2Fdashboard%3Ftab%3D1").await;

        assert!(body.contains("URL=/dashboard?tab=1"), "{body}");
    }

    #[tokio::test]
    async fn ignores_an_unsafe_state_and_uses_the_configured_uri() {
        for state in [
            "%2F%2Fevil.com",
            "%2F..%2F%2Fevil.com",
            "https%3A%2F%2Fevil.com",
        ] {
            let body = body(&format!("/auth/logout/callback?state={state}")).await;

            assert!(body.contains("URL=/"), "{state}: {body}");
            assert!(!body.contains("evil.com"), "{state}: {body}");
        }
    }

    #[tokio::test]
    async fn falls_back_when_state_is_absent() {
        let body = body("/auth/logout/callback").await;

        assert!(body.contains("URL=/"), "{body}");
    }
}
