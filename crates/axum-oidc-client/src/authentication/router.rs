pub mod handle_auth;
pub mod handle_callback;
pub mod handle_default;
pub mod handle_logout_callback;
pub(crate) mod redirect;

#[cfg(test)]
pub(crate) mod test_helpers;

use axum_extra::extract::cookie::{Cookie, SameSite};
use time::Duration;

use crate::authentication::{OAuthConfiguration, SESSION_KEY};

/// Name of the private cookie that binds an in-flight login to the browser
/// that started it.
///
/// `handle_auth` stores the OAuth `state` value in this cookie and
/// `handle_callback` rejects the callback unless the cookie matches the
/// `state` echoed back by the provider. Without this binding, a callback URL
/// obtained in an attacker's browser could be completed in a victim's browser
/// and log the victim into the attacker's account (login CSRF).
pub const STATE_KEY: &str = "AUTH_STATE";

/// Lifetime of the [`STATE_KEY`] cookie.
///
/// The PKCE verifier TTL in the cache is the effective bound on how long a
/// login may take; this only needs to be at least as long.
const STATE_COOKIE_MAX_AGE_MINUTES: i64 = 10;

/// Contents of the [`STATE_KEY`] cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoginState<'a> {
    /// The OAuth `state` (cache key of the PKCE verifier).
    pub state: &'a str,
    /// The OIDC `nonce` sent in the authorization request, when the `openid`
    /// scope is requested; the ID token must carry it back.
    pub nonce: Option<&'a str>,
    /// Session the browser had when the login started.
    pub previous_session: Option<&'a str>,
}

/// Encode the [`STATE_KEY`] cookie value: the OAuth `state`, the OIDC
/// `nonce`, and the id of the session the browser had when the login
/// started, if any.
///
/// The previous session id is carried here because the callback usually
/// cannot read the `SameSite=Strict` session cookie: it is reached through a
/// cross-site redirect from the provider, on which browsers drop `Strict`
/// cookies. `GET <base_path>` is normally a same-site navigation, so the
/// session cookie is available there.
///
/// Format: `<state>|<nonce>|<previous_session>`, absent parts empty. All
/// parts are UUIDs, so `|` is an unambiguous separator. The cookie is
/// encrypted, so no part can be forged by the client.
pub(crate) fn encode_login_state(login: LoginState<'_>) -> String {
    format!(
        "{}|{}|{}",
        login.state,
        login.nonce.unwrap_or_default(),
        login.previous_session.unwrap_or_default()
    )
}

/// Parse a [`STATE_KEY`] cookie value written by [`encode_login_state`].
///
/// Values written by earlier versions (`<state>` or `<state>|<previous>`,
/// without a nonce) are still understood.
pub(crate) fn decode_login_state(value: &str) -> LoginState<'_> {
    fn non_empty(part: &str) -> Option<&str> {
        (!part.is_empty()).then_some(part)
    }
    let mut parts = value.splitn(3, '|');
    let state = parts.next().unwrap_or_default();
    match (parts.next(), parts.next()) {
        (Some(nonce), Some(previous)) => LoginState {
            state,
            nonce: non_empty(nonce),
            previous_session: non_empty(previous),
        },
        (Some(previous), None) => LoginState {
            state,
            nonce: None,
            previous_session: non_empty(previous),
        },
        _ => LoginState {
            state,
            nonce: None,
            previous_session: None,
        },
    }
}

/// Path the [`STATE_KEY`] cookie is scoped to: only the callback needs it.
///
/// The browser reaches the callback at the **public** URL registered as
/// `redirect_uri`, which can differ from the path the middleware sees
/// (`{base_path}/callback`) when the router is nested
/// (`Router::nest("/app", …)`) or behind a proxy that strips a path prefix.
/// Scope the cookie to the public path, so the browser sends it to the
/// callback; fall back to `{base_path}/callback` when `redirect_uri` is not
/// an absolute URL.
fn state_cookie_path(configuration: &OAuthConfiguration) -> String {
    match reqwest::Url::parse(&configuration.redirect_uri) {
        Ok(url) => url.path().to_string(),
        Err(_) => format!("{}/callback", configuration.base_path),
    }
}

/// Build the [`STATE_KEY`] cookie for a new login. `value` is produced by
/// [`encode_login_state`].
///
/// `SameSite=Lax` (not `Strict`) is required: the callback is reached through
/// a top-level cross-site redirect from the provider, on which browsers drop
/// `Strict` cookies.
pub(crate) fn state_cookie(value: String, configuration: &OAuthConfiguration) -> Cookie<'static> {
    Cookie::build((STATE_KEY, value))
        .path(state_cookie_path(configuration))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true)
        .max_age(Duration::minutes(STATE_COOKIE_MAX_AGE_MINUTES))
        .build()
}

/// Cookie used to delete the [`STATE_KEY`] cookie (name and path must match).
pub(crate) fn state_cookie_removal(configuration: &OAuthConfiguration) -> Cookie<'static> {
    Cookie::build(STATE_KEY)
        .path(state_cookie_path(configuration))
        .build()
}

/// Compare two byte strings without short-circuiting on the first mismatch.
///
/// Only the length is leaked, which is fixed for UUID states.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Build the session cookie with the configured lifetime.
///
/// `session_max_age` is expressed in seconds, matching
/// [`OAuthConfiguration::session_max_age`](crate::authentication::OAuthConfiguration::session_max_age).
pub(crate) fn session_cookie(id: String, session_max_age: i64) -> Cookie<'static> {
    Cookie::build((SESSION_KEY, id))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(true)
        .max_age(Duration::seconds(session_max_age))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::router::test_helpers::create_test_config;

    #[test]
    fn session_cookie_uses_configured_max_age_in_seconds() {
        let cookie = session_cookie("session-id".to_string(), 1800);

        assert_eq!(cookie.max_age(), Some(Duration::seconds(1800)));
    }

    #[test]
    fn state_cookie_is_lax_http_only_secure_and_scoped_to_callback() {
        let cookie = state_cookie("state-1".to_string(), &create_test_config());

        assert_eq!(cookie.name(), STATE_KEY);
        assert_eq!(cookie.value(), "state-1");
        assert_eq!(cookie.path(), Some("/auth/callback"));
        assert_eq!(cookie.same_site(), Some(SameSite::Lax));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.max_age(), Some(Duration::minutes(10)));
    }

    #[test]
    fn state_cookie_removal_matches_name_and_path() {
        let cookie = state_cookie_removal(&create_test_config());

        assert_eq!(cookie.name(), STATE_KEY);
        assert_eq!(cookie.path(), Some("/auth/callback"));
    }

    /// Router mounted under `/app` (nested, or behind a prefix-stripping
    /// proxy): the middleware sees `/auth/callback`, the browser uses
    /// `/app/auth/callback`.
    fn nested_config() -> OAuthConfiguration {
        let mut config = create_test_config();
        config.redirect_uri = "https://app.example.com/app/auth/callback".to_string();
        config
    }

    #[test]
    fn state_cookie_is_scoped_to_the_public_callback_path() {
        let cookie = state_cookie("state-1".to_string(), &nested_config());

        assert_eq!(cookie.path(), Some("/app/auth/callback"));
    }

    #[test]
    fn state_cookie_removal_uses_the_public_callback_path() {
        let config = nested_config();

        assert_eq!(
            state_cookie_removal(&config).path(),
            state_cookie("state-1".to_string(), &config).path(),
            "the removal cookie must match the set cookie's path"
        );
    }

    #[test]
    fn state_cookie_path_falls_back_to_base_path_for_a_relative_redirect_uri() {
        let mut config = create_test_config();
        config.redirect_uri = "/auth/callback".to_string();
        config.base_path = "/api/auth".to_string();

        assert_eq!(
            state_cookie("state-1".to_string(), &config).path(),
            Some("/api/auth/callback")
        );
    }

    #[test]
    fn login_state_round_trips() {
        let full = LoginState {
            state: "state-1",
            nonce: Some("nonce-1"),
            previous_session: Some("old-session"),
        };
        assert_eq!(decode_login_state(&encode_login_state(full)), full);

        let bare = LoginState {
            state: "state-1",
            nonce: None,
            previous_session: None,
        };
        assert_eq!(decode_login_state(&encode_login_state(bare)), bare);
    }

    #[test]
    fn login_state_from_earlier_versions_is_understood() {
        assert_eq!(
            decode_login_state("state-1|old-session"),
            LoginState {
                state: "state-1",
                nonce: None,
                previous_session: Some("old-session"),
            }
        );
        assert_eq!(decode_login_state("state-1").state, "state-1");
    }

    #[test]
    fn constant_time_eq_compares_bytes() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }
}
