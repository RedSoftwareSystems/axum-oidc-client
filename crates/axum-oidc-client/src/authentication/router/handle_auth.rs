use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::PrivateCookieJar;
use pkce_std::{Challenge, Code, Length, Method};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    authentication::{OAuthConfiguration, cache::AuthCache},
    errors::Error,
};

use super::{LoginState, encode_login_state, redirect::sanitize_redirect_path, state_cookie};

fn create_auth_request(
    configuration: &OAuthConfiguration,
    code_challenge: &Challenge,
    state: &str,
    nonce: Option<&str>,
) -> Result<String, Error> {
    let OAuthConfiguration {
        client_id,
        redirect_uri,
        authorization_endpoint,
        scopes,
        code_challenge_method,
        audience,
        extra_auth_params,
        ..
    } = configuration;

    let code_challenge = code_challenge.to_string();
    let code_challenge_method = format!("{code_challenge_method}");
    let mut params = vec![
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("state", state),
        ("scope", scopes.as_str()),
        ("code_challenge", code_challenge.as_str()),
        ("code_challenge_method", code_challenge_method.as_str()),
    ];

    if let Some(audience) = audience {
        params.push(("audience", audience.as_str()));
    }

    if let Some(nonce) = nonce {
        params.push(("nonce", nonce));
    }

    params.extend(
        extra_auth_params
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    );

    let url = reqwest::Url::parse_with_params(authorization_endpoint, params)
        .map_err(|_| Error::NotValidUri(authorization_endpoint.to_string()))?;
    Ok(url.to_string())
}

/// Start a login: store the PKCE verifier, set the login-state cookie and
/// redirect to the provider.
///
/// `previous_session` is the id from the browser's current session cookie, if
/// any; the callback invalidates it once the new login succeeds.
pub async fn handle_auth(
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    post_login_redirect: Option<String>,
    previous_session: Option<String>,
) -> Result<Response, Error> {
    let code_challenge_method: Method = configuration.code_challenge_method.to_owned().into();
    let (code_verifier, code_challenge) =
        Code::generate_using(code_challenge_method, Length::MAX).into_pair();

    let verifier = code_verifier.get().to_string();
    let state = Uuid::new_v4().to_string();

    // Encode a safe redirect path into the state so the callback can recover it
    // after the provider round-trip.  The callback splits on the first `|`,
    // which never appears in a UUID.
    //
    // Security: only same-origin paths survive `sanitize_redirect_path`;
    // anything else is silently dropped in favour of the default `/` redirect.
    let state_with_redirect = match post_login_redirect
        .as_deref()
        .and_then(sanitize_redirect_path)
    {
        Some(path) => format!("{state}|{path}"),
        None => state.clone(),
    };

    // OIDC replay protection: the ID token must echo this nonce back.
    let nonce = configuration
        .requests_openid()
        .then(|| Uuid::new_v4().to_string());

    cache.set_code_verifier(&state, &verifier).await?;
    let url = create_auth_request(
        &configuration,
        &code_challenge,
        &state_with_redirect,
        nonce.as_deref(),
    )?;

    // Bind this login to the browser that started it (see `STATE_KEY`).
    let jar = PrivateCookieJar::new(configuration.private_cookie_key.clone()).add(state_cookie(
        encode_login_state(LoginState {
            state: &state,
            nonce: nonce.as_deref(),
            previous_session: previous_session.as_deref(),
        }),
        &configuration,
    ));

    // 303 See Other: the route accepts any method, and the authorization
    // endpoint must always be reached with a GET carrying the parameters in
    // the query. A 307 after a `POST <base_path>` would re-POST the request
    // body to the provider.
    Ok((jar, Redirect::to(&url)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::router::test_helpers::{MockCache, create_test_config};

    fn query_keys(url: &str) -> Vec<String> {
        reqwest::Url::parse(url)
            .expect("auth URL should parse")
            .query_pairs()
            .map(|(key, _)| key.into_owned())
            .collect()
    }

    #[test]
    fn create_auth_request_sends_no_provider_specific_params_by_default() {
        let configuration = create_test_config();
        let method: Method = configuration.code_challenge_method.to_owned().into();
        let (_, code_challenge) = Code::generate_using(method, Length::MAX).into_pair();

        let url = create_auth_request(&configuration, &code_challenge, "test-state", None)
            .expect("auth URL should be valid");

        let keys = query_keys(&url);
        assert!(!keys.contains(&"access_type".to_string()), "{url}");
        assert!(!keys.contains(&"prompt".to_string()), "{url}");
    }

    #[test]
    fn create_auth_request_appends_extra_params() {
        let mut configuration = create_test_config();
        configuration.extra_auth_params = vec![
            ("access_type".to_string(), "offline".to_string()),
            ("prompt".to_string(), "consent".to_string()),
        ];
        let method: Method = configuration.code_challenge_method.to_owned().into();
        let (_, code_challenge) = Code::generate_using(method, Length::MAX).into_pair();

        let url = create_auth_request(&configuration, &code_challenge, "test-state", None)
            .expect("auth URL should be valid");
        let pairs: Vec<(String, String)> = reqwest::Url::parse(&url)
            .unwrap()
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        assert!(pairs.contains(&("access_type".to_string(), "offline".to_string())));
        assert!(pairs.contains(&("prompt".to_string(), "consent".to_string())));
    }

    #[test]
    fn create_auth_request_includes_audience_when_configured() {
        let mut configuration = create_test_config();
        configuration.audience = Some("https://api.example.com".to_string());
        let method: Method = configuration.code_challenge_method.to_owned().into();
        let (_, code_challenge) = Code::generate_using(method, Length::MAX).into_pair();

        let url = create_auth_request(&configuration, &code_challenge, "test-state", None)
            .expect("auth URL should be valid");
        let url = reqwest::Url::parse(&url).expect("auth URL should parse");
        let audience = url
            .query_pairs()
            .find_map(|(key, value)| (key == "audience").then_some(value.into_owned()));

        assert_eq!(audience.as_deref(), Some("https://api.example.com"));
    }

    async fn state_for_redirect(redirect: Option<&str>) -> String {
        let response = handle_auth(
            Arc::new(create_test_config()),
            Arc::new(MockCache),
            redirect.map(str::to_string),
            None,
        )
        .await
        .expect("handle_auth should succeed");
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .expect("redirect location")
            .to_str()
            .expect("ascii location");
        reqwest::Url::parse(location)
            .expect("valid auth URL")
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
            .expect("state parameter")
    }

    #[tokio::test]
    async fn embeds_safe_redirect_in_state() {
        let state = state_for_redirect(Some("/dashboard?tab=1")).await;
        let (_, path) = state.split_once('|').expect("redirect embedded");
        assert_eq!(path, "/dashboard?tab=1");
    }

    #[tokio::test]
    async fn drops_unsafe_redirect_from_state() {
        for redirect in [
            "/\\evil.com",
            "//evil.com",
            "/\t/evil.com",
            "https://evil.com",
        ] {
            let state = state_for_redirect(Some(redirect)).await;
            assert!(
                !state.contains('|'),
                "{redirect:?} leaked into state {state}"
            );
        }
    }

    #[tokio::test]
    async fn sets_state_cookie_matching_state_parameter() {
        let config = Arc::new(create_test_config());
        let response = handle_auth(config.clone(), Arc::new(MockCache), None, None)
            .await
            .expect("handle_auth should succeed");

        let location = response
            .headers()
            .get(http::header::LOCATION)
            .expect("redirect location")
            .to_str()
            .expect("ascii location")
            .to_string();
        let state = reqwest::Url::parse(&location)
            .expect("valid auth URL")
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
            .expect("state parameter");

        let set_cookie = response
            .headers()
            .get(http::header::SET_COOKIE)
            .expect("state cookie should be set")
            .to_str()
            .expect("cookie header should be valid UTF-8")
            .to_string();
        assert!(set_cookie.starts_with("AUTH_STATE="), "{set_cookie}");
        assert!(set_cookie.contains("SameSite=Lax"), "{set_cookie}");
        assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
        assert!(set_cookie.contains("Secure"), "{set_cookie}");
        assert!(set_cookie.contains("Path=/auth/callback"), "{set_cookie}");

        // The cookie is encrypted; decrypt it the way the callback will.
        let mut headers = http::HeaderMap::new();
        let pair = set_cookie.split(';').next().expect("cookie pair");
        headers.insert(http::header::COOKIE, pair.parse().expect("header value"));
        let jar = PrivateCookieJar::from_headers(&headers, config.private_cookie_key.clone());
        let stored = jar.get("AUTH_STATE").expect("decryptable state cookie");
        let login = crate::authentication::router::decode_login_state(stored.value());
        assert_eq!(login.state, state);

        // The nonce sent to the provider is the one kept for the callback.
        let nonce = reqwest::Url::parse(&location)
            .unwrap()
            .query_pairs()
            .find_map(|(key, value)| (key == "nonce").then(|| value.into_owned()))
            .expect("nonce parameter with the openid scope");
        assert_eq!(login.nonce, Some(nonce.as_str()));
    }

    #[tokio::test]
    async fn state_cookie_follows_the_public_redirect_uri_path() {
        // Router nested under `/app`: the middleware sees `/auth/...`, the
        // browser and the provider use `/app/auth/callback`.
        let mut config = create_test_config();
        config.redirect_uri = "https://app.example.com/app/auth/callback".to_string();
        let response = handle_auth(Arc::new(config), Arc::new(MockCache), None, None)
            .await
            .expect("handle_auth should succeed");

        let set_cookie = response.headers()[http::header::SET_COOKIE]
            .to_str()
            .unwrap();
        assert!(set_cookie.starts_with("AUTH_STATE="), "{set_cookie}");
        assert!(
            set_cookie.contains("Path=/app/auth/callback"),
            "the browser must send the state cookie to the public callback: {set_cookie}"
        );
    }

    #[tokio::test]
    async fn auth_redirect_uses_see_other() {
        let response = handle_auth(
            Arc::new(create_test_config()),
            Arc::new(MockCache),
            None,
            None,
        )
        .await
        .expect("handle_auth should succeed");

        assert_eq!(
            response.status(),
            http::StatusCode::SEE_OTHER,
            "the browser must reach the authorization endpoint with a GET"
        );
        assert!(response.headers().contains_key(http::header::LOCATION));
    }

    #[tokio::test]
    async fn no_nonce_without_the_openid_scope() {
        let mut config = create_test_config();
        config.scopes = "read:user".to_string();
        let response = handle_auth(Arc::new(config), Arc::new(MockCache), None, None)
            .await
            .expect("handle_auth should succeed");
        let location = response.headers()[http::header::LOCATION].to_str().unwrap();
        assert!(!query_keys(location).contains(&"nonce".to_string()));
    }

    #[tokio::test]
    async fn state_cookie_carries_previous_session() {
        let config = Arc::new(create_test_config());
        let response = handle_auth(
            config.clone(),
            Arc::new(MockCache),
            None,
            Some("old-session".to_string()),
        )
        .await
        .expect("handle_auth should succeed");

        let set_cookie = response
            .headers()
            .get(http::header::SET_COOKIE)
            .expect("state cookie should be set")
            .to_str()
            .unwrap()
            .to_string();
        let mut headers = http::HeaderMap::new();
        let pair = set_cookie.split(';').next().expect("cookie pair");
        headers.insert(http::header::COOKIE, pair.parse().unwrap());
        let jar = PrivateCookieJar::from_headers(&headers, config.private_cookie_key.clone());
        let value = jar.get("AUTH_STATE").expect("decryptable state cookie");

        let login = crate::authentication::router::decode_login_state(value.value());
        assert_eq!(login.previous_session, Some("old-session"));
    }
}
