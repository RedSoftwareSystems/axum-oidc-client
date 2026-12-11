//! Validation of the post-login redirect target.
//!
//! `GET <base_path>?redirect=<path>` lets the application choose where the
//! user lands after a successful login. The value is attacker-controllable,
//! so it must be restricted to same-origin paths to avoid an open redirect.

use axum::response::Html;
use reqwest::Url;
use std::collections::HashMap;

/// Maximum accepted length of a redirect path, in bytes.
const MAX_REDIRECT_LEN: usize = 2048;

/// Placeholder origin used to resolve (normalise) the candidate path.
const SANITIZE_BASE: &str = "http://redirect.invalid/";

/// Return a normalised same-origin path (`/path?query#fragment`) or `None`
/// when `path` could send the browser to another origin.
///
/// Rejected inputs:
/// - anything not starting with exactly one `/` (`//host`, `http://…`, `foo`);
/// - any backslash (browsers treat `\` like `/`, so `/\host` becomes `//host`);
/// - any control character (browsers strip TAB/CR/LF, so `/\t/host` becomes
///   `//host`);
/// - inputs longer than 2048 bytes.
pub(crate) fn sanitize_redirect_path(path: &str) -> Option<String> {
    if path.len() > MAX_REDIRECT_LEN {
        return None;
    }
    if !path.starts_with('/') || path.starts_with("//") {
        return None;
    }
    if path.chars().any(|c| c == '\\' || c.is_control()) {
        return None;
    }

    // The checks above guarantee the input is parsed as a path-absolute
    // reference: the URL parser only enters the authority state for `//` or
    // `/\`, and TAB/CR/LF (which it strips) are rejected. Resolution can
    // therefore never change the origin or add userinfo; it only normalises
    // the path (`..`, percent-encoding).
    let base = Url::parse(SANITIZE_BASE).ok()?;
    let resolved = base.join(path).ok()?;

    // Normalisation can turn a path-absolute input into a protocol-relative
    // one: `/..//evil.com` and `/%2e%2e//evil.com` both resolve to
    // `//evil.com`, which a browser would treat as another origin. Reject it.
    if resolved.path().starts_with("//") {
        return None;
    }

    let mut target = resolved.path().to_string();
    if let Some(query) = resolved.query() {
        target.push('?');
        target.push_str(query);
    }
    if let Some(fragment) = resolved.fragment() {
        target.push('#');
        target.push_str(fragment);
    }
    Some(target)
}

/// Read `param` from `uri`'s query string and return it as a safe same-origin
/// path, or `None` when the parameter is absent or unsafe.
pub(crate) fn query_redirect_param(uri: &http::Uri, param: &str) -> Option<String> {
    uri.query()
        .and_then(|qs| serde_html_form::from_str::<HashMap<String, String>>(qs).ok())
        .and_then(|map| map.get(param).cloned())
        .as_deref()
        .and_then(sanitize_redirect_path)
}

/// Read `param` from `uri`'s query string and return it as a safe same-origin
/// path, falling back to `fallback` when the parameter is absent or unsafe.
///
/// Used for the post-login `redirect` and the post-logout `state` parameters,
/// both of which travel through the browser and must be treated as untrusted.
pub(crate) fn query_redirect(uri: &http::Uri, param: &str, fallback: &str) -> String {
    query_redirect_param(uri, param).unwrap_or_else(|| fallback.to_string())
}

/// Minimal HTML page that sends the browser to `url` with a meta refresh.
///
/// `url` is escaped as a double-quoted HTML attribute value. A meta refresh
/// (rather than a 3xx) lets cookies set on the same response be sent on the
/// follow-up navigation even when they are `SameSite=Strict`.
pub(crate) fn meta_refresh_html(url: &str) -> Html<String> {
    let url = html_escape::encode_double_quoted_attribute(url);
    Html(format!(
        r#"<head><meta http-equiv="Refresh" content="0; URL={url}" /></head>"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_same_origin_paths() {
        let cases = [
            ("/", "/"),
            ("/dashboard", "/dashboard"),
            ("/a/b?x=1&y=2#frag", "/a/b?x=1&y=2#frag"),
            ("/a/../b", "/b"),
            ("/with space", "/with%20space"),
            ("/%2F%2Fevil.com", "/%2F%2Fevil.com"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                sanitize_redirect_path(input).as_deref(),
                Some(expected),
                "input: {input:?}"
            );
        }
    }

    #[test]
    fn rejects_cross_origin_and_ambiguous_paths() {
        let overlong = format!("/{}", "a".repeat(MAX_REDIRECT_LEN));
        let cases = [
            "",
            "dashboard",
            "//evil.com",
            "///evil.com",
            "/\\evil.com",
            "\\evil.com",
            "/\\/evil.com",
            "/\t/evil.com",
            "/\n/evil.com",
            "/\r/evil.com",
            "/\u{0}",
            "/..//evil.com",
            "/%2e%2e//evil.com",
            "/a/..//evil.com",
            "/.//evil.com",
            "http://evil.com",
            "https://evil.com/",
            "javascript:alert(1)",
            overlong.as_str(),
        ];
        for input in cases {
            assert_eq!(sanitize_redirect_path(input), None, "input: {input:?}");
        }
    }

    #[test]
    fn query_redirect_reads_and_sanitizes() {
        let uri: http::Uri = "/auth/logout/callback?state=%2Fdashboard%3Ftab%3D1"
            .parse()
            .unwrap();

        assert_eq!(query_redirect(&uri, "state", "/"), "/dashboard?tab=1");
    }

    #[test]
    fn query_redirect_rejects_unsafe_values() {
        for state in [
            "%2F%2Fevil.com",
            "%2F..%2F%2Fevil.com",
            "https%3A%2F%2Fevil.com",
            "%2F%5Cevil.com",
        ] {
            let uri: http::Uri = format!("/auth/logout/callback?state={state}")
                .parse()
                .unwrap();
            assert_eq!(query_redirect(&uri, "state", "/"), "/", "state: {state}");
        }
    }

    #[test]
    fn query_redirect_falls_back_when_absent() {
        let uri: http::Uri = "/auth/logout/callback".parse().unwrap();

        assert_eq!(query_redirect(&uri, "state", "/home"), "/home");
    }

    #[test]
    fn meta_refresh_html_escapes_the_url() {
        let Html(body) = meta_refresh_html(r#"https://example.com/"><script>alert(1)</script>"#);

        assert!(!body.contains("<script>"), "{body}");
        assert!(!body.contains(r#"/">"#), "{body}");
        assert!(body.contains("https://example.com/"), "{body}");
    }

    #[test]
    fn meta_refresh_html_keeps_plain_urls_intact() {
        let Html(body) = meta_refresh_html("/");
        assert!(body.contains(r#"content="0; URL=/""#), "{body}");
    }
}
