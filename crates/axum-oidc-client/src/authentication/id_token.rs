//! Validation of the ID token returned by the token endpoint at login
//! (OpenID Connect Core 1.0 §3.1.3.7).
//!
//! The ID token is received directly from the token endpoint over TLS, so
//! its signature check may be replaced by TLS server validation (§3.1.3.7,
//! step 6). The claims that bind it to this client and this login are still
//! checked: `iss`, `aud` / `azp`, `exp` and `nonce`.

use base64::Engine as _;
use serde::Deserialize;
use time::OffsetDateTime;

use crate::errors::Error;

use super::router::constant_time_eq;

/// Clock skew tolerated on `exp`, in seconds.
const EXP_LEEWAY_SECONDS: i64 = 60;

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, client_id: &str) -> bool {
        match self {
            Audience::One(aud) => aud == client_id,
            Audience::Many(auds) => auds.iter().any(|aud| aud == client_id),
        }
    }

    fn len(&self) -> usize {
        match self {
            Audience::One(_) => 1,
            Audience::Many(auds) => auds.len(),
        }
    }
}

#[derive(Deserialize)]
struct IdTokenClaims {
    iss: String,
    aud: Audience,
    #[serde(deserialize_with = "crate::numeric_date::deserialize_i64")]
    exp: i64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    sub: Option<String>,
}

/// What the ID token must match.
pub(crate) struct Expected<'a> {
    pub client_id: &'a str,
    /// Issuer identifier; `None` skips the `iss` check (no issuer configured).
    pub issuer: Option<&'a str>,
    /// Nonce sent in the authorization request; `None` when none was sent.
    pub nonce: Option<&'a str>,
    /// Subject the token must carry; `None` skips the `sub` check. Set on
    /// refresh to the original ID token's `sub` (OIDC Core 1.0 §12.2).
    pub subject: Option<&'a str>,
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidIdToken(reason.into())
}

/// Decode the payload of a JWS compact serialization, without checking the
/// signature or any claim.
fn decode_payload<T: serde::de::DeserializeOwned>(id_token: &str) -> Result<T, Error> {
    let mut parts = id_token.split('.');
    let (Some(_header), Some(payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("not a JWS compact serialization"));
    };
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|e| invalid(format!("payload is not base64url: {e}")))?;
    serde_json::from_slice(&payload).map_err(|e| invalid(format!("unexpected claims: {e}")))
}

/// The `sub` claim of an ID token, read without any validation.
///
/// Meant for an ID token that was already validated when it was stored (the
/// session's token from login or an earlier refresh). Returns `None` when the
/// token cannot be decoded or has no `sub`.
pub(crate) fn id_token_subject(id_token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Subject {
        #[serde(default)]
        sub: Option<String>,
    }
    decode_payload::<Subject>(id_token).ok()?.sub
}

/// Check the claims of `id_token` against `expected`.
pub(crate) fn validate_id_token(id_token: &str, expected: &Expected<'_>) -> Result<(), Error> {
    let claims: IdTokenClaims = decode_payload(id_token)?;

    if let Some(issuer) = expected.issuer {
        if claims.iss.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(invalid(format!(
                "iss '{}' does not match '{issuer}'",
                claims.iss
            )));
        }
    }

    if !claims.aud.contains(expected.client_id) {
        return Err(invalid("aud does not contain the client id"));
    }

    // OpenID Connect Core 1.0 §3.1.3.7: verify `azp` whenever it is present,
    // and require it when the token has multiple audiences.
    if let Some(azp) = &claims.azp {
        if azp != expected.client_id {
            return Err(invalid("azp is not the client id"));
        }
    }
    if claims.aud.len() > 1 && claims.azp.is_none() {
        return Err(invalid("azp missing for multiple audiences"));
    }

    let now = OffsetDateTime::now_utc().unix_timestamp();
    if claims.exp.saturating_add(EXP_LEEWAY_SECONDS) <= now {
        return Err(invalid("expired"));
    }

    if let Some(nonce) = expected.nonce {
        match claims.nonce.as_deref() {
            Some(received) if constant_time_eq(received.as_bytes(), nonce.as_bytes()) => {}
            Some(_) => return Err(invalid("nonce does not match this login")),
            None => return Err(invalid("nonce missing")),
        }
    }

    if let Some(subject) = expected.subject {
        match claims.sub.as_deref() {
            Some(received) if received == subject => {}
            Some(_) => return Err(invalid("sub does not match the original ID token")),
            None => return Err(invalid("sub missing")),
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build an unsigned ID token carrying `claims` (signature is not checked).
    pub(crate) fn id_token(claims: serde_json::Value) -> String {
        let encode = |value: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value);
        format!(
            "{}.{}.sig",
            encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            encode(claims.to_string().as_bytes())
        )
    }

    fn now() -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }

    const EXPECTED: Expected<'static> = Expected {
        client_id: "client",
        issuer: Some("https://idp.example.com"),
        nonce: Some("nonce-1"),
        subject: None,
    };

    fn valid_claims() -> serde_json::Value {
        serde_json::json!({
            "iss": "https://idp.example.com",
            "aud": "client",
            "exp": now() + 300,
            "nonce": "nonce-1",
            "sub": "user"
        })
    }

    fn check(claims: serde_json::Value) -> Result<(), Error> {
        validate_id_token(&id_token(claims), &EXPECTED)
    }

    fn with(key: &str, value: serde_json::Value) -> serde_json::Value {
        let mut claims = valid_claims();
        claims[key] = value;
        claims
    }

    #[test]
    fn a_valid_token_passes() {
        assert!(check(valid_claims()).is_ok());
        assert!(check(with("aud", serde_json::json!(["client"]))).is_ok());
    }

    #[test]
    fn a_wrong_nonce_is_rejected() {
        assert!(check(with("nonce", serde_json::json!("other"))).is_err());
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("nonce");
        assert!(check(claims).is_err(), "missing nonce");
    }

    #[test]
    fn a_token_for_another_client_is_rejected() {
        assert!(check(with("aud", serde_json::json!("other"))).is_err());
        let multi = with("aud", serde_json::json!(["client", "api"]));
        let mut multi_with_azp = multi.clone();
        multi_with_azp["azp"] = serde_json::json!("client");
        let mut multi_other_azp = multi.clone();
        multi_other_azp["azp"] = serde_json::json!("api");
        assert!(check(multi).is_err(), "multiple audiences require azp");
        assert!(check(multi_with_azp).is_ok());
        assert!(check(multi_other_azp).is_err());
    }

    #[test]
    fn azp_is_checked_whenever_present() {
        assert!(check(with("azp", serde_json::json!("client"))).is_ok());
        assert!(check(with("azp", serde_json::json!("other"))).is_err());
    }

    #[test]
    fn an_expired_token_is_rejected() {
        assert!(check(with("exp", serde_json::json!(now() - 3600))).is_err());
        assert!(
            check(with("exp", serde_json::json!(now() - 10))).is_ok(),
            "within leeway"
        );
    }

    #[test]
    fn a_non_integer_exp_is_accepted() {
        let exp = now() + 300;
        assert!(check(with("exp", serde_json::json!(exp as f64 + 0.5))).is_ok());
    }

    #[test]
    fn a_string_exp_is_rejected() {
        assert!(check(with("exp", serde_json::json!((now() + 300).to_string()))).is_err());
    }

    #[test]
    fn a_token_from_another_issuer_is_rejected() {
        assert!(check(with("iss", serde_json::json!("https://evil.example.com"))).is_err());
        let no_issuer = Expected {
            issuer: None,
            ..EXPECTED
        };
        assert!(
            validate_id_token(
                &id_token(with("iss", serde_json::json!("https://any"))),
                &no_issuer
            )
            .is_ok()
        );
    }

    #[test]
    fn no_nonce_expected_skips_the_check() {
        let no_nonce = Expected {
            nonce: None,
            ..EXPECTED
        };
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("nonce");
        assert!(validate_id_token(&id_token(claims), &no_nonce).is_ok());
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        for token in ["", "a.b", "a.b.c.d", "a.!!!.c", "a.e30.c"] {
            assert!(validate_id_token(token, &EXPECTED).is_err(), "{token}");
        }
    }

    #[test]
    fn an_expected_subject_must_match() {
        let same_user = Expected {
            subject: Some("user"),
            ..EXPECTED
        };
        assert!(validate_id_token(&id_token(valid_claims()), &same_user).is_ok());
        assert!(
            validate_id_token(
                &id_token(with("sub", serde_json::json!("other"))),
                &same_user
            )
            .is_err(),
            "a different subject"
        );
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("sub");
        assert!(
            validate_id_token(&id_token(claims), &same_user).is_err(),
            "missing sub"
        );
    }

    #[test]
    fn no_expected_subject_skips_the_check() {
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("sub");
        assert!(validate_id_token(&id_token(claims), &EXPECTED).is_ok());
    }

    #[test]
    fn id_token_subject_reads_sub_without_validation() {
        // Expired and for another client: the subject is still read.
        let stale = with("exp", serde_json::json!(now() - 3600));
        let mut stale = stale;
        stale["aud"] = serde_json::json!("other");
        assert_eq!(id_token_subject(&id_token(stale)).as_deref(), Some("user"));

        let mut no_sub = valid_claims();
        no_sub.as_object_mut().unwrap().remove("sub");
        assert_eq!(id_token_subject(&id_token(no_sub)), None);
        for token in ["", "opaque", "a.!!!.c", "a.e30.c"] {
            assert_eq!(id_token_subject(token), None, "{token}");
        }
    }
}
