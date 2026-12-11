//! Helpers shared by the OIDC discovery of the authentication and JWT
//! builders.

use crate::errors::Error;

/// Check the `issuer` of a discovery document against the issuer it was
/// requested from (OpenID Connect Discovery 1.0 §4.3), and return the issuer
/// to validate tokens against.
///
/// The values must be identical; a trailing `/` on either side is tolerated.
/// A document without `issuer` (non-compliant) yields the requested issuer
/// unchanged.
pub(crate) fn verified_issuer(
    requested: &str,
    discovered: Option<String>,
) -> Result<String, Error> {
    let Some(discovered) = discovered else {
        return Ok(requested.to_string());
    };
    if discovered.trim_end_matches('/') != requested.trim_end_matches('/') {
        return Err(Error::InvalidResponse(format!(
            "OIDC discovery document for '{requested}' declares issuer '{discovered}'; \
             they must be identical (OpenID Connect Discovery §4.3)"
        )));
    }
    Ok(discovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_issuers_are_accepted() {
        assert_eq!(
            verified_issuer(
                "https://idp.example.com",
                Some("https://idp.example.com".into())
            )
            .unwrap(),
            "https://idp.example.com"
        );
    }

    #[test]
    fn a_trailing_slash_difference_is_tolerated_and_the_document_wins() {
        assert_eq!(
            verified_issuer(
                "https://idp.example.com",
                Some("https://idp.example.com/".into())
            )
            .unwrap(),
            "https://idp.example.com/"
        );
    }

    #[test]
    fn a_different_issuer_is_rejected() {
        assert!(
            verified_issuer(
                "https://idp.example.com",
                Some("https://evil.example.com".into())
            )
            .is_err()
        );
    }

    #[test]
    fn a_missing_issuer_keeps_the_requested_one_verbatim() {
        assert_eq!(
            verified_issuer("https://idp.example.com/", None).unwrap(),
            "https://idp.example.com/"
        );
    }
}
