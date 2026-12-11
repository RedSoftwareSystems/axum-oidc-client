//! JWT configuration and builder for [`JwtLayer`](super::layer::JwtLayer).
//!
//! # Overview
//!
//! [`JwtConfiguration<C>`] holds everything needed to decode and validate an
//! incoming Bearer token: the decoding key, the optional audience list, and a
//! pre-built [`Validation`] object.  The generic parameter `C` is the claims
//! type that the JWT payload will be deserialised into; it must implement
//! `serde::de::DeserializeOwned`.
//!
//! [`JwtConfigurationBuilder<C>`] provides a fluent API for constructing a
//! [`JwtConfiguration`].  Keys can be supplied in three ways:
//!
//! | Method | Description |
//! |--------|-------------|
//! [`with_decoding_key`](JwtConfigurationBuilder::with_decoding_key) | Supply a [`DecodingKey`] directly (HS256 secret, RSA/EC PEM, etc.) |
//! [`with_issuer`](JwtConfigurationBuilder::with_issuer) | Fetch `/.well-known/openid-configuration` and derive the key set from `jwks_uri` |
//! [`with_jwks_uri`](JwtConfigurationBuilder::with_jwks_uri) | Fetch a JWKS endpoint directly |
//!
//! The last key source wins.  Calling `with_issuer` or `with_jwks_uri` after
//! `with_decoding_key` (or vice-versa) replaces the previously set key.
//!
//! # Audience and issuer validation
//!
//! [`build`](JwtConfigurationBuilder::build) requires both an expected
//! audience and an expected issuer, because many providers sign tokens for
//! all their clients with the same keys. The issuer discovered by
//! `with_issuer` is used automatically; with `with_jwks_uri` or
//! `with_decoding_key` set it with
//! [`with_expected_issuer`](JwtConfigurationBuilder::with_expected_issuer).
//! Either check can be turned off explicitly with
//! `with_insecure_skip_audience_validation` /
//! `with_insecure_skip_issuer_validation`.
//!
//! # Examples
//!
//! ## HS256 shared secret
//!
//! ```rust,no_run
//! use axum_oidc_client::jwt::{Algorithm, JwtConfiguration, JwtConfigurationBuilder};
//! use axum_oidc_client::jwt::DecodingKey;
//! use serde::Deserialize;
//!
//! #[derive(Debug, Clone, Deserialize)]
//! struct MyClaims { sub: String, email: Option<String> }
//!
//! # fn example() -> Result<(), axum_oidc_client::errors::Error> {
//! let key = DecodingKey::from_secret(b"my-secret").expect("non-empty secret");
//! let config: JwtConfiguration<MyClaims> = JwtConfigurationBuilder::new()
//!     .with_decoding_key(key)
//!     .with_audience(vec!["my-client-id".to_string()])
//!     .with_expected_issuer("https://issuer.example.com")
//!     .with_algorithm(Algorithm::HS256)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## OIDC auto-discovery
//!
//! ```rust,no_run
//! use axum_oidc_client::jwt::{JwtConfiguration, JwtConfigurationBuilder};
//! use axum_oidc_client::jwt::OidcClaims;
//!
//! # async fn example() -> Result<(), axum_oidc_client::errors::Error> {
//! let config: JwtConfiguration<OidcClaims> = JwtConfigurationBuilder::new()
//!     .with_issuer("https://accounts.google.com").await?
//!     .with_audience(vec!["my-client-id".to_string()])
//!     .build()?;
//! # Ok(())
//! # }
//! ```

mod jwks_store;

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, Validation};
use serde::de::DeserializeOwned;

use crate::HttpTimeouts;
use crate::errors::Error;
use crate::http_client::build_http_client;

pub(crate) use jwks_store::JwksStore;

/// Default minimum interval between two JWKS refreshes.
const DEFAULT_JWKS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Default maximum age of a cached JWKS key set.
const DEFAULT_JWKS_MAX_AGE: Duration = Duration::from_secs(300);

// ── OIDC / JWKS discovery structs ─────────────────────────────────────────────

/// Minimal subset of `/.well-known/openid-configuration` we need.
#[derive(Debug, serde::Deserialize)]
struct OidcDiscovery {
    jwks_uri: String,
    #[serde(default)]
    issuer: Option<String>,
}

/// A single JSON Web Key as returned by a JWKS endpoint.
///
/// The symmetric key material `k` is redacted in the `Debug` output.
#[derive(Clone, serde::Deserialize)]
pub struct Jwk {
    /// Key type (`RSA`, `EC`, `oct`, …).
    pub kty: String,
    /// Key ID — used to match the `kid` header of an incoming JWT.
    #[serde(default)]
    pub kid: Option<String>,
    /// Algorithm (`RS256`, `ES256`, …).
    #[serde(default)]
    pub alg: Option<String>,
    /// Intended use: `sig` (signature) or `enc` (encryption).
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    // RSA fields
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    // EC / OKP fields
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    // Symmetric (oct)
    #[serde(default)]
    pub k: Option<String>,
}

impl std::fmt::Debug for Jwk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jwk")
            .field("kty", &self.kty)
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("key_use", &self.key_use)
            .field("n", &self.n)
            .field("e", &self.e)
            .field("crv", &self.crv)
            .field("x", &self.x)
            .field("y", &self.y)
            .field("k", &crate::redact::redacted(&self.k))
            .finish()
    }
}

/// A JSON Web Key Set as returned by a JWKS endpoint.
#[derive(Debug, serde::Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

impl Jwks {
    /// Convert the first parseable key in the set into a [`DecodingKey`].
    ///
    /// For RS256/RS384/RS512 keys the RSA components (`n`, `e`) are used.
    /// For EC keys the `x`/`y` components are used.
    /// For OKP (Ed25519) keys the `x` component is used.
    /// For `oct` (symmetric) keys the `k` component is used.
    ///
    /// Returns an error if the set is empty or no key can be parsed.
    ///
    /// # Warning
    ///
    /// This ignores the token's `kid` and each key's `use`, `kty` and `alg`:
    /// the returned key may be an encryption key, a key for another
    /// algorithm, or simply not the key that signed a given token. Do not use
    /// it to verify tokens; use [`signing_keys`](Self::signing_keys) with the
    /// token's `kid` and the expected algorithm instead (as
    /// [`JwtLayer`](crate::jwt::JwtLayer) does).
    #[deprecated(
        since = "0.8.0",
        note = "ignores kid, use, kty and alg; use `Jwks::signing_keys(kid, algorithm)`"
    )]
    pub fn first_decoding_key(&self) -> Result<DecodingKey, Error> {
        for jwk in &self.keys {
            if let Ok(key) = jwk.to_decoding_key() {
                return Ok(key);
            }
        }
        Err(Error::InvalidResponse(
            "JWKS contained no usable decoding key".to_string(),
        ))
    }

    /// Convert the key in the set whose `kid` matches `kid_header`.
    ///
    /// Only an exact match is returned: a `kid` that is not in the set is an
    /// error, never silently replaced by another key. For tokens without a
    /// `kid`, use [`signing_keys`](Self::signing_keys) with `None`.
    pub fn decoding_key_for_kid(&self, kid_header: &str) -> Result<DecodingKey, Error> {
        for jwk in &self.keys {
            if jwk.kid.as_deref() == Some(kid_header) {
                if let Ok(key) = jwk.to_decoding_key() {
                    return Ok(key);
                }
            }
        }
        Err(Error::InvalidResponse(format!(
            "JWKS has no usable key with kid '{kid_header}'"
        )))
    }

    /// Decoding keys that may verify a token signed with `algorithm`.
    ///
    /// - With a `kid`, only keys whose `kid` matches exactly.
    /// - Without a `kid`, every key in the set.
    ///
    /// Keys marked `"use": "enc"`, keys whose `kty` is incompatible with
    /// `algorithm`, keys whose `alg` differs from `algorithm` and keys that
    /// cannot be parsed are skipped.
    pub fn signing_keys(&self, kid: Option<&str>, algorithm: Algorithm) -> Vec<DecodingKey> {
        self.keys
            .iter()
            .filter(|jwk| kid.is_none() || jwk.kid.as_deref() == kid)
            .filter(|jwk| jwk.can_verify(algorithm))
            .filter_map(|jwk| jwk.to_decoding_key().ok())
            .collect()
    }
}

/// The first key in `jwks` usable for `algorithm` (same filter as token
/// verification: `use`, `kty`, `alg`, parseable).
///
/// # Errors
///
/// [`Error::InvalidConfiguration`] naming the algorithm and listing the keys
/// found, when there is none.
fn compatible_key(jwks: &Jwks, algorithm: Algorithm) -> Result<DecodingKey, Error> {
    if let Some(key) = jwks.signing_keys(None, algorithm).into_iter().next() {
        return Ok(key);
    }
    let found = if jwks.keys.is_empty() {
        "none".to_string()
    } else {
        jwks.keys
            .iter()
            .map(|jwk| {
                let mut desc = jwk.kty.clone();
                if let Some(alg) = &jwk.alg {
                    desc.push_str(&format!(" alg={alg}"));
                }
                if let Some(key_use) = &jwk.key_use {
                    desc.push_str(&format!(" use={key_use}"));
                }
                desc
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    Err(Error::InvalidConfiguration(format!(
        "the JWKS has no key usable for {algorithm:?} (keys found: {found}); \
         check with_algorithm or the provider's key set"
    )))
}

impl Jwk {
    /// Whether this key may verify a signature made with `algorithm`
    /// (RFC 7517 §4.2 `use`, §4.3 `kty` and §4.4 `alg`).
    fn can_verify(&self, algorithm: Algorithm) -> bool {
        if self.key_use.as_deref() == Some("enc") {
            return false;
        }
        if !self.kty_matches(algorithm) {
            return false;
        }
        match self.alg.as_deref() {
            None => true,
            // RFC 9864 fully-specified name for EdDSA over Ed25519.
            Some("Ed25519") => algorithm == Algorithm::EdDSA,
            Some(alg) => alg.parse::<Algorithm>().ok() == Some(algorithm),
        }
    }

    /// Whether this key's `kty` matches the family of `algorithm`.
    fn kty_matches(&self, algorithm: Algorithm) -> bool {
        let expected = match algorithm.family() {
            AlgorithmFamily::Hmac => "oct",
            AlgorithmFamily::Rsa => "RSA",
            AlgorithmFamily::Ec => "EC",
            AlgorithmFamily::Ed => "OKP",
        };
        self.kty == expected
    }

    fn to_decoding_key(&self) -> Result<DecodingKey, Error> {
        match self.kty.as_str() {
            "RSA" => {
                let n = self.n.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("RSA JWK missing 'n' component".to_string())
                })?;
                let e = self.e.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("RSA JWK missing 'e' component".to_string())
                })?;
                DecodingKey::from_rsa_components(n, e).map_err(|e| {
                    Error::InvalidResponse(format!("Failed to build RSA decoding key: {e}"))
                })
            }
            "EC" => {
                let x = self.x.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("EC JWK missing 'x' component".to_string())
                })?;
                let y = self.y.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("EC JWK missing 'y' component".to_string())
                })?;
                DecodingKey::from_ec_components(x, y).map_err(|e| {
                    Error::InvalidResponse(format!("Failed to build EC decoding key: {e}"))
                })
            }
            "OKP" => {
                let crv = self.crv.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("OKP JWK missing 'crv' component".to_string())
                })?;
                if crv != "Ed25519" {
                    return Err(Error::InvalidResponse(format!(
                        "Unsupported OKP curve: {crv} (only Ed25519 is supported)"
                    )));
                }
                let x = self.x.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("OKP JWK missing 'x' component".to_string())
                })?;
                DecodingKey::from_ed_components(x).map_err(|e| {
                    Error::InvalidResponse(format!("Failed to build EdDSA decoding key: {e}"))
                })
            }
            "oct" => {
                let k = self.k.as_deref().ok_or_else(|| {
                    Error::InvalidResponse("oct JWK missing 'k' component".to_string())
                })?;
                let secret = decode_jwk_base64(k).ok_or_else(|| {
                    Error::InvalidResponse("oct JWK 'k' is not valid base64url".to_string())
                })?;
                DecodingKey::from_secret(&secret).map_err(|e| {
                    Error::InvalidResponse(format!("Failed to build symmetric decoding key: {e}"))
                })
            }
            other => Err(Error::InvalidResponse(format!(
                "Unsupported JWK key type: {other}"
            ))),
        }
    }
}

/// Decode a JWK binary member such as `k`.
///
/// RFC 7518 §6.4.1 specifies base64url without padding. Padding is tolerated,
/// and the standard alphabet is accepted as a fallback for providers that
/// emit `+`/`/` (the previous behaviour of this crate).
fn decode_jwk_base64(value: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use base64::alphabet;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

    const LENIENT: GeneralPurposeConfig =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);
    const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);

    URL_SAFE
        .decode(value)
        .or_else(|_| STANDARD.decode(value))
        .ok()
}

// ── JwtConfiguration ──────────────────────────────────────────────────────────

/// Validated JWT configuration ready to be used by [`JwtLayer`](super::layer::JwtLayer).
///
/// The generic parameter `C` is the claims type that the JWT payload will be
/// deserialised into.  Any type that implements [`serde::de::DeserializeOwned`]
/// is accepted; use [`OidcClaims`](super::jwt_decoder::OidcClaims) for standard
/// OIDC tokens or bring your own struct for custom claims.
///
/// Constructed via [`JwtConfigurationBuilder`].
#[derive(Clone)]
pub struct JwtConfiguration<C>
where
    C: DeserializeOwned,
{
    /// The key used to verify the JWT signature.
    pub(crate) decoding_key: Arc<DecodingKey>,
    /// The full `jsonwebtoken` validation settings (algorithm, audience, …).
    pub(crate) validation: Arc<Validation>,
    /// Shared, refreshable key set for providers discovered via `with_issuer`
    /// / `with_jwks_uri`. `None` when a key was supplied directly via
    /// `with_decoding_key`. Shared by all clones of this configuration, so a
    /// key set fetched after a provider rotates its keys is reused.
    pub(crate) jwks: Option<Arc<JwksStore>>,
    /// Issuer the `iss` claim is validated against, if any.
    pub(crate) issuer: Option<String>,
    /// JWKS endpoint URL the key set is refreshed from (informational; the
    /// store holds its own copy together with the HTTP client).
    pub(crate) jwks_uri: Option<String>,
    _claims: PhantomData<fn() -> C>,
}

impl<C: DeserializeOwned> std::fmt::Debug for JwtConfiguration<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtConfiguration")
            .field("issuer", &self.issuer)
            .field("jwks_uri", &self.jwks_uri)
            .field("has_jwks", &self.jwks.is_some())
            .finish_non_exhaustive()
    }
}

// ── JwtConfigurationBuilder ───────────────────────────────────────────────────

/// Builder for [`JwtConfiguration<C>`].
///
/// # Key source (mutually exclusive, last one wins)
///
/// - [`with_decoding_key`](Self::with_decoding_key) – supply a key directly
/// - [`with_issuer`](Self::with_issuer) – OIDC discovery → JWKS fetch
/// - [`with_jwks_uri`](Self::with_jwks_uri) – JWKS fetch directly
///
/// # Required before [`build`](Self::build)
///
/// - At least one key source.
/// - An audience ([`with_audience`](Self::with_audience)), or an explicit
///   [`with_insecure_skip_audience_validation`](Self::with_insecure_skip_audience_validation).
/// - An issuer ([`with_issuer`](Self::with_issuer) discovery or
///   [`with_expected_issuer`](Self::with_expected_issuer)), or an explicit
///   [`with_insecure_skip_issuer_validation`](Self::with_insecure_skip_issuer_validation).
///
/// Audience and issuer are required because many providers (e.g. Google,
/// Microsoft Entra ID) sign tokens for every client with the same keys: a
/// signature check alone would accept tokens issued to other applications.
pub struct JwtConfigurationBuilder<C>
where
    C: DeserializeOwned,
{
    decoding_key: Option<DecodingKey>,
    jwks: Option<Jwks>,
    audience: Option<Vec<String>>,
    algorithm: Algorithm,
    /// Issuer reported by OIDC discovery (`with_issuer`).
    issuer: Option<String>,
    /// Issuer set explicitly with `with_expected_issuer`; overrides `issuer`.
    expected_issuer: Option<String>,
    skip_audience_validation: bool,
    skip_issuer_validation: bool,
    /// Stored so it can be forwarded to `JwtConfiguration` for JWKS refresh.
    jwks_uri: Option<String>,
    validate_exp: bool,
    validate_nbf: bool,
    custom_ca_cert: Option<String>,
    danger_accept_invalid_certs: bool,
    http_timeouts: HttpTimeouts,
    jwks_min_refresh_interval: Duration,
    jwks_max_age: Duration,
    /// `None`: follow `jwks_min_refresh_interval`.
    jwks_stale_grace: Option<Duration>,
    _claims: PhantomData<fn() -> C>,
}

impl<C: DeserializeOwned> Default for JwtConfigurationBuilder<C> {
    fn default() -> Self {
        Self {
            decoding_key: None,
            jwks: None,
            audience: None,
            algorithm: Algorithm::RS256,
            issuer: None,
            expected_issuer: None,
            skip_audience_validation: false,
            skip_issuer_validation: false,
            jwks_uri: None,
            validate_exp: true,
            validate_nbf: true,
            custom_ca_cert: None,
            danger_accept_invalid_certs: false,
            http_timeouts: HttpTimeouts::default(),
            jwks_min_refresh_interval: DEFAULT_JWKS_MIN_REFRESH_INTERVAL,
            jwks_max_age: DEFAULT_JWKS_MAX_AGE,
            jwks_stale_grace: None,
            _claims: PhantomData,
        }
    }
}

impl<C: DeserializeOwned> JwtConfigurationBuilder<C> {
    /// Create a new builder with defaults:
    /// - algorithm: `RS256`
    /// - `exp` validation: enabled
    pub fn new() -> Self {
        Self::default()
    }

    // ── Key source ─────────────────────────────────────────────────────────────

    /// Set a custom CA certificate for HTTPS requests made by
    /// [`with_issuer`](Self::with_issuer) and [`with_jwks_uri`](Self::with_jwks_uri).
    ///
    /// Use this when your OIDC provider uses a private or self-signed CA that
    /// is not in the system trust store.  Call this **before** `with_issuer`
    /// or `with_jwks_uri` so the certificate is available when those methods
    /// make their HTTP requests.
    ///
    /// # Arguments
    ///
    /// * `path` – Filesystem path to a PEM-encoded X.509 CA certificate.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use axum_oidc_client::jwt::JwtConfigurationBuilder;
    /// # use axum_oidc_client::jwt::OidcClaims;
    /// # async fn example() -> Result<(), axum_oidc_client::errors::Error> {
    /// let config = JwtConfigurationBuilder::<OidcClaims>::new()
    ///     .with_custom_ca_cert("/etc/ssl/my-corp-ca.pem")
    ///     .with_issuer("https://sso.internal.example.com").await?
    ///     .with_audience(vec!["my-client-id".to_string()])
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_custom_ca_cert(mut self, path: impl Into<String>) -> Self {
        self.custom_ca_cert = Some(path.into());
        self
    }

    /// Disable TLS certificate verification for JWKS requests.
    ///
    /// This applies to [`with_issuer`](Self::with_issuer),
    /// [`with_jwks_uri`](Self::with_jwks_uri), and later JWKS refreshes.  It
    /// takes precedence over any custom CA certificate.
    ///
    /// # Warning
    ///
    /// This disables **all** certificate validation, including hostname and
    /// expiry checks. Any certificate for any site will be trusted. Use it only
    /// for local development against self-signed providers, never in
    /// production.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use axum_oidc_client::jwt::JwtConfigurationBuilder;
    /// # use axum_oidc_client::jwt::OidcClaims;
    /// # async fn example() -> Result<(), axum_oidc_client::errors::Error> {
    /// let config = JwtConfigurationBuilder::<OidcClaims>::new()
    ///     .with_danger_accept_invalid_certs(true)
    ///     .with_issuer("https://localhost:8443/auth/v1/").await?
    ///     .with_audience(vec!["my-client-id".to_string()])
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.danger_accept_invalid_certs = accept;
        self
    }

    /// Set the connect and total timeouts of the discovery, JWKS fetch and
    /// JWKS refresh requests.
    ///
    /// Defaults to [`HttpTimeouts::default`] (10 s connect, 30 s total). The
    /// total timeout also bounds how long a JWKS refresh can make concurrent
    /// requests wait. Both must be greater than zero: `build()` rejects a zero
    /// timeout. Call it before `with_issuer` / `with_jwks_uri`.
    pub fn with_http_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.http_timeouts = HttpTimeouts { connect, request };
        self
    }

    /// Supply a [`DecodingKey`] directly.
    ///
    /// Use this for shared-secret (HS256) tokens or when you already hold an
    /// RSA/EC public key in PEM form.  Replaces any key previously set by
    /// `with_issuer` or `with_jwks_uri`.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use axum_oidc_client::jwt::{JwtConfigurationBuilder, DecodingKey, Algorithm};
    /// # use serde::Deserialize;
    /// # #[derive(Deserialize)] struct C;
    /// # fn example() -> Result<(), axum_oidc_client::errors::Error> {
    /// let config = JwtConfigurationBuilder::<C>::new()
    ///     .with_decoding_key(DecodingKey::from_secret(b"my-secret").expect("non-empty secret"))
    ///     .with_algorithm(Algorithm::HS256)
    ///     .with_audience(vec!["my-client-id".to_string()])
    ///     .with_expected_issuer("https://issuer.example.com")
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_decoding_key(mut self, key: DecodingKey) -> Self {
        self.decoding_key = Some(key);
        self.jwks = None;
        self.jwks_uri = None;
        // The discovered issuer belongs to the replaced key source.
        self.issuer = None;
        self
    }

    /// Populate the key set from an OIDC provider's discovery document.
    ///
    /// Fetches `<issuer>/.well-known/openid-configuration`, reads `jwks_uri`,
    /// and fetches the JWKS endpoint.  The `iss` claim of every token is then
    /// validated against the discovered issuer (the document's `issuer` field,
    /// falling back to `issuer` as passed in), unless
    /// [`with_expected_issuer`](Self::with_expected_issuer) overrides it.
    ///
    /// Replaces any key previously set by `with_decoding_key` or
    /// `with_jwks_uri`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidResponse`] if the HTTP requests fail or the
    /// responses cannot be parsed.
    pub async fn with_issuer(mut self, issuer: &str) -> Result<Self, Error> {
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );

        let client = build_http_client(
            self.custom_ca_cert.as_deref(),
            self.danger_accept_invalid_certs,
            self.http_timeouts,
        )?;

        let discovery: OidcDiscovery = client
            .get(&discovery_url)
            .send()
            .await
            .map_err(crate::http_client::request_error)?
            .error_for_status()
            .map_err(|e| {
                Error::InvalidResponse(format!(
                    "OIDC discovery request to {discovery_url} failed: {e}"
                ))
            })?
            .json()
            .await
            .map_err(|e| {
                Error::InvalidResponse(format!(
                    "Failed to parse OIDC discovery document from {discovery_url}: {e}"
                ))
            })?;

        let verified = crate::discovery::verified_issuer(issuer, discovery.issuer)?;

        // `with_jwks_uri` clears any discovered issuer, so set it afterwards.
        self = self.with_jwks_uri(&discovery.jwks_uri).await?;
        self.issuer = Some(verified);
        Ok(self)
    }

    /// Populate the key set by fetching a JWKS endpoint directly.
    ///
    /// Replaces any key previously set by `with_decoding_key` or
    /// `with_issuer`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidResponse`] if the HTTP request fails or the
    /// response cannot be parsed as a JWKS document.
    pub async fn with_jwks_uri(mut self, jwks_uri: &str) -> Result<Self, Error> {
        let client = build_http_client(
            self.custom_ca_cert.as_deref(),
            self.danger_accept_invalid_certs,
            self.http_timeouts,
        )?;

        let jwks: Jwks = client
            .get(jwks_uri)
            .send()
            .await
            .map_err(crate::http_client::request_error)?
            .error_for_status()
            .map_err(|e| Error::InvalidResponse(format!("JWKS request to {jwks_uri} failed: {e}")))?
            .json()
            .await
            .map_err(|e| {
                Error::InvalidResponse(format!(
                    "Failed to parse JWKS response from {jwks_uri}: {e}"
                ))
            })?;

        self.jwks = Some(jwks);
        self.jwks_uri = Some(jwks_uri.to_string());
        self.decoding_key = None;
        // The discovered issuer belongs to the replaced key source.
        self.issuer = None;
        Ok(self)
    }

    // ── Validation options ─────────────────────────────────────────────────────

    /// Set the expected audience.
    ///
    /// The `aud` claim in the token must contain at least one of the provided
    /// values. Required unless
    /// [`with_insecure_skip_audience_validation`](Self::with_insecure_skip_audience_validation)
    /// is called.
    pub fn with_audience(mut self, audience: Vec<String>) -> Self {
        self.audience = Some(audience);
        self
    }

    /// Explicitly accept tokens regardless of their `aud` claim.
    ///
    /// # Warning
    ///
    /// Without audience validation, any token signed by the same keys is
    /// accepted, including tokens the provider issued to **other**
    /// applications. Only use this when the signing keys are exclusive to
    /// your application (e.g. an HS256 secret you own). Ignored when
    /// [`with_audience`](Self::with_audience) is also set.
    pub fn with_insecure_skip_audience_validation(mut self) -> Self {
        self.skip_audience_validation = true;
        self
    }

    /// Set the issuer the `iss` claim must equal.
    ///
    /// Overrides the issuer discovered by [`with_issuer`](Self::with_issuer).
    /// Use it with [`with_jwks_uri`](Self::with_jwks_uri) or
    /// [`with_decoding_key`](Self::with_decoding_key), which do not discover
    /// an issuer.
    pub fn with_expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Explicitly accept tokens regardless of their `iss` claim.
    ///
    /// # Warning
    ///
    /// Only use this when the signing keys are exclusive to a single issuer
    /// you trust. Ignored when an issuer is known (from
    /// [`with_issuer`](Self::with_issuer) or
    /// [`with_expected_issuer`](Self::with_expected_issuer)).
    pub fn with_insecure_skip_issuer_validation(mut self) -> Self {
        self.skip_issuer_validation = true;
        self
    }

    /// Set the signing algorithm.
    ///
    /// Defaults to `RS256`.  Use `HS256` for shared-secret tokens,
    /// `ES256`/`ES384` for EC keys, `EdDSA` for Ed25519 keys, etc.
    pub fn with_algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Set the minimum interval between two JWKS refreshes (default: 60 s).
    ///
    /// When a token's `kid` is not in the cached key set, or verification
    /// with the cached key fails, [`JwtLayer`](super::layer::JwtLayer)
    /// re-fetches the JWKS. Refreshes are shared by concurrent requests and
    /// limited to one per interval, so tokens with random `kid`s cannot make
    /// the server flood the provider. Within the interval the current key set
    /// is reused.
    pub fn with_jwks_min_refresh_interval(mut self, interval: Duration) -> Self {
        self.jwks_min_refresh_interval = interval;
        self
    }

    /// Set the maximum age of a cached JWKS key set (default: 300 s).
    ///
    /// Before verifying a token, [`JwtLayer`](super::layer::JwtLayer) refreshes
    /// the key set when it is older than this, so a key the provider removed
    /// stops being trusted within `max_age`. If that refresh fails or is
    /// throttled, the stale set is still used for the
    /// [stale grace period](Self::with_jwks_stale_grace); after that, tokens
    /// are rejected until a refresh succeeds (fail closed).
    ///
    /// The value must be greater than zero and at least
    /// [`with_jwks_min_refresh_interval`](Self::with_jwks_min_refresh_interval);
    /// [`build`](Self::build) returns [`Error::InvalidConfiguration`]
    /// otherwise.
    pub fn with_jwks_max_age(mut self, max_age: Duration) -> Self {
        self.jwks_max_age = max_age;
        self
    }

    /// Set how long a stale JWKS key set may still be used when its refresh
    /// fails or is throttled (default: the
    /// [minimum refresh interval](Self::with_jwks_min_refresh_interval),
    /// 60 s unless changed).
    ///
    /// Once the key set is older than
    /// [`max_age`](Self::with_jwks_max_age), it is refreshed before use. If
    /// that refresh fails (provider down, timeout) or is throttled, the stale
    /// set keeps verifying tokens, with a warning in the logs, until it is
    /// `max_age + grace` old. When the grace period ends, one refresh is
    /// attempted even if the minimum refresh interval has not passed since the
    /// last failed attempt, so a provider that is back is picked up at once.
    /// If that refresh fails too, tokens are rejected until a refresh succeeds
    /// (one attempt per minimum refresh interval).
    ///
    /// `Duration::ZERO` disables the grace period (reject as soon as the set
    /// is stale and cannot be refreshed). The value must not exceed
    /// `max_age`, so a key the provider removed is never trusted for more than
    /// twice `max_age`; [`build`](Self::build) returns
    /// [`Error::InvalidConfiguration`] otherwise.
    pub fn with_jwks_stale_grace(mut self, grace: Duration) -> Self {
        self.jwks_stale_grace = Some(grace);
        self
    }

    /// Enable or disable `exp` (expiration) validation.
    ///
    /// Defaults to `true` (enabled).  Disable only in tests.
    pub fn with_exp_validation(mut self, validate: bool) -> Self {
        self.validate_exp = validate;
        self
    }

    /// Enable or disable `nbf` (not-before) validation.
    ///
    /// Defaults to `true` (enabled). Validation only applies when the token
    /// carries an `nbf` claim, so tokens without it still pass. A token whose
    /// `nbf` is in the future is rejected, subject to `jsonwebtoken`'s
    /// 60-second leeway. Disable only for providers with unusual clock
    /// behaviour.
    pub fn with_nbf_validation(mut self, validate: bool) -> Self {
        self.validate_nbf = validate;
        self
    }

    // ── build ─────────────────────────────────────────────────────────────────

    /// Build the [`JwtConfiguration`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingPatameter`] when:
    /// - no key source has been set (none of `with_decoding_key`,
    ///   `with_issuer`, or `with_jwks_uri` was called);
    /// - no audience is set and `with_insecure_skip_audience_validation` was
    ///   not called;
    /// - no issuer is known (neither discovered by `with_issuer` nor set by
    ///   `with_expected_issuer`) and `with_insecure_skip_issuer_validation`
    ///   was not called.
    ///
    /// When an audience is configured, the `aud` claim is required: tokens
    /// without it are rejected even if `validate_aud` would otherwise tolerate
    /// a missing claim.
    pub fn build(self) -> Result<JwtConfiguration<C>, Error> {
        let HttpTimeouts { connect, request } = self.http_timeouts;
        if connect.is_zero() || request.is_zero() {
            return Err(Error::InvalidConfiguration(format!(
                "HTTP timeouts must be greater than zero, got connect {connect:?} and request {request:?}"
            )));
        }

        // Resolve the primary decoding key. When a key set is configured, the
        // layer verifies every token against it, so it must hold at least one
        // key usable for the configured algorithm: otherwise every token
        // would be rejected at runtime with no hint why.
        let (decoding_key, jwks) = match (self.decoding_key, self.jwks) {
            (Some(key), Some(jwks)) => {
                compatible_key(&jwks, self.algorithm)?;
                (key, Some(jwks))
            }
            (Some(key), None) => (key, None),
            (None, Some(jwks)) => (compatible_key(&jwks, self.algorithm)?, Some(jwks)),
            (None, None) => {
                return Err(Error::MissingPatameter(
                    "JwtConfigurationBuilder requires a key source: \
                     call with_decoding_key, with_issuer, or with_jwks_uri"
                        .to_string(),
                ));
            }
        };

        let mut validation = Validation::new(self.algorithm);
        validation.validate_exp = self.validate_exp;
        validation.validate_nbf = self.validate_nbf;

        match &self.audience {
            Some(aud) => {
                validation.set_audience(aud);
                validation.required_spec_claims.insert("aud".to_string());
            }
            None if self.skip_audience_validation => validation.validate_aud = false,
            None => {
                return Err(Error::MissingPatameter(
                    "JwtConfigurationBuilder requires an audience: call with_audience, \
                     or with_insecure_skip_audience_validation to accept any audience"
                        .to_string(),
                ));
            }
        }

        let issuer = self.expected_issuer.or(self.issuer);
        match &issuer {
            Some(iss) => {
                validation.set_issuer(&[iss]);
                validation.required_spec_claims.insert("iss".to_string());
            }
            None if self.skip_issuer_validation => {}
            None => {
                return Err(Error::MissingPatameter(
                    "JwtConfigurationBuilder requires an issuer: use with_issuer discovery or \
                     with_expected_issuer, or with_insecure_skip_issuer_validation to accept \
                     any issuer"
                        .to_string(),
                ));
            }
        }

        // Build the refresh HTTP client once, with the same TLS settings as
        // the initial fetch.
        if self.jwks_max_age == Duration::ZERO {
            return Err(Error::InvalidConfiguration(
                "jwks_max_age must be greater than zero".to_string(),
            ));
        }
        if self.jwks_max_age < self.jwks_min_refresh_interval {
            return Err(Error::InvalidConfiguration(
                "jwks_max_age must be at least jwks_min_refresh_interval".to_string(),
            ));
        }
        let jwks_stale_grace = self
            .jwks_stale_grace
            .unwrap_or(self.jwks_min_refresh_interval);
        if jwks_stale_grace > self.jwks_max_age {
            return Err(Error::InvalidConfiguration(
                "jwks_stale_grace must not exceed jwks_max_age".to_string(),
            ));
        }
        let refresh_source = match &self.jwks_uri {
            Some(uri) => Some((
                uri.clone(),
                build_http_client(
                    self.custom_ca_cert.as_deref(),
                    self.danger_accept_invalid_certs,
                    self.http_timeouts,
                )?,
            )),
            None => None,
        };
        let jwks = jwks.map(|jwks| {
            Arc::new(JwksStore::new(
                jwks,
                refresh_source,
                self.algorithm,
                self.jwks_min_refresh_interval,
                self.jwks_max_age,
                jwks_stale_grace,
            ))
        });

        Ok(JwtConfiguration {
            decoding_key: Arc::new(decoding_key),
            validation: Arc::new(validation),
            jwks,
            issuer,
            jwks_uri: self.jwks_uri,
            _claims: PhantomData,
        })
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_a_jwk_redacts_the_symmetric_key() {
        let jwks: Jwks = serde_json::from_str(
            r#"{"keys":[{"kty":"oct","kid":"hmac-1","k":"SECRET-KEY-MATERIAL"}]}"#,
        )
        .expect("valid JWKS");
        for output in [format!("{jwks:?}"), format!("{jwks:#?}")] {
            assert!(!output.contains("SECRET"), "{output}");
            assert!(output.contains("hmac-1"), "{output}");
        }
    }

    use jsonwebtoken::EncodingKey;
    use serde::Deserialize;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Debug, Clone, Deserialize, serde::Serialize)]
    struct TestClaims {
        #[allow(dead_code)]
        sub: String,
    }

    fn builder_with_key() -> JwtConfigurationBuilder<TestClaims> {
        JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(DecodingKey::from_secret(b"secret").expect("non-empty secret"))
            .with_algorithm(Algorithm::HS256)
            .with_insecure_skip_audience_validation()
            .with_insecure_skip_issuer_validation()
    }

    #[test]
    fn zero_http_timeouts_are_rejected_by_build() {
        let some = Duration::from_secs(5);
        for (connect, request) in [(Duration::ZERO, some), (some, Duration::ZERO)] {
            let result = builder_with_key()
                .with_http_timeouts(connect, request)
                .build();
            assert!(
                matches!(&result, Err(Error::InvalidConfiguration(msg)) if msg.contains("timeout")),
                "({connect:?}, {request:?}) must be rejected"
            );
        }
        assert!(
            builder_with_key()
                .with_http_timeouts(some, some)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn test_jwks_stale_grace_must_not_exceed_max_age() {
        let result = builder_with_key()
            .with_jwks_max_age(Duration::from_secs(300))
            .with_jwks_stale_grace(Duration::from_secs(301))
            .build();

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn test_jwks_stale_grace_accepts_zero_and_max_age() {
        for grace in [Duration::ZERO, Duration::from_secs(300)] {
            let result = builder_with_key()
                .with_jwks_max_age(Duration::from_secs(300))
                .with_jwks_stale_grace(grace)
                .build();

            assert!(result.is_ok(), "grace {grace:?} must be accepted");
        }
    }

    /// Builder whose key set comes from a JWKS (so a `JwksStore` is built).
    fn builder_with_jwks() -> JwtConfigurationBuilder<TestClaims> {
        let mut builder = builder_with_key();
        builder.jwks = Some(jwks_json(r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#));
        builder
    }

    fn jwks_json(json: &str) -> Jwks {
        serde_json::from_str(json).expect("valid JWKS")
    }

    /// RSA public key components (valid, so the key parses).
    const RSA_N: &str = "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw";
    const RSA_E: &str = "AQAB";

    fn build_with_jwks(
        jwks: Jwks,
        algorithm: Algorithm,
    ) -> Result<JwtConfiguration<TestClaims>, Error> {
        let mut builder = JwtConfigurationBuilder::<TestClaims>::new()
            .with_algorithm(algorithm)
            .with_insecure_skip_audience_validation()
            .with_insecure_skip_issuer_validation();
        builder.jwks = Some(jwks);
        builder.build()
    }

    /// The deprecated helper keeps working for existing callers.
    #[test]
    #[allow(deprecated)]
    fn deprecated_first_decoding_key_still_returns_the_first_parseable_key() {
        let jwks = jwks_json(r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#);

        assert!(jwks.first_decoding_key().is_ok());
        assert!(jwks_json(r#"{"keys":[]}"#).first_decoding_key().is_err());
    }

    #[test]
    fn build_rejects_jwks_without_compatible_key() {
        // Only an EC key; RS256 configured.
        let jwks = jwks_json(
            r#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#,
        );

        let err = build_with_jwks(jwks, Algorithm::RS256).expect_err("must fail");

        match err {
            Error::InvalidConfiguration(msg) => {
                assert!(msg.contains("RS256"), "{msg}");
                assert!(msg.contains("EC alg=ES256"), "{msg}");
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn build_rejects_jwks_with_only_enc_keys() {
        let jwks = jwks_json(&format!(
            r#"{{"keys":[{{"kty":"RSA","use":"enc","n":"{RSA_N}","e":"{RSA_E}"}}]}}"#
        ));

        let err = build_with_jwks(jwks, Algorithm::RS256).expect_err("must fail");

        assert!(
            matches!(&err, Error::InvalidConfiguration(msg) if msg.contains("use=enc")),
            "{err}"
        );
    }

    #[test]
    fn build_accepts_mixed_jwks_with_one_compatible_key() {
        let jwks = jwks_json(&format!(
            r#"{{"keys":[
                {{"kty":"EC","crv":"P-256","alg":"ES256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}},
                {{"kty":"RSA","use":"enc","n":"{RSA_N}","e":"{RSA_E}"}},
                {{"kty":"RSA","use":"sig","alg":"RS256","n":"{RSA_N}","e":"{RSA_E}"}}
            ]}}"#
        ));

        assert!(build_with_jwks(jwks, Algorithm::RS256).is_ok());
    }

    #[test]
    fn build_rejects_an_empty_jwks() {
        let err =
            build_with_jwks(jwks_json(r#"{"keys":[]}"#), Algorithm::RS256).expect_err("must fail");

        assert!(
            matches!(&err, Error::InvalidConfiguration(msg) if msg.contains("keys found: none")),
            "{err}"
        );
    }

    fn stale_grace_of(config: &JwtConfiguration<TestClaims>) -> Duration {
        config.jwks.as_ref().expect("JWKS store").stale_grace()
    }

    #[test]
    fn test_jwks_stale_grace_defaults_to_min_refresh_interval() {
        let default = builder_with_jwks().build().unwrap();
        assert_eq!(stale_grace_of(&default), Duration::from_secs(60));

        let custom_interval = builder_with_jwks()
            .with_jwks_min_refresh_interval(Duration::from_secs(120))
            .build()
            .unwrap();
        assert_eq!(
            stale_grace_of(&custom_interval),
            Duration::from_secs(120),
            "the default follows a custom refresh interval"
        );
    }

    #[test]
    fn test_jwks_stale_grace_explicit_value_wins() {
        let config = builder_with_jwks()
            .with_jwks_stale_grace(Duration::from_secs(10))
            .build()
            .unwrap();

        assert_eq!(stale_grace_of(&config), Duration::from_secs(10));
    }

    #[test]
    fn test_with_jwks_max_age_rejects_zero() {
        let result = builder_with_key().with_jwks_max_age(Duration::ZERO).build();

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn test_with_jwks_max_age_rejects_below_min_refresh_interval() {
        let result = builder_with_key()
            .with_jwks_min_refresh_interval(Duration::from_secs(60))
            .with_jwks_max_age(Duration::from_secs(30))
            .build();

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn test_with_jwks_max_age_accepts_valid_value() {
        let result = builder_with_key()
            .with_jwks_min_refresh_interval(Duration::from_secs(60))
            .with_jwks_max_age(Duration::from_secs(300))
            .build();

        assert!(result.is_ok());
    }

    #[derive(Debug, Clone, Deserialize, serde::Serialize)]
    struct NbfClaims {
        sub: String,
        exp: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        nbf: Option<u64>,
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn nbf_config(validate_nbf: bool) -> JwtConfiguration<NbfClaims> {
        JwtConfigurationBuilder::<NbfClaims>::new()
            .with_decoding_key(DecodingKey::from_secret(b"secret").expect("non-empty secret"))
            .with_algorithm(Algorithm::HS256)
            .with_insecure_skip_audience_validation()
            .with_insecure_skip_issuer_validation()
            .with_nbf_validation(validate_nbf)
            .build()
            .expect("valid config")
    }

    fn nbf_token(nbf: Option<u64>) -> String {
        let claims = NbfClaims {
            sub: "user-1".to_string(),
            exp: now() + 3600,
            nbf,
        };
        let key = EncodingKey::from_secret(b"secret").expect("non-empty secret");
        jsonwebtoken::encode(&jsonwebtoken::Header::new(Algorithm::HS256), &claims, &key).unwrap()
    }

    fn decode_nbf(
        token: &str,
        config: &JwtConfiguration<NbfClaims>,
    ) -> Result<NbfClaims, jsonwebtoken::errors::Error> {
        jsonwebtoken::decode::<NbfClaims>(token, &config.decoding_key, &config.validation)
            .map(|token_data| token_data.claims)
    }

    #[test]
    fn build_enables_nbf_validation_by_default() {
        let config = nbf_config(true);

        assert!(config.validation.validate_nbf);
    }

    #[test]
    fn nbf_in_the_future_is_rejected() {
        let config = nbf_config(true);
        let token = nbf_token(Some(now() + 3600));

        assert!(decode_nbf(&token, &config).is_err());
    }

    #[test]
    fn nbf_in_the_past_is_accepted() {
        let config = nbf_config(true);
        let token = nbf_token(Some(now() - 10));

        assert!(decode_nbf(&token, &config).is_ok());
    }

    #[test]
    fn missing_nbf_is_accepted() {
        let config = nbf_config(true);
        let token = nbf_token(None);

        assert!(decode_nbf(&token, &config).is_ok());
    }

    #[test]
    fn nbf_within_leeway_is_accepted() {
        let config = nbf_config(true);
        let token = nbf_token(Some(now() + 30));

        assert!(decode_nbf(&token, &config).is_ok());
    }

    #[test]
    fn with_nbf_validation_false_accepts_future_nbf() {
        let config = nbf_config(false);
        let token = nbf_token(Some(now() + 3600));

        assert!(decode_nbf(&token, &config).is_ok());
    }

    #[test]
    fn test_with_danger_accept_invalid_certs() {
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(DecodingKey::from_secret(b"secret").expect("non-empty secret"))
            .with_algorithm(Algorithm::HS256)
            .with_insecure_skip_audience_validation()
            .with_insecure_skip_issuer_validation()
            .with_danger_accept_invalid_certs(true)
            .build()
            .expect("should build with a direct decoding key");

        assert!(config.jwks.is_none());
    }

    #[test]
    fn test_build_with_decoding_key() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_insecure_skip_audience_validation()
            .with_insecure_skip_issuer_validation()
            .build();

        assert!(config.is_ok(), "should build with a direct decoding key");
        let cfg = config.unwrap();
        assert!(cfg.jwks.is_none());
        assert!(cfg.issuer.is_none());
    }

    #[test]
    fn test_build_without_key_fails() {
        let result = JwtConfigurationBuilder::<TestClaims>::new().build();
        assert!(
            matches!(result, Err(Error::MissingPatameter(_))),
            "should fail without a key source"
        );
    }

    #[test]
    fn test_build_with_audience() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_audience(vec!["my-client".to_string()])
            .with_insecure_skip_issuer_validation()
            .build()
            .unwrap();

        assert!(config.validation.validate_aud);
        assert!(
            config.validation.required_spec_claims.contains("aud"),
            "a configured audience must make the aud claim required"
        );
    }

    #[test]
    fn test_build_without_audience_fails() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_expected_issuer("https://issuer.example.com")
            .build();

        match result {
            Err(Error::MissingPatameter(msg)) => assert!(msg.contains("audience"), "{msg}"),
            other => panic!("expected MissingPatameter(audience), got {other:?}"),
        }
    }

    #[test]
    fn test_skip_audience_validation_disables_aud_check() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_insecure_skip_audience_validation()
            .with_insecure_skip_issuer_validation()
            .build()
            .unwrap();

        assert!(!config.validation.validate_aud);
        assert!(
            !config.validation.required_spec_claims.contains("aud"),
            "skipping audience validation must leave aud optional"
        );
    }

    #[test]
    fn test_audience_wins_over_skip_audience_validation() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_insecure_skip_audience_validation()
            .with_audience(vec!["my-client".to_string()])
            .with_insecure_skip_issuer_validation()
            .build()
            .unwrap();

        assert!(config.validation.validate_aud);
    }

    /// Claims shape that exposed the bug: `aud` is optional, so a token
    /// without it deserialises successfully and only the validation settings
    /// can reject it.
    #[derive(Debug, Clone, Deserialize, serde::Serialize)]
    struct OptionalAudClaims {
        sub: String,
        iss: String,
        aud: Option<serde_json::Value>,
        exp: u64,
    }

    fn encode_optional_aud(claims: &OptionalAudClaims, secret: &[u8]) -> String {
        use jsonwebtoken::{EncodingKey, Header};

        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            claims,
            &EncodingKey::from_secret(secret).expect("non-empty secret"),
        )
        .expect("claims should encode")
    }

    #[test]
    fn test_aud_claim_is_required_when_audience_configured() {
        let secret = b"test-secret-key";
        let key = DecodingKey::from_secret(secret).expect("non-empty secret");
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key.clone())
            .with_algorithm(Algorithm::HS256)
            .with_audience(vec!["my-client".to_string()])
            .with_expected_issuer("https://issuer.example.com")
            .build()
            .unwrap();

        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let claims = |aud: Option<serde_json::Value>| OptionalAudClaims {
            sub: "user-123".to_string(),
            iss: "https://issuer.example.com".to_string(),
            aud,
            exp,
        };

        let without_aud = encode_optional_aud(&claims(None), secret);
        assert!(
            jsonwebtoken::decode::<OptionalAudClaims>(&without_aud, &key, &config.validation)
                .is_err(),
            "a token without aud must be rejected when an audience is configured"
        );

        let right_aud = encode_optional_aud(&claims(Some(serde_json::json!("my-client"))), secret);
        assert!(
            jsonwebtoken::decode::<OptionalAudClaims>(&right_aud, &key, &config.validation).is_ok(),
            "a token with the configured audience must be accepted"
        );

        let wrong_aud =
            encode_optional_aud(&claims(Some(serde_json::json!("other-client"))), secret);
        assert!(
            jsonwebtoken::decode::<OptionalAudClaims>(&wrong_aud, &key, &config.validation)
                .is_err(),
            "a token with a different audience must be rejected"
        );
    }

    #[test]
    fn test_build_without_issuer_fails() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_audience(vec!["my-client".to_string()])
            .build();

        match result {
            Err(Error::MissingPatameter(msg)) => assert!(msg.contains("issuer"), "{msg}"),
            other => panic!("expected MissingPatameter(issuer), got {other:?}"),
        }
    }

    #[test]
    fn test_expected_issuer_is_validated_and_required() {
        let key = DecodingKey::from_secret(b"secret").expect("non-empty secret");
        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_decoding_key(key)
            .with_algorithm(Algorithm::HS256)
            .with_audience(vec!["my-client".to_string()])
            .with_expected_issuer("https://issuer.example.com")
            .build()
            .unwrap();

        let expected: std::collections::HashSet<String> =
            ["https://issuer.example.com".to_string()].into();
        assert_eq!(config.validation.iss.as_ref(), Some(&expected));
        assert!(config.validation.required_spec_claims.contains("iss"));
        assert_eq!(config.issuer.as_deref(), Some("https://issuer.example.com"));
    }

    /// Serve a discovery document and an HS256 (`oct`) JWKS from `server`.
    async fn mock_discovery(server: &mut mockito::ServerGuard) {
        let issuer = server.url();
        let jwks_uri = format!("{}/jwks", server.url());
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"issuer":"{issuer}","jwks_uri":"{jwks_uri}"}}"#
            ))
            .create_async()
            .await;
        server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(r#"{"keys":[{"kty":"oct","kid":"k1","k":"c2VjcmV0"}]}"#)
            .create_async()
            .await;
    }

    #[tokio::test]
    async fn test_with_issuer_validates_discovered_issuer() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        mock_discovery(&mut server).await;

        let config = JwtConfigurationBuilder::<TestClaims>::new()
            .with_algorithm(Algorithm::HS256)
            .with_issuer(&base)
            .await
            .expect("discovery should succeed")
            .with_audience(vec!["my-client".to_string()])
            .build()
            .expect("build should succeed with discovered issuer");

        let expected: std::collections::HashSet<String> = [base.clone()].into();
        assert_eq!(config.validation.iss.as_ref(), Some(&expected));
    }

    #[tokio::test]
    async fn test_with_issuer_rejects_a_document_for_another_issuer() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let jwks_uri = format!("{base}/jwks");
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"issuer":"https://evil.example.com","jwks_uri":"{jwks_uri}"}}"#
            ))
            .create_async()
            .await;

        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_issuer(&base)
            .await;
        assert!(matches!(result, Err(Error::InvalidResponse(_))));
    }

    #[tokio::test]
    async fn test_with_decoding_key_after_with_issuer_drops_discovered_issuer() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        mock_discovery(&mut server).await;

        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_algorithm(Algorithm::HS256)
            .with_issuer(&base)
            .await
            .expect("discovery should succeed")
            .with_decoding_key(DecodingKey::from_secret(b"other").expect("non-empty secret"))
            .with_audience(vec!["my-client".to_string()])
            .build();

        assert!(
            matches!(result, Err(Error::MissingPatameter(_))),
            "the discovered issuer must not outlive its key source"
        );
    }

    #[test]
    fn decode_jwk_base64_accepts_rfc7518_and_legacy_forms() {
        // 10 bytes with 0xfb/0xff, so base64url contains '-'/'_' and needs padding.
        let secret: &[u8] = &[0xfb, 0xff, 0xfe, 1, 2, 3, 4, 5, 6, 7];
        for encoded in [
            "-__-AQIDBAUGBw",   // base64url, unpadded (RFC 7518)
            "-__-AQIDBAUGBw==", // base64url, padded
            "+//+AQIDBAUGBw==", // standard alphabet, padded (legacy)
            "+//+AQIDBAUGBw",   // standard alphabet, unpadded
        ] {
            assert_eq!(
                decode_jwk_base64(encoded).as_deref(),
                Some(secret),
                "encoded: {encoded}"
            );
        }
        assert!(decode_jwk_base64("not base64!").is_none());
    }

    #[test]
    fn oct_jwk_with_base64url_key_verifies_tokens() {
        use jsonwebtoken::{EncodingKey, Header};

        let secret: &[u8] = &[0xfb, 0xff, 0xfe, 1, 2, 3, 4, 5, 6, 7];
        let jwks: Jwks = serde_json::from_value(serde_json::json!({
            "keys": [{ "kty": "oct", "kid": "k1", "k": "-__-AQIDBAUGBw" }]
        }))
        .unwrap();
        let key = jwks.decoding_key_for_kid("k1").expect("oct key loads");

        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "user".to_string(),
            },
            &EncodingKey::from_secret(secret).unwrap(),
        )
        .unwrap();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();

        assert!(jsonwebtoken::decode::<TestClaims>(&token, &key, &validation).is_ok());
    }

    #[test]
    fn test_with_decoding_key_clears_jwks() {
        // Simulate: start with a JWKS (by setting the field directly), then
        // call with_decoding_key — the JWKS should be cleared.
        let mut builder = JwtConfigurationBuilder::<TestClaims>::new();
        builder.jwks = Some(Jwks { keys: vec![] });
        let builder =
            builder.with_decoding_key(DecodingKey::from_secret(b"s").expect("non-empty secret"));
        assert!(builder.jwks.is_none());
        assert!(builder.decoding_key.is_some());
    }

    #[tokio::test]
    async fn test_with_issuer_404_returns_error() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(404)
            .create_async()
            .await;

        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_issuer(&base)
            .await;

        assert!(
            matches!(result, Err(Error::InvalidResponse(_))),
            "404 from discovery endpoint should return InvalidResponse"
        );
    }

    #[tokio::test]
    async fn test_with_jwks_uri_404_returns_error() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/jwks")
            .with_status(404)
            .create_async()
            .await;

        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_jwks_uri(&format!("{base}/jwks"))
            .await;

        assert!(
            matches!(result, Err(Error::InvalidResponse(_))),
            "404 from JWKS endpoint should return InvalidResponse"
        );
    }

    #[tokio::test]
    async fn test_with_issuer_fetches_jwks() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let discovery = serde_json::json!({
            "issuer": base,
            "jwks_uri": format!("{base}/jwks"),
            "authorization_endpoint": format!("{base}/auth"),
            "token_endpoint": format!("{base}/token"),
        });

        // A minimal RS256 JWK — the key components below are synthetic and
        // will not verify real tokens; we just need the builder to parse them.
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "key-1",
                "alg": "RS256",
                "use": "sig",
                "n": "sIwr0RlMTCpMUxJsU_",
                "e": "AQAB"
            }]
        });

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(discovery.to_string())
            .create_async()
            .await;

        server
            .mock("GET", "/jwks")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(jwks.to_string())
            .create_async()
            .await;

        let result = JwtConfigurationBuilder::<TestClaims>::new()
            .with_issuer(&base)
            .await;

        // The RSA components above are intentionally truncated so key parsing
        // may fail; we only care that the HTTP fetch and JSON parsing
        // succeeded (i.e. no InvalidResponse from networking).
        // Accept either Ok or an InvalidResponse about key parsing.
        match result {
            Ok(builder) => assert!(builder.jwks.is_some()),
            Err(Error::InvalidResponse(msg)) => {
                assert!(
                    msg.contains("RSA") || msg.contains("key") || msg.contains("JWKS"),
                    "unexpected error: {msg}"
                );
            }
            Err(e) => panic!("unexpected error variant: {e}"),
        }
    }

    // ── OKP / EdDSA ───────────────────────────────────────────────────────────

    /// Public `x` of the fixed Ed25519 test key used by the round-trip test.
    const ED_PUB_X: &str = "Xw6oHnazqH21KR7xE_suptsqXGz0iUEn93hd019-RfU";

    /// PKCS#8 DER of the fixed Ed25519 test key (matches [`ED_PUB_X`]).
    const ED_PRIV_DER: &[u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20, 0x43, 0xce, 0xc0, 0x5e, 0xae, 0x5e, 0x5c, 0xb6, 0x62, 0xbc, 0x1c, 0x92, 0x02, 0x10,
        0x27, 0xeb, 0xfc, 0xb9, 0xa7, 0x89, 0xbc, 0x32, 0x7b, 0x03, 0x30, 0xa3, 0x23, 0x80, 0xe3,
        0xa7, 0x27, 0x28,
    ];

    fn okp_jwks(crv: &str, x: Option<&str>) -> Jwks {
        let mut key = serde_json::json!({
            "kty": "OKP",
            "kid": "ed-1",
            "alg": "EdDSA",
            "crv": crv,
        });
        if let Some(x) = x {
            key["x"] = serde_json::Value::String(x.to_string());
        }
        serde_json::from_value(serde_json::json!({ "keys": [key] })).expect("valid JWKS")
    }

    #[test]
    fn test_okp_ed25519_decoding_key() {
        let jwks = okp_jwks("Ed25519", Some(ED_PUB_X));
        assert_eq!(jwks.signing_keys(None, Algorithm::EdDSA).len(), 1);
    }

    #[test]
    fn test_okp_unsupported_curve_rejected() {
        let jwks = okp_jwks("X25519", Some(ED_PUB_X));
        match jwks.keys[0].to_decoding_key() {
            Err(Error::InvalidResponse(msg)) => {
                assert!(msg.contains("Unsupported OKP curve"), "{msg}");
            }
            other => panic!("expected InvalidResponse, got {other:?}"),
        }
    }

    #[test]
    fn test_okp_missing_crv_rejected() {
        let jwks: Jwks = serde_json::from_value(serde_json::json!({
            "keys": [{ "kty": "OKP", "x": ED_PUB_X }]
        }))
        .expect("valid JWKS");

        match jwks.keys[0].to_decoding_key() {
            Err(Error::InvalidResponse(msg)) => {
                assert!(msg.contains("missing 'crv'"), "{msg}");
            }
            other => panic!("expected InvalidResponse, got {other:?}"),
        }
    }

    #[test]
    fn test_okp_missing_x_rejected() {
        let jwks = okp_jwks("Ed25519", None);
        match jwks.keys[0].to_decoding_key() {
            Err(Error::InvalidResponse(msg)) => {
                assert!(msg.contains("missing 'x'"), "{msg}");
            }
            other => panic!("expected InvalidResponse, got {other:?}"),
        }
    }

    #[test]
    fn test_decoding_key_for_unknown_kid_is_an_error() {
        let jwks: Jwks =
            serde_json::from_str(r#"{"keys":[{"kty":"oct","kid":"a","k":"c2VjcmV0"}]}"#).unwrap();
        assert!(jwks.decoding_key_for_kid("a").is_ok());
        assert!(
            jwks.decoding_key_for_kid("b").is_err(),
            "an unknown kid must not fall back to another key"
        );
    }

    #[test]
    fn test_decoding_key_for_kid_selects_okp() {
        let jwks = okp_jwks("Ed25519", Some(ED_PUB_X));
        assert!(jwks.decoding_key_for_kid("ed-1").is_ok());
    }

    #[test]
    fn test_eddsa_roundtrip() {
        let jwks = okp_jwks("Ed25519", Some(ED_PUB_X));
        let decoding_key = jwks.decoding_key_for_kid("ed-1").expect("OKP key");

        let claims = TestClaims {
            sub: "alice".to_string(),
        };
        let header = jsonwebtoken::Header::new(Algorithm::EdDSA);
        let encoding_key = jsonwebtoken::EncodingKey::from_ed_der(ED_PRIV_DER);
        let token =
            jsonwebtoken::encode(&header, &claims, &encoding_key).expect("sign EdDSA token");

        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.required_spec_claims.clear();

        let decoded = jsonwebtoken::decode::<TestClaims>(&token, &decoding_key, &validation)
            .expect("verify EdDSA token");
        assert_eq!(decoded.claims.sub, "alice");
    }

    // ── Mixed key types ───────────────────────────────────────────────────────

    /// Public P-256 coordinates from RFC 7515 Appendix A.3.
    const EC_PUB_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const EC_PUB_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

    fn mixed_jwks() -> Jwks {
        serde_json::from_value(serde_json::json!({
            "keys": [
                { "kty": "EC", "crv": "P-256", "x": EC_PUB_X, "y": EC_PUB_Y },
                { "kty": "oct", "k": "c2VjcmV0" }
            ]
        }))
        .expect("valid JWKS")
    }

    #[test]
    fn signing_keys_skips_incompatible_key_types_without_kid() {
        let jwks = mixed_jwks();

        assert_eq!(
            jwks.signing_keys(None, Algorithm::HS256).len(),
            1,
            "only the oct key may verify HS256"
        );
        assert_eq!(
            jwks.signing_keys(None, Algorithm::ES256).len(),
            1,
            "only the EC key may verify ES256"
        );
    }

    #[test]
    fn signing_keys_keeps_a_matching_key_type() {
        let jwks: Jwks =
            serde_json::from_str(r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#).unwrap();

        assert_eq!(jwks.signing_keys(None, Algorithm::HS256).len(), 1);
    }
}
