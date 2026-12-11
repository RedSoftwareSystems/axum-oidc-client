//! # api-server
//!
//! A minimal Axum API server demonstrating [`JwtLayer`] Bearer token validation
//! via OIDC auto-discovery.
//!
//! ## Routes
//!
//! | Route                       | Auth     | Description                                                     |
//! |-----------------------------|----------|-----------------------------------------------------------------|
//! | `GET /health`               | None     | Health-check — always `200 OK`, no token required               |
//! | `GET /me`                   | Optional | Returns the caller's display name from JWT claims, or `"guest"` |
//! | `GET /protected/resource1`  | Required | Returns `{"data": "protected resource 1"}` — 401 if no token   |
//! | `GET /protected/resource2`  | Required | Returns `{"data": "protected resource 2"}` — 401 if no token   |
//!
//! ## Bearer token resolution (`/me`)
//!
//! Identity is resolved from the decoded JWT claims in priority order:
//!
//! 1. `name`  — the end-user's full name
//! 2. `email` — the end-user's e-mail address
//! 3. `sub`   — the subject identifier (always present)
//!
//! Returns `404 Not Found` with body `"guest"` when no valid Bearer token is present.
//!
//! ## Configuration
//!
//! | Flag / env var                | Default       | Description                                          |
//! |-------------------------------|---------------|------------------------------------------------------|
//! | `--host` / `SERVER_HOST`      | `127.0.0.1`   | Bind address                                         |
//! | `--port` / `SERVER_PORT`      | `8181`        | Bind port                                            |
//! | `--issuer` / `OAUTH_ISSUER`   | *(required)*  | OIDC issuer URL; discovery doc fetched automatically |
//! | `--algorithm` / `OAUTH_ALGORITHM` | `RS256`   | Expected JWT signing algorithm (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`) |
//! | `--audience` / `API_OAUTH_AUDIENCE` | `OAUTH_CLIENT_ID` | Expected JWT `aud` claim (also legacy `OAUTH_AUDIENCE`); the server refuses to start when none is set |
//! | `--custom-ca-cert` / `CUSTOM_CA_CERT` | *(none)* | PEM CA cert for private OIDC providers            |
//! | `--danger-accept-invalid-certs` / `DANGER_ACCEPT_INVALID_CERTS` | `false` | Disable TLS certificate verification (dev only) |
//! | `DOTENV_FILE`                    | *(none)*      | Dotenv file loaded before CLI/env parsing         |
//!
//! ## Quick start
//!
//! ```bash
//! cargo run -p axum-api-server -- \
//!     --issuer https://accounts.google.com \
//!     --audience my-client-id
//! ```

mod layers;
mod routes;

use std::{env, net::SocketAddr, sync::Arc};

use axum::{Router, routing::get};
use clap::Parser;
use tracing::info;
use tracing_subscriber::{EnvFilter, fmt};

use axum_oidc_client::jwt::{Algorithm, JwtConfigurationBuilder, JwtLayer, OidcClaims};

// ── CLI arguments ─────────────────────────────────────────────────────────────

/// Minimal OIDC JWT-authenticated API server.
#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Args {
    /// Bind host address.
    #[arg(long, env = "SERVER_HOST", default_value = "127.0.0.1")]
    host: String,

    /// Bind port.
    #[arg(long, short, env = "SERVER_PORT", default_value_t = 8181)]
    port: u16,

    /// OIDC issuer URL.  The discovery document is fetched automatically from
    /// `<issuer>/.well-known/openid-configuration` and the JWKS endpoint
    /// is derived from it.  The signing algorithm defaults to `RS256`; set
    /// `--algorithm` / `OAUTH_ALGORITHM` to match the issuer.
    #[arg(long, env = "OAUTH_ISSUER")]
    issuer: String,

    /// Expected JWT signing algorithm.
    ///
    /// Defaults to `RS256`. Set to `EdDSA` for Ed25519 providers (e.g. Rauthy).
    #[arg(
        long,
        env = "OAUTH_ALGORITHM",
        default_value = "RS256",
        value_parser = parse_algorithm
    )]
    algorithm: Algorithm,

    /// Expected OAuth2/OIDC audience in incoming JWTs.
    ///
    /// Resolution order: CLI `--audience`, `API_OAUTH_AUDIENCE`, legacy
    /// `OAUTH_AUDIENCE`, then `OAUTH_CLIENT_ID` (providers such as Rauthy and
    /// Keycloak put the client id in `aud`). Without any of them the server
    /// refuses to start: it never skips audience validation.
    #[arg(long)]
    audience: Option<String>,

    /// Path to a PEM-encoded custom CA certificate for HTTPS requests to the
    /// OIDC issuer.  Only required when the provider uses a private CA.
    #[arg(long, env = "CUSTOM_CA_CERT")]
    custom_ca_cert: Option<String>,

    /// Disable TLS certificate verification for the OIDC issuer.
    ///
    /// Dev-only. Also enabled by `DANGER_ACCEPT_INVALID_CERTS=true`.
    #[arg(long)]
    danger_accept_invalid_certs: bool,
}

impl Args {
    fn load_dotenv() {
        if let Ok(path) = env::var("DOTENV_FILE") {
            let _ = dotenvy::from_path(path);
            return;
        }

        let _ = dotenvy::from_filename("../.env.local")
            .or_else(|_| dotenvy::from_filename(".env.local"))
            .or_else(|_| dotenvy::dotenv());
    }

    fn parse_and_load() -> Self {
        Self::load_dotenv();
        Self::parse()
    }

    fn env_non_empty(key: &str) -> Option<String> {
        env::var(key).ok().filter(|value| !value.trim().is_empty())
    }

    fn resolved_audience(&self) -> Option<String> {
        self.audience
            .clone()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| Self::env_non_empty("API_OAUTH_AUDIENCE"))
            .or_else(|| Self::env_non_empty("OAUTH_AUDIENCE"))
            .or_else(|| Self::env_non_empty("OAUTH_CLIENT_ID"))
    }

    fn resolved_danger_accept_invalid_certs(&self) -> bool {
        self.danger_accept_invalid_certs
            || Self::env_non_empty("DANGER_ACCEPT_INVALID_CERTS")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    }
}

fn parse_algorithm(value: &str) -> Result<Algorithm, String> {
    match value {
        "HS256" => Ok(Algorithm::HS256),
        "HS384" => Ok(Algorithm::HS384),
        "HS512" => Ok(Algorithm::HS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "PS256" => Ok(Algorithm::PS256),
        "PS384" => Ok(Algorithm::PS384),
        "PS512" => Ok(Algorithm::PS512),
        "EdDSA" => Ok(Algorithm::EdDSA),
        other => Err(format!(
            "unsupported algorithm '{other}' (expected HS256, HS384, HS512, ES256, ES384, \
             RS256, RS384, RS512, PS256, PS384, PS512, or EdDSA)"
        )),
    }
}

// ── entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args = Args::parse_and_load();

    // Without an audience, tokens the issuer gave to ANY client would be
    // accepted: refuse to start instead.
    let Some(audience) = args.resolved_audience() else {
        eprintln!(
            "error: no JWT audience configured; set API_OAUTH_AUDIENCE (or --audience) to the \
             `aud` value of the access tokens this API accepts"
        );
        std::process::exit(1);
    };

    // ── Build JwtConfiguration via OIDC auto-discovery ────────────────────────
    info!("Fetching OIDC discovery document from {}", args.issuer);

    let mut builder = JwtConfigurationBuilder::<OidcClaims>::new();

    if let Some(ref path) = args.custom_ca_cert {
        builder = builder.with_custom_ca_cert(path);
    }

    if args.resolved_danger_accept_invalid_certs() {
        builder = builder.with_danger_accept_invalid_certs(true);
    }

    let mut builder = builder
        .with_issuer(&args.issuer)
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: OIDC discovery failed for {}: {e}", args.issuer);
            std::process::exit(1);
        })
        .with_algorithm(args.algorithm);

    info!("Validating JWT audience: {audience}");
    builder = builder.with_audience(vec![audience]);

    let jwt_config = builder.build().unwrap_or_else(|e| {
        eprintln!("error: failed to build JWT configuration: {e}");
        std::process::exit(1);
    });

    // ── Build the router ──────────────────────────────────────────────────────
    //
    // One JwtLayer sits on the root router and decodes the Bearer token for
    // every incoming request, injecting OidcClaims into extensions on success.
    //
    //   • /me      — OptionalJwtClaims reads the extension; returns "guest"
    //                    when absent.
    //   • /protected/* — RequireJwtLayer checks the extension and short-circuits
    //                    with 401 if OidcClaims is absent.  No second decode.
    let jwt_layer = JwtLayer::new(Arc::new(jwt_config));

    let protected = Router::new()
        .route("/resource1", get(routes::protected::resource1))
        .route("/resource2", get(routes::protected::resource2))
        .layer(layers::require_jwt::RequireJwtLayer);

    // /health is on the outer router so it is never seen by JwtLayer and
    // never requires a Bearer token.
    let app = Router::new()
        .route("/health", get(routes::health::health))
        .merge(
            Router::new()
                .nest("/protected", protected)
                .route("/me", get(routes::me::me))
                .layer(jwt_layer),
        );

    // ── Bind and serve ────────────────────────────────────────────────────────
    let addr: SocketAddr = format!("{}:{}", args.host, args.port)
        .parse()
        .expect("invalid bind address");

    info!("🚀  api-server listening on http://{addr}");
    info!("  GET /health              – health-check (always 200, no token required)");
    info!("  GET /me                  – name / email / sub from JWT, or 404 \"guest\"");
    info!("  GET /protected/resource1 – 200 with valid JWT, 401 otherwise");
    info!("  GET /protected/resource2 – 200 with valid JWT, 401 otherwise");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");

    axum::serve(listener, app).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_algorithm_accepts_all_supported_variants() {
        let cases = [
            ("HS256", Algorithm::HS256),
            ("HS384", Algorithm::HS384),
            ("HS512", Algorithm::HS512),
            ("ES256", Algorithm::ES256),
            ("ES384", Algorithm::ES384),
            ("RS256", Algorithm::RS256),
            ("RS384", Algorithm::RS384),
            ("RS512", Algorithm::RS512),
            ("PS256", Algorithm::PS256),
            ("PS384", Algorithm::PS384),
            ("PS512", Algorithm::PS512),
            ("EdDSA", Algorithm::EdDSA),
        ];

        for (input, expected) in cases {
            assert_eq!(parse_algorithm(input), Ok(expected), "input: {input}");
        }
    }

    #[test]
    fn parse_algorithm_rejects_unknown_variant() {
        let err = parse_algorithm("none").expect_err("unknown algorithm should fail");
        assert!(err.contains("unsupported algorithm 'none'"), "{err}");
    }
}
