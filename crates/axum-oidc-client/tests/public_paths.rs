//! Pins the public paths, types and signatures of `axum-oidc-client` that users
//! depend on.
//!
//! The library's session types and cache backends may move between workspace
//! crates; they must stay reachable under exactly these paths, with these
//! signatures. This file only imports, constructs and type-checks: a path or
//! signature that changes makes it stop compiling, and a changed behaviour
//! that users rely on makes a test fail. Each section is compiled only with
//! the feature that exposes it.

// ── errors (always present) ──────────────────────────────────────────────────

mod errors_always {
    use axum_oidc_client::errors::Error;

    /// The variants available without the `server` feature (the `wasm` build).
    /// Constructing them, not matching exhaustively, so that the `wasm` enum may
    /// grow without breaking this pin.
    #[test]
    fn the_basic_variants_exist() {
        let _ = [
            Error::MissingCodeVerifier,
            Error::MissingPatameter("p".into()),
            Error::NotValidUri("u".into()),
            Error::Request("r".into()),
            Error::InvalidCodeResponse("c".into()),
            Error::InvalidTokenResponse("t".into()),
            Error::InvalidResponse("i".into()),
            Error::CacheError("c".into()),
            Error::TokenRefreshFailed("t".into()),
        ];
    }

    #[test]
    fn error_is_displayable_and_debuggable() {
        let e = Error::CacheError("boom".into());
        assert!(!format!("{e}").is_empty());
        assert!(format!("{e:?}").contains("CacheError"));
    }
}

// ── errors (server) ──────────────────────────────────────────────────────────

#[cfg(feature = "server")]
mod errors_server {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum_oidc_client::errors::Error;

    /// Exhaustive on purpose: adding or removing a variant must be a decision.
    #[allow(dead_code)]
    fn every_variant(e: Error) {
        match e {
            Error::MissingCodeVerifier
            | Error::AuthCacheNotConfigured
            | Error::OAuthConfigNotConfigured
            | Error::HttpClientNotConfigured
            | Error::SessionNotFound
            | Error::SessionExpired
            | Error::InvalidState
            | Error::MissingIdToken => {}
            Error::MissingPatameter(_)
            | Error::NotValidUri(_)
            | Error::Request(_)
            | Error::InvalidCodeResponse(_)
            | Error::InvalidTokenResponse(_)
            | Error::InvalidResponse(_)
            | Error::CacheError(_)
            | Error::TokenRefreshFailed(_)
            | Error::BadRequest(_)
            | Error::Unauthorized(_)
            | Error::Forbidden(_)
            | Error::NotFound(_)
            | Error::TooManyRequests(_)
            | Error::InternalServerError(_)
            | Error::BadGateway(_)
            | Error::ServiceUnavailable(_)
            | Error::CacheAccessError(_)
            | Error::SessionUpdateFailed(_)
            | Error::TokenRefreshFailedAuth(_)
            | Error::InvalidConfiguration(_)
            | Error::AuthorizationFailed(_)
            | Error::InvalidIdToken(_) => {}
            Error::UnknownStatusCode(_, _) => {}
        }
    }

    /// A status code and the check that the matching `Error` variant was produced.
    type StatusCase = (StatusCode, fn(&Error) -> bool);

    fn assert_std_error<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn error_implements_std_error() {
        assert_std_error::<Error>();
    }

    #[test]
    fn from_status_code_maps_the_documented_statuses() {
        let cases: [StatusCase; 8] = [
            (StatusCode::BAD_REQUEST, |e| {
                matches!(e, Error::BadRequest(_))
            }),
            (StatusCode::UNAUTHORIZED, |e| {
                matches!(e, Error::Unauthorized(_))
            }),
            (StatusCode::FORBIDDEN, |e| matches!(e, Error::Forbidden(_))),
            (StatusCode::NOT_FOUND, |e| matches!(e, Error::NotFound(_))),
            (StatusCode::TOO_MANY_REQUESTS, |e| {
                matches!(e, Error::TooManyRequests(_))
            }),
            (StatusCode::INTERNAL_SERVER_ERROR, |e| {
                matches!(e, Error::InternalServerError(_))
            }),
            (StatusCode::BAD_GATEWAY, |e| {
                matches!(e, Error::BadGateway(_))
            }),
            (StatusCode::SERVICE_UNAVAILABLE, |e| {
                matches!(e, Error::ServiceUnavailable(_))
            }),
        ];
        for (status, is_expected) in cases {
            let e = Error::from_status_code(status, "body".into());
            assert!(is_expected(&e), "{status}: {e:?}");
        }
        match Error::from_status_code(StatusCode::IM_A_TEAPOT, "body".into()) {
            Error::UnknownStatusCode(418, body) => assert_eq!(body, "body"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn error_is_an_axum_response_with_a_status() {
        let status = |e: Error| e.into_response().status();
        assert_eq!(status(Error::MissingCodeVerifier), StatusCode::BAD_REQUEST);
        assert_eq!(
            status(Error::BadRequest("x".into())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(Error::InvalidConfiguration("x".into())),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}

// ── session and cache trait (authentication) ─────────────────────────────────

#[cfg(feature = "authentication")]
mod session_and_cache {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use axum_oidc_client::auth_cache::AuthCache;
    use axum_oidc_client::auth_session::AuthSession;
    use axum_oidc_client::errors::Error;
    use futures_util::future::BoxFuture;

    // The same items under the other documented paths.
    #[allow(unused_imports)]
    use axum_oidc_client::auth::{cache as _cache_alias, session as _session_alias};
    #[allow(unused_imports)]
    use axum_oidc_client::authentication::{cache as _c, session as _s};

    fn session() -> AuthSession {
        AuthSession {
            id_token: Some("id-token-value".into()),
            access_token: "access-token-value".into(),
            token_type: "Bearer".into(),
            refresh_token: Some("refresh-token-value".into()),
            scope: Some("openid".into()),
            expires: None,
        }
    }

    #[test]
    fn auth_session_is_clone_eq_and_serde() {
        let s = session();
        assert!(s == s.clone());
        let json = serde_json::to_string(&s).expect("serialize");
        let back: AuthSession = serde_json::from_str(&json).expect("deserialize");
        assert!(back == s);
    }

    /// Sessions cached by earlier versions must stay loadable: `id_token` may be
    /// a plain string or absent (plain OAuth2 providers issue none), and
    /// `refresh_token` / `scope` may be absent. `expires` is always written
    /// (as `null` when unknown).
    #[test]
    fn auth_session_loads_older_cached_shapes() {
        let plain: AuthSession = serde_json::from_str(
            r#"{"id_token":"abc","access_token":"a","token_type":"Bearer","expires":null}"#,
        )
        .expect("id_token as a plain string");
        assert_eq!(plain.id_token.as_deref(), Some("abc"));
        assert!(plain.refresh_token.is_none() && plain.scope.is_none() && plain.expires.is_none());

        let without_id_token: AuthSession =
            serde_json::from_str(r#"{"access_token":"a","token_type":"Bearer","expires":null}"#)
                .expect("no id_token");
        assert!(without_id_token.id_token.is_none());
    }

    #[test]
    fn auth_session_debug_does_not_leak_tokens() {
        let dbg = format!("{:?}", session());
        for secret in [
            "id-token-value",
            "access-token-value",
            "refresh-token-value",
        ] {
            assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
        }
    }

    /// A custom backend, exactly as the docs describe: the seven required
    /// methods of `AuthCache`. A change to a required signature stops this
    /// compiling.
    #[derive(Default)]
    struct MemoryCache {
        verifiers: Mutex<HashMap<String, String>>,
        sessions: Mutex<HashMap<String, AuthSession>>,
    }

    impl AuthCache for MemoryCache {
        fn get_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
            let v = self.verifiers.lock().unwrap().get(state).cloned();
            Box::pin(async move { Ok(v) })
        }
        fn set_code_verifier(
            &self,
            state: &str,
            verifier: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.verifiers
                .lock()
                .unwrap()
                .insert(state.into(), verifier.into());
            Box::pin(async { Ok(()) })
        }
        fn invalidate_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.verifiers.lock().unwrap().remove(state);
            Box::pin(async { Ok(()) })
        }
        fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            let s = self.sessions.lock().unwrap().get(id).cloned();
            Box::pin(async move { Ok(s) })
        }
        fn set_auth_session(&self, id: &str, s: AuthSession) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions.lock().unwrap().insert(id.into(), s);
            Box::pin(async { Ok(()) })
        }
        fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions.lock().unwrap().remove(id);
            Box::pin(async { Ok(()) })
        }
        fn extend_auth_session(&self, id: &str, _ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
            let found = self.sessions.lock().unwrap().contains_key(id);
            Box::pin(async move { Ok(found) })
        }
    }

    #[tokio::test]
    async fn a_custom_backend_works_through_the_trait_and_its_defaults() {
        let cache = MemoryCache::default();

        cache.set_code_verifier("state", "verifier").await.unwrap();
        // Provided method: take-and-delete (non-atomic default, needs `Self: Sync`).
        assert_eq!(
            cache.take_code_verifier("state").await.unwrap().as_deref(),
            Some("verifier")
        );
        assert_eq!(cache.take_code_verifier("state").await.unwrap(), None);

        cache.set_auth_session("sid", session()).await.unwrap();
        // Provided methods: reload and update.
        assert!(cache.reload_auth_session("sid").await.unwrap().is_some());
        let mut updated = session();
        updated.access_token = "new".into();
        cache.update_auth_session("sid", updated).await.unwrap();
        assert_eq!(
            cache
                .get_auth_session("sid")
                .await
                .unwrap()
                .unwrap()
                .access_token,
            "new"
        );
        assert!(cache.extend_auth_session("sid", 60).await.unwrap());
        cache.invalidate_auth_session("sid").await.unwrap();
        assert!(cache.get_auth_session("sid").await.unwrap().is_none());
    }

    /// The trait is used as `Arc<dyn AuthCache + Send + Sync>` throughout.
    #[test]
    fn the_trait_is_object_safe_behind_arc() {
        let _: std::sync::Arc<dyn AuthCache + Send + Sync> =
            std::sync::Arc::new(MemoryCache::default());
    }
}

// ── Moka two-tier cache ──────────────────────────────────────────────────────

#[cfg(feature = "moka-cache")]
mod moka_paths {
    use std::sync::Arc;

    use axum_oidc_client::auth_cache::AuthCache;
    use axum_oidc_client::cache::TwoTierAuthCache;
    use axum_oidc_client::cache::config::{MAX_L1_TTL_SECONDS, TwoTierCacheConfig};
    use axum_oidc_client::errors::Error;

    // The same items under the other documented paths.
    #[allow(unused_imports)]
    use axum_oidc_client::authentication::moka::{
        TwoTierAuthCache as _T, config::TwoTierCacheConfig as _C, two_tier::CODE_VERIFIER_TTL,
    };

    #[test]
    fn the_config_fields_and_default_are_public() {
        let d = TwoTierCacheConfig::default();
        let _literal = TwoTierCacheConfig {
            l1_max_capacity: d.l1_max_capacity,
            l1_ttl_sec: d.l1_ttl_sec,
            l1_time_to_idle_sec: d.l1_time_to_idle_sec,
            enable_l1: d.enable_l1,
        };
        assert!(d.l1_ttl_sec <= MAX_L1_TTL_SECONDS);
        assert_eq!(CODE_VERIFIER_TTL.as_secs(), 60);
    }

    #[test]
    fn l1_only_cache_builds_and_exposes_its_config() {
        let cache = TwoTierAuthCache::new(None, TwoTierCacheConfig::default()).expect("L1 only");
        let _: &TwoTierCacheConfig = cache.config();
        let _: Arc<dyn AuthCache + Send + Sync> = Arc::new(cache);
    }

    #[test]
    fn no_tier_at_all_is_a_cache_error() {
        let config = TwoTierCacheConfig {
            enable_l1: false,
            ..TwoTierCacheConfig::default()
        };
        assert!(matches!(
            TwoTierAuthCache::new(None, config),
            Err(Error::CacheError(_))
        ));
    }

    #[test]
    fn a_zero_capacity_is_an_invalid_configuration() {
        let config = TwoTierCacheConfig {
            l1_max_capacity: 0,
            ..TwoTierCacheConfig::default()
        };
        assert!(matches!(
            TwoTierAuthCache::new(None, config),
            Err(Error::InvalidConfiguration(_))
        ));
    }
}

// ── Redis ────────────────────────────────────────────────────────────────────

#[cfg(any(
    feature = "redis",
    feature = "redis-rustls",
    feature = "redis-native-tls"
))]
mod redis_paths {
    use axum_oidc_client::auth_cache::AuthCache as AuthCacheTrait;
    use axum_oidc_client::errors::Error;
    use axum_oidc_client::redis::AuthCache as RedisCache;

    #[allow(unused_imports)]
    use axum_oidc_client::authentication::redis::AuthCache as _R;

    /// Construction does not connect.
    #[test]
    fn new_takes_a_uri_and_a_ttl_and_does_not_connect() {
        let cache: Result<RedisCache, Error> = RedisCache::new("redis://127.0.0.1:1/", 60);
        let cache = cache.expect("valid URI");
        let _: &dyn AuthCacheTrait = &cache;
    }

    #[test]
    fn a_zero_ttl_is_rejected() {
        assert!(matches!(
            RedisCache::new("redis://127.0.0.1/", 0),
            Err(Error::InvalidConfiguration(_))
        ));
    }
}

// ── SQL ──────────────────────────────────────────────────────────────────────

#[cfg(any(
    feature = "sql-cache-postgres",
    feature = "sql-cache-mysql",
    feature = "sql-cache-sqlite",
))]
mod sql_paths {
    use axum_oidc_client::auth_cache::AuthCache;
    use axum_oidc_client::errors::Error;
    use axum_oidc_client::sql_cache::{PostgresAutovacuum, SqlAuthCache, SqlCacheConfig};

    #[allow(unused_imports)]
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache as _A, SqlCacheConfig as _C};

    /// `SqlCacheConfig` is `#[non_exhaustive]`: it cannot be built with a struct
    /// expression, but every field stays public to read and assign.
    #[test]
    fn the_config_fields_are_public() {
        let mut config = SqlCacheConfig::default();
        config.connection_string = "sqlite://:memory:".to_string();
        config.max_connections = 3;
        config.min_connections = 1;
        config.cleanup_interval_sec = 10;
        config.table_name = "t".to_string();
        config.acquire_timeout_sec = 5;
        config.code_verifier_ttl_sec = 30;
        config.session_ttl_sec = 60;
        config.postgres_autovacuum = Some(PostgresAutovacuum::aggressive());

        assert_eq!(config.connection_string, "sqlite://:memory:");
        assert_eq!(config.max_connections, 3);
        assert_eq!(config.min_connections, 1);
        assert_eq!(config.cleanup_interval_sec, 10);
        assert_eq!(config.table_name, "t");
        assert_eq!(config.acquire_timeout_sec, 5);
        assert_eq!(config.code_verifier_ttl_sec, 30);
        assert_eq!(config.session_ttl_sec, 60);
        assert_eq!(
            config.postgres_autovacuum,
            Some(PostgresAutovacuum::aggressive())
        );
    }

    #[test]
    fn the_autovacuum_type_is_public_and_optional() {
        assert_eq!(SqlCacheConfig::default().postgres_autovacuum, None);

        let mut autovacuum = PostgresAutovacuum::default();
        autovacuum.vacuum_scale_factor = Some(0.02);
        autovacuum.vacuum_threshold = Some(100);
        autovacuum.analyze_scale_factor = Some(0.02);
        autovacuum.analyze_threshold = Some(100);
        autovacuum.vacuum_cost_delay_ms = Some(1.0);
        assert!(autovacuum.validate().is_ok());
        assert!(autovacuum.alter_table_sql("oidc_cache").is_some());

        #[allow(unused_imports)]
        use axum_oidc_client::authentication::sql_cache::PostgresAutovacuum as _P;
    }

    #[tokio::test]
    async fn an_empty_connection_string_is_an_error() {
        let mut config = SqlCacheConfig::default();
        config.connection_string = String::new();
        assert!(SqlAuthCache::new(config).await.is_err());
    }

    /// Compile-only: the public method set and that it is an `AuthCache`.
    #[allow(dead_code)]
    async fn surface(config: SqlCacheConfig) -> Result<(), Error> {
        let cache = SqlAuthCache::new(config).await?;
        cache.init_schema().await?;
        let _: &SqlCacheConfig = cache.config();
        let _: &dyn AuthCache = &cache;
        cache.shutdown().await;
        Ok(())
    }
}
