# Plan 47 — Optional PostgreSQL autovacuum storage parameters for `SqlAuthCache`

Status: DONE (steps 1-3 complete). Branch: `feature/v0.8.0`. Crate: `oidc-session-sqlx-cache`.

## Goal

Let an application opt in to per-table autovacuum tuning on the PostgreSQL cache table, applied by
`SqlAuthCache::init_schema`. Today `init_schema` creates the `UNLOGGED` table with default storage
parameters and the crate docs only tell users to run `ALTER TABLE ... SET (...)` by hand. The cache
table is high-churn (inserts, `take_code_verifier`, `extend_auth_session`, batched expiry deletes),
and the default trigger (20 % of rows + 50) can leave dead tuples around.

**Optional:** the default is "not configured", which keeps today's behaviour exactly (no `ALTER
TABLE` is issued). Only PostgreSQL is affected; the setting is ignored on MySQL and SQLite.

## Design

New public type in `oidc-session-sqlx-cache`, re-exported by `axum-oidc-client`'s `sql_cache`
module (check how the re-export is done; add it to `tests/public_paths.rs`):

```rust
/// Per-table autovacuum storage parameters (PostgreSQL only). `None` leaves the
/// server default for that parameter untouched.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PostgresAutovacuum {
    pub vacuum_scale_factor: Option<f64>,   // 0.0..=100.0
    pub vacuum_threshold: Option<u32>,
    pub analyze_scale_factor: Option<f64>,  // 0.0..=100.0
    pub analyze_threshold: Option<u32>,
    pub vacuum_cost_delay: Option<f64>,     // ms, 0.0..=100.0
}
```

- `PostgresAutovacuum::aggressive()` constructor returning the values the project already
  documents and ships in `docker/postgres/init/01_oidc_cache.sql` (scale factors `0.01`,
  thresholds `50`, cost delay `2`), so users can opt in with one line.
- New field `SqlCacheConfig::postgres_autovacuum: Option<PostgresAutovacuum>`, default `None`.
  Added to `Debug` for `SqlCacheConfig`.
- Typed struct instead of a free-form `Vec<(String, String)>`: the values are interpolated into
  DDL (no bind parameters in `ALTER TABLE`), so numbers only, validated, no string injection
  surface (same reasoning as `validate_table_name`).
- Applied in the Postgres branch of `init_schema`, after table + index creation, as
  `ALTER TABLE {table} SET (autovacuum_... = ..., ...)` — idempotent, works on existing tables
  (`CREATE TABLE IF NOT EXISTS ... WITH (...)` would not). A `Some` with all fields `None` issues
  nothing. Only the parameters that are `Some` are set; resetting to defaults is not in scope.
- Validation in `SqlAuthCache::new` (like the TTL checks): non-finite or out-of-range values →
  `Error::InvalidConfiguration`, even on non-Postgres pools (config is rejected consistently).
  Ranges follow the PostgreSQL documentation (to be re-checked in step 1, per
  `documentation-first`): scale factors `0..=100`, thresholds `0..=2147483647`, cost delay
  `0..=100`.

**`#[non_exhaustive]` on `SqlCacheConfig`** (decided): future optional fields can then be added
without a breaking change. It is a one-time breaking change now (crate is unreleased, 0.1.0).
Consequence: outside `oidc-session-sqlx-cache`, a `non_exhaustive` struct cannot be built with a
struct expression at all — **including** `SqlCacheConfig { x: 1, ..Default::default() }`. External
code must do:

```rust
let mut config = SqlCacheConfig::default();
config.connection_string = "postgresql://...".to_string();
config.max_connections = 10;
```

This also affects everything that compiles as an external crate: doc-tests (crate docs, field
docs), the crate's own `tests/` directory (`sql_cache.rs`, `suite.rs`, `support.rs`), the
`axum-oidc-client` tests (`public_paths.rs`, `release_scenarios.rs`), `examples/www-server`, and
the code samples in `README.md` / `DOCUMENTATION.md` / `QUICK_REFERENCE.md`. All are migrated in
step 2. Unit tests inside `src/` are unaffected. Not adding builder methods (`with_*`) in this
plan; field assignment on `Default` is enough and can be revisited separately.

`PostgresAutovacuum` gets `#[non_exhaustive]` too, for the same reason; it is built with
`PostgresAutovacuum::aggressive()` or `default()` plus field assignment.

## Steps

Each step ships its own tests and stops for approval; commit after approval.

### Step 1 — Verify syntax, add the type and SQL builder

- Read the PostgreSQL docs for the storage parameters (names, types, ranges, `ALTER TABLE ... SET`
  syntax; `autovacuum_vacuum_cost_delay` accepts fractional ms since PG 12) and the pinned sqlx
  Postgres feature; confirm against the project's Postgres image (`docker/` compose, PG 18).
- Add `PostgresAutovacuum`, `aggressive()`, `validate()`, and a pure
  `fn postgres_autovacuum_sql(table: &str, a: &PostgresAutovacuum) -> Option<String>` (compiled
  with the `postgres` feature; the type and field are always compiled so the config is the same
  on every feature set).
- Tests (unit, no Docker): SQL text for full / partial / empty config, number formatting (no
  `NaN` / exponent notation), `aggressive()` matches the documented values, validation accepts
  boundary values and rejects negative, `NaN`, infinite, and over-range values.

### Step 2 — Wire into `SqlCacheConfig` and `init_schema`

- Add the `postgres_autovacuum` field (default `None`), `Debug` output, validation in `new`,
  and the `ALTER TABLE` execution in the Postgres branch of `init_schema` (errors map to
  `Error::CacheError`).
- Mark `SqlCacheConfig` and `PostgresAutovacuum` `#[non_exhaustive]` and migrate every external
  construction site to `Default::default()` + field assignment (list above; find them with
  `grep -rn "SqlCacheConfig {"`). `public_paths.rs::the_config_fields_are_public` can no longer use
  a literal: it asserts field reads/writes instead, and a test pins that the config is
  `non_exhaustive` (cannot regress silently).
- Tests: `config_clone_preserves_values` and `default_config_has_expected_values` cover the new
  field; `new` rejects an invalid config; SQLite `init_schema` ignores the setting and succeeds;
  extend the Postgres suite (`#[ignore]`, Docker) to run `init_schema` with
  `PostgresAutovacuum::aggressive()` on a fresh and on a pre-existing table, and assert
  `pg_class.reloptions` for the table; also a schema-qualified table, and that `None` leaves
  `reloptions` empty.

### Step 3 — Docs, changelog, example

- Crate docs in `lib.rs` ("PostgreSQL: VACUUM after bulk deletes": point to the field instead of
  the manual `ALTER TABLE`, keep the manual option for apps that do not use it) and the field doc
  comment (Postgres only, optional, idempotent, needs table ownership).
- `crates/oidc-session-sqlx-cache/README.md`, `crates/axum-oidc-client/DOCUMENTATION.md`
  (`SqlCacheConfig` block and samples), `QUICK_REFERENCE.md`, the root/crate `README.md` samples, `examples/README.md`
  (mention the field next to the Docker init script).
- `crates/axum-oidc-client/CHANGELOG.md` under `[Unreleased]` → Added, plus a Changed entry:
  `SqlCacheConfig` is `#[non_exhaustive]`, with the migration snippet.
- Examples (`examples/www-server/src/cache.rs`): optionally enable it for the Postgres branches.
- Verify: `cargo test -p oidc-session-sqlx-cache --features sqlite`,
  `--features postgres,mysql,sqlite -- --ignored` (Docker), `cargo test -p axum-oidc-client` with
  the SQL features, `cargo clippy --workspace --all-features`, `cargo doc` (no broken links).

## Out of scope

- Resetting parameters (`ALTER TABLE ... RESET`) when the config goes back to `None`.
- Scheduled `VACUUM` (stays a deployment concern: cron / `pg_cron`, documented already).
- Equivalent tuning for MySQL (InnoDB purge) or SQLite (`auto_vacuum`).
- Other storage parameters (`fillfactor`, `toast_tuple_target`, ...).
