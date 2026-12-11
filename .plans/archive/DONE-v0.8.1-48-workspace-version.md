# Plan 48: one workspace version for all library crates

## Goal

All six publishable library crates share one version, declared once in the root
`Cargo.toml` and inherited by each crate:

- `axum-oidc-client` (already 0.8.0)
- `oidc-session-core`, `oidc-session-moka-cache`, `oidc-session-redis-cache`,
  `oidc-session-sqlx-cache`, `oidc-session-hiqlite-cache` (0.1.0 → 0.8.0)

## Why

- None of the `oidc-session-*` crates is on crates.io yet (checked 2026-12-11), so
  0.1.0 → 0.8.0 breaks no published version.
- The crates are released together: `axum-oidc-client` re-exports the backends
  through its features. A single version tells users which crates go together.
- Today each release would need 6 package versions plus 10 internal
  `version = "0.1.0", path = ...` requirements edited by hand. Afterwards it is one
  line.

## Decisions

- **Version value: `0.8.0`**, the release version. 0.8.0 is not on crates.io yet
  (latest is 0.7.0), and the work in the Unreleased changelog section ships as part
  of 0.8.0 (confirmed 2026-12-11). Merging the Unreleased section into
  `## [0.8.0]` and setting its date is release-time work, outside this plan.
- **Internal requirements use a caret (`"0.8.0"`), not an exact pin (`"=0.8.0"`).**
  The crates are always published together, so a caret is enough and matches the
  rest of the manifest.
- **The examples are left alone** (`publish = false`, `0.1.0`). Their `/health`
  endpoint reports their own `CARGO_PKG_VERSION`, which has nothing to do with the
  library version.
- **`edition` and `license` are inherited too** (requested 2026-12-11), by all eight
  members, examples included: every manifest had `edition = "2024"` and
  `license = "MIT"`. `repository` (identical in the six libraries) and `readme`
  (relative to each crate) stay per crate.
- **Shared dependencies are inherited too** (requested 2026-12-11). Every dependency
  used by two or more members is in `[workspace.dependencies]` with the version only,
  so a member never gets a feature it didn't ask for. Members keep `features` and
  `optional`. Exception: `reqwest` has `default-features = false` because every member
  turns its defaults off (a member can't turn them back off once the workspace
  enables them). Dependencies used by a single member stay local. `axum-oidc-client`
  joins the internal group for the examples. `tokio` is unified at `1.52` (was `1` in
  the cache crates and `1.41` in the examples; the lockfile already resolves
  higher). The workspace `clap`, `serde` and `tokio` entries lose their features;
  the examples now name them (`derive`, `env`, `full`). A `cargo metadata` diff
  shows identical features, default-features and optional settings before and
  after.
- **Unused features trimmed** (requested 2026-12-11), checked against what the code
  uses. `axum-oidc-client`: `server` enables `tokio` `rt` + `sync` instead of `full`;
  `tokio` and `futures-util` are optional (only with `server`); axum without default
  features or `macros`; `time` without `serde` / `formatting` / `parsing` (the core
  enables them for itself); every optional dependency is referenced with `dep:`, so
  none is a public feature. The workspace `axum` entry turns its default features off
  and the examples ask for `default`. `sqlx` and `redis` lose their default features
  (no macros, migrations, `Any`, JSON; no ACL, streams, geo, scripting, big numbers).
  `jsonwebtoken`'s `use_pem` stays, because `DecodingKey::from_rsa_pem` and similar
  are part of the re-exported API. `www-server`: the `clap_derive` dependency (already
  provided by clap's `derive` feature) is removed. The changelog lists the
  user-visible effects under Breaking > Cargo features.
- **Known trade-off:** in lockstep, a breaking release of `axum-oidc-client` also
  bumps `oidc-session-core` from 0.x to 0.(x+1), even if core did not change. Any
  third-party `AuthCache` built against the old core then stops matching. If outside
  backends become a thing, give `oidc-session-core` its own version again.

## Steps

### Step 1: consolidate and condense the changelog

Requested 2026-12-11: 0.8.0 is still unreleased, so everything goes under one
`## [0.8.0] - Unreleased` heading, and the changelog should be shorter.

- Merge the `## [Unreleased]` section into `## [0.8.0]`, which becomes
  `## [0.8.0] - Unreleased` (the 2026-12-08 date was never a release).
- Condense 0.8.0: one short bullet per change, grouped by area under Fixed; keep every
  breaking change, security fix, new public API item and migration step (SQL
  `ALTER TABLE`s, Redis 6.2, users log in again once). Drop internal-only entries
  (test suites, stale test comments, lint clean-ups, example module layout), and put
  developer tooling in one bullet.
- Put `### Breaking` first in 0.8.0 as an upgrade checklist, followed by Security.
- `oidc-session-*` crates: state they are versioned and released together with
  `axum-oidc-client` (first release 0.8.0). Step 2 makes the manifests match.
- Older sections: light trimming only (the dependency list in 0.6.1, the
  documentation lists in 0.1.1, example-only noise in 0.3.0, the `-- **full**` typo
  in 0.5.0). Content stays the same.

Verification: every public item, breaking change and migration command in the old
0.8.0 + Unreleased text still appears in the new text. Checked with a grep over the
backticked identifiers in the old text.

### Step 2: inherit the version from the workspace

Root `Cargo.toml`:

- Add `[workspace.package]` with `version = "0.8.0"`, `edition = "2024"` and
  `license = "MIT"`.
- Add the `oidc-session-*` crates other members depend on (all but hiqlite) to `[workspace.dependencies]` as
  `{ version = "0.8.0", path = "crates/<name>" }`, with no features. Members add
  `features` / `optional` at the point of use.
- Rewrite the `[workspace.dependencies]` comment. It currently says the library's own
  dependencies are not listed there; after this step, the internal crates are.

Each of the six library `Cargo.toml` files:

- `version = "..."` → `version.workspace = true`; `edition` / `license` →
  `edition.workspace = true` / `license.workspace = true` (also in both examples).
- Each internal dependency → `{ workspace = true }`, keeping `optional = true` and
  `features = [...]` where they are now (`axum-oidc-client`: core, redis, moka,
  sqlx; `oidc-session-sqlx-cache`: core (optional), moka (dev); `redis`, `moka`:
  core; `hiqlite`: core, moka (dev)).
- `oidc-session-core`'s self dev-dependency (`{ path = ".", features = ["axum"] }`)
  stays as it is.

Verification (nothing needs a new unit test: once each crate inherits the version,
the versions can't drift apart, so a test comparing them would never fail):

- `cargo metadata --no-deps --format-version 1` shows all six library crates at
  0.8.0 and both examples at 0.1.0.
- `cargo check --workspace --all-targets`
- `cargo test --workspace`. Container-backed tests stay `--ignored` and are not run.
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo publish --workspace --dry-run`: proves the published manifests resolve the
  internal dependencies at 0.8.0.

### Step 3: documentation check

The changelog wording was done in step 1. Grep the crate READMEs, `DOCUMENTATION.md`
and `QUICK_REFERENCE.md` for `oidc-session-*` version snippets. None were found while
writing this plan; check again.

Verification: `cargo test --workspace --doc`, and
`grep -rn '0\.1\.0' crates/` returns no library-crate hits.
