# axum-oidc-client workspace

OAuth2/OIDC authentication for Axum, with PKCE, automatic token refresh and pluggable
session caches.

| Path | What it is |
|------|------------|
| [`crates/axum-oidc-client`](crates/axum-oidc-client) | The library published on crates.io. Start with its [README](crates/axum-oidc-client/README.md). |
| [`examples/www-server`](examples/www-server) | Web application using `AuthenticationLayer` (login, sessions, logout). |
| [`examples/api-server`](examples/api-server) | API server validating Bearer tokens with `JwtLayer`. |
| [`examples`](examples) | Docker Compose stacks, env files and setup guides for the examples. See its [README](examples/README.md). |

## Working in the workspace

```bash
cargo test                      # the library only (default member)
cargo check --workspace         # the library and both examples
cargo run -p axum-www-server    # run an example from the repository root
```

Library feature combinations must be checked per package, for example
`cargo check -p axum-oidc-client --no-default-features --features redis`. A plain
`--workspace` build merges the features the examples enable and can hide a
combination that does not compile on its own.

Licensed under the MIT license, see [LICENSE](LICENSE).
