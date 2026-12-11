# Devcontainer

This devcontainer runs the Rust toolchain plus a local
[Rauthy](https://github.com/sebadob/rauthy) OIDC provider in test mode, so the
`examples/` servers can exercise the full OAuth2/OIDC flow without an external
IdP, and a throwaway Redis for the `redis` cache backend tests.

## Stack

| Service  | Port                 | Purpose                                             |
|----------|----------------------|-----------------------------------------------------|
| `app`    | 8080 (host loopback) | The devcontainer itself; the example www-server     |
| `rauthy` | 8443                 | Local OIDC provider, Rauthy 0.38.2 (self-signed TLS) |
| `redis`  | 6379 (internal)      | Redis for integration tests, no persistence         |

The compose stack is defined in `compose.yaml` and started by the devcontainer
CLI on the host Docker daemon.

Port 8080 is published by `compose.yaml` on the host's loopback (`127.0.0.1:8080`), not forwarded by the
editor, so `http://localhost:8080` works in any editor (VS Code, Zed, ...). The example servers must listen on
`0.0.0.0` inside the container (`make -C examples run` does; a server bound to `127.0.0.1` there is not
reachable through a published port). A change to `compose.yaml` only takes effect when the containers are
recreated (VS Code: *Rebuild Container*; Zed: remove the containers, e.g. `docker compose -p
axum-oidc-client_devcontainer -f .devcontainer/compose.yaml down` from the host, which keeps the Rauthy data volumes, and reopen the project). The standalone stacks in `examples/docker/` publish their own `8080` too, so do not run them on the same host while the devcontainer is up. If
host port 8080 is already in use, the container fails to start: free the port or change the left-hand number in
`compose.yaml` and update the redirect URIs (`OAUTH_REDIRECT_URI`, `POST_LOGOUT_REDIRECT_URI` and the client in
`rauthy/bootstrap/clients.json`).

## Redis integration tests

`REDIS_URL=redis://redis:6379/` is set in the `app` container, so the ignored
Redis tests run with:

```bash
cargo test -p oidc-session-redis-cache -- --ignored
```

On a devcontainer created before the `redis` service was added, rebuild it, or
start the service on the running stack from inside the container:

```bash
docker compose -p axum-oidc-client_devcontainer -f .devcontainer/compose.yaml up -d --no-deps redis
export REDIS_URL=redis://redis:6379/
```

## SQL cache integration tests (testcontainers)

The Postgres and MySQL `SqlAuthCache` suites use
[`testcontainers`](https://crates.io/crates/testcontainers). They start
`postgres:16-alpine` and `mysql:8.0` on the host Docker daemon (available
through the devcontainer's Docker-outside-of-Docker feature), so no compose
services or `POSTGRES_URL` / `MYSQL_URL` variables are needed.

The suites are ignored by default because they need Docker:

```bash
# SQLite only (no Docker)
cargo test -p oidc-session-sqlx-cache --features sqlite --test sql_cache

# Postgres and MySQL (Docker required)
cargo test -p oidc-session-sqlx-cache --features postgres,mysql,sqlite --test sql_cache -- --ignored
```

Each suite removes its container with `ContainerAsync::rm()` when it finishes.
If a test panics, the container's `Drop` implementation removes it instead, so
no containers are left behind.

## Start / stop

The stack starts with the devcontainer. To manage it manually from the host, pass the devcontainer's
compose project name with `-p`: it is the checkout folder name plus `_devcontainer` (for a checkout in
`axum-oidc-client/` that is `axum-oidc-client_devcontainer`; `docker compose ls` and
`docker volume ls --filter name=rauthy` show it). Without `-p`, Compose names the project after the
`.devcontainer` folder (`devcontainer`) and acts on a different set of containers and volumes.

```bash
docker compose -p axum-oidc-client_devcontainer -f .devcontainer/compose.yaml up -d
docker compose -p axum-oidc-client_devcontainer -f .devcontainer/compose.yaml down
```

To reset Rauthy's data and TLS certificate:

```bash
docker compose -p axum-oidc-client_devcontainer -f .devcontainer/compose.yaml down -v
```

> **Upgrading from Rauthy 0.37.x (before 0.38.2 in `compose.yaml`).** Rauthy 0.38.0 changed its storage layer
> in a way that is not backwards compatible (and cannot be downgraded). A devcontainer created with the old
> image keeps the old `rauthy-data` volume, which the new image may refuse to read. Reset the volumes with the
> `down -v` command above (with the right `-p` project name) before the first start on the new version, and
> check with `docker volume ls --filter name=rauthy` that `<project>_rauthy-data` and `<project>_rauthy-tls`
> are gone. `down -v` also stops the `app` container, so run it from the host, not from inside the
> devcontainer, then rebuild / reopen the devcontainer.

## Self-signed certificate

Rauthy generates a self-signed certificate for `rauthy.localhost`. The browser
warns on first visit to <https://rauthy.localhost:8443>; accept the certificate
to continue. The example servers use `DANGER_ACCEPT_INVALID_CERTS=true`, so
they do not validate it.

## Running the examples

```bash
cp examples/.env.rauthy.example examples/.env.local
make -C examples run
```

Then open <http://localhost:8080>. Ctrl-C stops both servers and everything they started; from another shell,
`make -C examples stop` does the same.

## Credentials

| Field         | Value                                      |
|---------------|--------------------------------------------|
| Client ID     | `demo`                                     |
| Client secret | see `rauthy/bootstrap/clients.json`        |
| User          | `user@localhost`                           |
| Password      | `user`                                     |

## Bootstrap

Rauthy reads `rauthy/bootstrap/clients.json` and `rauthy/bootstrap/users.json`
on first start. Changes require resetting the `rauthy-data` volume
(`docker compose -p <project> ... down -v`, see [Start / stop](#start--stop)).

## Warning

`LOCAL_TEST=true` and `DANGER_ACCEPT_INVALID_CERTS=true` are for local
development only. Never use this configuration outside the devcontainer.
