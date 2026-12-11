# Plan 50: remove the database maintenance sidecars from the examples

## Goal

Three compose stacks run a cron sidecar for nightly maintenance:

| Stack    | Sidecar               | Job                              |
|----------|-----------------------|----------------------------------|
| postgres | `pg-vacuum-cron`      | `VACUUM ANALYZE oidc_cache`      |
| mysql    | `mysql-optimize-cron` | `OPTIMIZE TABLE` + `ANALYZE TABLE` |
| sqlite   | `sqlite-vacuum-cron`  | `VACUUM` + `PRAGMA optimize`     |

None is needed for a session cache:

- `oidc-session-sqlx-cache` already deletes expired rows itself (cleanup task, every
  `cleanup_interval_sec`, in batches).
- **PostgreSQL:** the table is `UNLOGGED` and the init script already tunes
  autovacuum per table (1 % scale factors, threshold 50, cost delay 2 ms), so
  autovacuum keeps up and refreshes statistics; a nightly `VACUUM ANALYZE` adds
  nothing.
- **MySQL (InnoDB):** purge reuses freed pages; `OPTIMIZE TABLE` only shrinks the
  `.ibd` file by rebuilding the table (with locks). Persistent statistics are
  recalculated automatically (`innodb_stats_auto_recalc`, default on).
- **SQLite:** freed pages are reused; `VACUUM` only shrinks the file and takes an
  exclusive lock. `PRAGMA optimize` is irrelevant for primary-key lookups. The
  sidecar is also the only second writer of `/data` (different uid, world-writable
  `chmod` workaround).

In every case the file/table stays at its peak size, the same trade-off already
accepted and documented for Hiqlite.

Checked and unchanged: `hiqlite` and `l1` stacks (no sidecar). `redis` has no sidecar,
but mounts a `redis_data` volume although persistence is off (`--save ""`,
`--appendonly no`); see step 1.

## Decisions

- **Remove the three sidecars** (compose services, `examples/docker/*-cron/`
  directories, `VACUUM_SCHEDULE` / `OPTIMIZE_SCHEDULE` variables).
- **Keep the manual one-shot targets.** `pg-vacuum` and `mysql-optimize` already
  run inside the database container, so they stay. `sqlite-vacuum` moves from the
  sidecar to `sqlite-tools`.
- **`sqlite-tools` runs as uid 1000** (`apk add` as root, then `su-exec 1000:1000`),
  so a shell or vacuum run before the first `sqlite-up` doesn't create a root-owned
  database that `www-server` (`appuser`, uid 1000) can't write. `appuser` gets
  `--uid 1000` explicitly in the `www-server` Dockerfile.
- **Postgres autovacuum tuning stays** in the init script (unchanged).
- **Redis:** drop the unused `redis_data` volume (persistence is disabled, nothing
  is written). Replaced by a `tmpfs` on `/data`, because the image declares
  `VOLUME /data` and would otherwise get an anonymous volume. `redis-destroy` now
  does the same as `redis-down`.
- **`sqlite-tools` also gives `/data` to uid 1000** (non-recursive `chown`, as root,
  before `su-exec`): found in step 1, a fresh volume first mounted by `sqlite-tools`
  is root-owned and uid 1000 couldn't create the database.
- **`make pg-vacuum` fixed** (found in step 1, broken before this plan): `psql
  --command` ran `VACUUM` and the stats `SELECT` as one transaction ("VACUUM cannot
  run inside a transaction block"); now two `--command` flags.

## Steps

### Step 1: compose, Docker, Makefiles

- `docker-compose.{postgres,mysql,sqlite}.yml`: remove the sidecar service and its
  header/comments; sqlite: `www-server` no longer `depends_on` it; `sqlite-tools`
  entrypoint with `su-exec 1000:1000`.
- `docker-compose.redis.yml`: remove the `redis_data` volume.
- Delete `examples/docker/{pg-vacuum-cron,mysql-optimize-cron,sqlite-vacuum-cron}/`.
- `examples/www-server/Dockerfile`: `useradd --uid 1000`.
- `examples/Makefile`, `examples/www-server/Makefile`: help texts and headers;
  `sqlite-vacuum` through `sqlite-tools`; redis targets if they name the volume.
- `.env.{postgres,mysql,sqlite}.example`: remove the schedule variables.
- Comments that mention the sidecars: `docker/mysql/init/01_oidc_cache.sql`,
  `www-server/src/cache.rs`.

Tests (Docker, `.env.local` + the plan-49 test override):
1. Each of the postgres, mysql, sqlite, redis stacks: `up`, `www-server` healthy,
   `ps` shows no sidecar; `down -v`.
2. `make pg-vacuum`, `make mysql-optimize`, `make sqlite-vacuum` succeed.
3. SQLite, fresh volume, `sqlite-tools` first, then `up`: `/data` and the DB file
   owned by 1000:1000, server healthy; `make sqlite-shell` opens the database.
4. `docker compose config` is valid for every compose file; no remaining references
   (`grep` for the sidecar names and schedule variables).
5. `cargo build -p axum-www-server` for the SQL features (comment-only change).

### Step 2: documentation

- `examples/README.md`: stack descriptions, env tables, make targets,
  troubleshooting; a short "Maintenance" note per SQL backend (the cache deletes
  expired rows; files don't shrink; optional manual `make *-vacuum` / `*-optimize`).
- `examples/ENV_FILES_GUIDE.md` if it lists the schedule variables.
- CHANGELOG 0.8.0 Examples bullet: sidecars removed.
