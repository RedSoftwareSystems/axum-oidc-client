# Examples — Docker Compose Makefile
#
# Manages the Docker Compose stacks for the axum-oidc-client examples.
# All cargo / development targets live in the sub-Makefiles:
#   www-server/Makefile   → make -C www-server help
#   api-server/Makefile   → make -C api-server help
#
# Env file — shared between www-server and api-server:
#   examples/.env.local   default (created by 'make setup' in either sub-dir)
#   Override: DOTENV_FILE=<path> make <target>
#
# Usage:
#   make                   → this help
#   make run               → run api-server + www-server locally
#   make dev               → watch-run api-server + www-server locally
#   make stop              → stop what run / dev started (any shell)
#
# `run` / `dev` need bash >= 4.3 (`wait -n`): on macOS install a newer bash (`brew install bash`)
# and pass it, e.g. `make SHELL=/opt/homebrew/bin/bash run`.
#   make l1-up             → start L1-only stack (no external backend)
#   make pg-up             → start PostgreSQL stack
#   make redis-up          → start Redis stack
#   make mysql-up          → start MySQL stack
#   make sqlite-up         → start SQLite stack
#   make hiqlite-up        → start Hiqlite stack (embedded node, no database container)
#
# Run locally with another cache:  FEATURES=cache-l1-hiqlite make run

# ── Variables ──────────────────────────────────────────────────────────────────

SHELL := /bin/bash

# Resolve the directory of THIS Makefile so forwarded paths work regardless of cwd.
THIS_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Shared env file — lives in examples/, passed to every docker compose call.
ENV_FILE ?= $(or $(DOTENV_FILE),.env.local)
ENV_FILE_ABS = $(if $(filter /%,$(ENV_FILE)),$(ENV_FILE),$(THIS_DIR)$(ENV_FILE))

# Host-side port exposed by www-server (override: WWW_PORT=9090 make l1-up)
WWW_PORT ?= 8080

# Local development bind settings for parent run/dev targets.
HOST ?= 0.0.0.0
API_PORT ?= 8181

# Optional audience overrides for parent run/dev targets.
# Undefined by default so DOTENV_FILE values can be loaded by the sub-servers.
WWW_AUDIENCE_ARG = $(if $(strip $(WWW_OAUTH_AUDIENCE)),WWW_OAUTH_AUDIENCE=$(WWW_OAUTH_AUDIENCE))
API_AUDIENCE_ARG = $(if $(strip $(API_OAUTH_AUDIENCE)),API_OAUTH_AUDIENCE=$(API_OAUTH_AUDIENCE))

# Cargo feature set forwarded to www-server run/dev targets.
FEATURES ?= cache-l1

# Sub-project paths
WWW_SERVER_DIR      = www-server
API_SERVER_DIR      = api-server

# Process-group ids of the servers started by run / dev (read by `make stop`).
PIDFILE             = $(THIS_DIR).run.pids

# Docker Compose file paths
DOCKER_DIR          = docker
COMPOSE_L1          = $(DOCKER_DIR)/docker-compose.l1.yml
COMPOSE_REDIS       = $(DOCKER_DIR)/docker-compose.redis.yml
COMPOSE_POSTGRES    = $(DOCKER_DIR)/docker-compose.postgres.yml
COMPOSE_MYSQL       = $(DOCKER_DIR)/docker-compose.mysql.yml
COMPOSE_SQLITE      = $(DOCKER_DIR)/docker-compose.sqlite.yml
COMPOSE_HIQLITE     = $(DOCKER_DIR)/docker-compose.hiqlite.yml

# Internal helper: run docker compose with the shared env file when it exists.
define dc
	$(if $(wildcard $(ENV_FILE)), \
		docker compose --env-file "$(ENV_FILE)" -f $(1), \
		docker compose -f $(1))
endef

# ── Colours ────────────────────────────────────────────────────────────────────

RED    = \033[0;31m
GREEN  = \033[0;32m
YELLOW = \033[1;33m
BLUE   = \033[0;34m
NC     = \033[0m

# ── Default target ─────────────────────────────────────────────────────────────

.DEFAULT_GOAL := help

# ── local development ─────────────────────────────────────────────────────────

# Shell helpers shared by run / dev / stop (one logical line, expanded into recipes).
#   is_ours PID    : PID is the leader of one of our `make -C <server> ...` process groups
#   stop_groups PG...: TERM every given process group (make -> cargo -> server) at once, then
#                      KILL the ones still alive after ~5 s. Returns 0 if any group was signalled.
define PGROUP_FUNCS
is_ours() { ps -o args= -p "$$1" 2>/dev/null | grep -Eq "(^|/)make .*-C ($(API_SERVER_DIR)|$(WWW_SERVER_DIR))( |$$)"; }; \
stop_groups() { _sent=1; for _g in "$$@"; do kill -TERM -- -$$_g 2>/dev/null && _sent=0; done; \
	for _ in 1 2 3 4 5 6 7 8 9 10; do _alive=; \
		for _g in "$$@"; do kill -0 -- -$$_g 2>/dev/null && _alive=1; done; \
		[ -z "$$_alive" ] && return $$_sent; sleep 0.5; done; \
	for _g in "$$@"; do kill -KILL -- -$$_g 2>/dev/null || true; done; return $$_sent; };
endef

# Start api-server + www-server (`run` or `dev` sub-target in $(1)), each in its own
# process group, and tear both groups down on Ctrl-C, SIGTERM, when either server
# exits, and on normal exit, so no cargo / server process outlives this recipe.
define RUN_BOTH
set -m; \
$(PGROUP_FUNCS) \
$(MAKE) -C $(API_SERVER_DIR) $(1) \
	HOST=$(HOST) \
	PORT=$(API_PORT) \
	$(API_AUDIENCE_ARG) \
	DOTENV_FILE="$(ENV_FILE_ABS)" </dev/null & \
	api_pid=$$!; \
$(MAKE) -C $(WWW_SERVER_DIR) $(1) \
	HOST=$(HOST) \
	PORT=$(WWW_PORT) \
	FEATURES=$(FEATURES) \
	API_SERVER="http://$(HOST):$(API_PORT)" \
	$(WWW_AUDIENCE_ARG) \
	DOTENV_FILE="$(ENV_FILE_ABS)" </dev/null & \
	www_pid=$$!; \
echo "$$api_pid $$www_pid" > "$(PIDFILE)"; \
cleanup() { trap '' INT TERM; trap - EXIT; stop_groups $$api_pid $$www_pid; rm -f "$(PIDFILE)"; }; \
trap 'cleanup; exit 0' INT TERM; \
trap cleanup EXIT; \
wait -n $$api_pid $$www_pid; status=$$?; \
cleanup; \
if [ $$status -eq 130 ] || [ $$status -eq 143 ]; then exit 0; fi; \
exit $$status
endef

.PHONY: run
run:
	@echo -e "$(GREEN)Starting api-server + www-server…$(NC)"
	@echo -e "$(BLUE)  api-server : http://$(HOST):$(API_PORT)$(NC)"
	@echo -e "$(BLUE)  www-server : http://$(HOST):$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Press Ctrl-C to stop both (or run 'make stop' from another shell)$(NC)"
	@$(call RUN_BOTH,run)

.PHONY: dev
dev:
	@echo -e "$(GREEN)Starting api-server + www-server with hot-reload…$(NC)"
	@echo -e "$(BLUE)  api-server : http://$(HOST):$(API_PORT)$(NC)"
	@echo -e "$(BLUE)  www-server : http://$(HOST):$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Press Ctrl-C to stop both (or run 'make stop' from another shell)$(NC)"
	@$(call RUN_BOTH,dev)

# Stop what `make run` / `make dev` started, even from another shell. First the process
# groups recorded in $(PIDFILE) (only if they are still ours), then any leftover
# example server binary (orphans of a `make` that was killed with SIGKILL).
.PHONY: stop
stop:
	@$(PGROUP_FUNCS) \
	stopped=0; \
	if [ -f "$(PIDFILE)" ]; then \
		for pg in $$(cat "$(PIDFILE)"); do \
			if is_ours $$pg; then echo "stopping process group $$pg"; stop_groups $$pg && stopped=1; fi; \
		done; \
		rm -f "$(PIDFILE)"; \
	fi; \
	for name in axum-api-server axum-www-server; do \
		for pid in $$(pgrep -x $$name 2>/dev/null); do \
			echo "stopping leftover $$name (pid $$pid)"; \
			if kill -TERM $$pid 2>/dev/null; then stopped=1; else echo "  cannot signal pid $$pid (owned by another user?)"; continue; fi; \
			for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 $$pid 2>/dev/null || break; sleep 0.5; done; \
			kill -KILL $$pid 2>/dev/null || true; \
		done; \
	done; \
	if [ $$stopped -eq 1 ]; then echo -e "$(GREEN)Stopped.$(NC)"; else echo "nothing running"; fi

# ── help ───────────────────────────────────────────────────────────────────────

.PHONY: help
help:
	@echo -e "$(GREEN)Examples — Docker Compose targets$(NC)"
	@echo -e "$(YELLOW)Local development:$(NC)"
	@echo "  make run           - Run api-server + www-server locally"
	@echo "  make dev           - Watch-run api-server + www-server locally"
	@echo "  make stop          - Stop what run / dev started (works from any shell)"
	@echo ""
	@echo -e "$(BLUE)For other cargo targets (build, test, …) use the sub-Makefiles:$(NC)"
	@echo "  make -C www-server help"
	@echo "  make -C api-server help"
	@echo ""
	@echo -e "$(YELLOW)L1 — Moka in-process (no external backend):$(NC)"
	@echo "  make l1-up           - Build and start api-server + www-server"
	@echo "  make l1-down         - Stop containers"
	@echo "  make l1-logs         - Follow logs"
	@echo "  make l1-ps           - Show service status"
	@echo ""
	@echo -e "$(YELLOW)Redis:$(NC)"
	@echo "  make redis-up        - Build and start Redis + api-server + www-server"
	@echo "  make redis-down      - Stop containers (no data kept: persistence is off)"
	@echo "  make redis-destroy   - Same as redis-down (the stack has no volume)"
	@echo "  make redis-logs      - Follow logs"
	@echo "  make redis-ps        - Show service status"
	@echo "  make redis-shell     - Open redis-cli shell"
	@echo ""
	@echo -e "$(YELLOW)PostgreSQL:$(NC)"
	@echo "  make pg-up           - Build and start PostgreSQL + api-server + www-server"
	@echo "  make pg-down         - Stop containers (data volume preserved)"
	@echo "  make pg-destroy      - Stop containers AND delete pg_data volume"
	@echo "  make pg-logs         - Follow logs"
	@echo "  make pg-ps           - Show service status"
	@echo "  make pg-vacuum       - Run VACUUM ANALYZE manually (one-shot)"
	@echo "  make pg-psql         - Open psql shell"
	@echo ""
	@echo -e "$(YELLOW)MySQL:$(NC)"
	@echo "  make mysql-up        - Build and start MySQL + api-server + www-server"
	@echo "  make mysql-down      - Stop containers (data volume preserved)"
	@echo "  make mysql-destroy   - Stop containers AND delete mysql_data volume"
	@echo "  make mysql-logs      - Follow logs"
	@echo "  make mysql-ps        - Show service status"
	@echo "  make mysql-optimize  - Run OPTIMIZE + ANALYZE manually (one-shot)"
	@echo "  make mysql-shell     - Open mysql shell"
	@echo ""
	@echo -e "$(YELLOW)SQLite:$(NC)"
	@echo "  make sqlite-up       - Build and start SQLite + api-server + www-server"
	@echo "  make sqlite-down     - Stop containers (data volume preserved)"
	@echo "  make sqlite-destroy  - Stop containers AND delete sqlite_data volume"
	@echo "  make sqlite-logs     - Follow logs"
	@echo "  make sqlite-ps       - Show service status"
	@echo "  make sqlite-vacuum   - Run VACUUM + PRAGMA optimize manually (one-shot)"
	@echo "  make sqlite-shell    - Open sqlite3 shell"
	@echo ""
	@echo -e "$(YELLOW)Hiqlite — embedded node in www-server (no database container):$(NC)"
	@echo "  make hiqlite-up      - Build and start api-server + www-server (cache-l1-hiqlite)"
	@echo "  make hiqlite-down    - Stop containers (data volume preserved)"
	@echo "  make hiqlite-destroy - Stop containers AND delete hiqlite_data volume"
	@echo "  make hiqlite-logs    - Follow logs"
	@echo "  make hiqlite-ps      - Show service status"
	@echo ""
	@echo -e "$(BLUE)Variable overrides:$(NC)"
	@echo "  HOST=$(HOST)                    bind host for local run/dev"
	@echo "  API_PORT=$(API_PORT)                 api-server port for local run/dev"
	@echo "  WWW_PORT=$(WWW_PORT)                 www-server port"
	@echo "  FEATURES=$(FEATURES)             www-server cargo features for local run/dev"
	@echo "                              (e.g. FEATURES=cache-l1-hiqlite make run)"
	@echo "  WWW_OAUTH_AUDIENCE=<value>  optional override; unset lets DOTENV_FILE decide"
	@echo "  API_OAUTH_AUDIENCE=<value>  optional override; unset lets DOTENV_FILE decide"
	@echo "  DOTENV_FILE=<path>             shared env file (default: $(ENV_FILE))"

# ── L1 (Moka in-process, no external backend) ─────────────────────────────────

.PHONY: l1-up
l1-up:
	@echo -e "$(GREEN)Starting L1 stack (api-server + www-server, no external cache)…$(NC)"
	@$(call dc,$(COMPOSE_L1)) up -d --build
	@echo -e "$(GREEN)✓ Stack started — http://localhost:$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Run 'make l1-logs' to follow service logs$(NC)"

.PHONY: l1-down
l1-down:
	@echo -e "$(YELLOW)Stopping L1 stack…$(NC)"
	@$(call dc,$(COMPOSE_L1)) down
	@echo -e "$(GREEN)✓ Stopped$(NC)"

.PHONY: l1-logs
l1-logs:
	@$(call dc,$(COMPOSE_L1)) logs --follow

.PHONY: l1-ps
l1-ps:
	@$(call dc,$(COMPOSE_L1)) ps

# ── Redis ──────────────────────────────────────────────────────────────────────

.PHONY: redis-up
redis-up:
	@echo -e "$(GREEN)Starting Redis stack…$(NC)"
	@$(call dc,$(COMPOSE_REDIS)) up -d --build
	@echo -e "$(GREEN)✓ Stack started — http://localhost:$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Run 'make redis-logs' to follow service logs$(NC)"

.PHONY: redis-down
redis-down:
	@echo -e "$(YELLOW)Stopping Redis stack (no data kept: persistence is off)…$(NC)"
	@$(call dc,$(COMPOSE_REDIS)) down
	@echo -e "$(GREEN)✓ Stopped$(NC)"

.PHONY: redis-destroy
redis-destroy:
	@echo -e "$(RED)Destroying Redis stack…$(NC)"
	@$(call dc,$(COMPOSE_REDIS)) down --volumes
	@echo -e "$(GREEN)✓ Stack and volumes removed$(NC)"

.PHONY: redis-logs
redis-logs:
	@$(call dc,$(COMPOSE_REDIS)) logs --follow

.PHONY: redis-ps
redis-ps:
	@$(call dc,$(COMPOSE_REDIS)) ps

.PHONY: redis-shell
redis-shell:
	@$(call dc,$(COMPOSE_REDIS)) exec redis redis-cli

# ── PostgreSQL ─────────────────────────────────────────────────────────────────

.PHONY: pg-up
pg-up:
	@echo -e "$(GREEN)Starting PostgreSQL stack…$(NC)"
	@$(call dc,$(COMPOSE_POSTGRES)) up -d --build
	@echo -e "$(GREEN)✓ Stack started — http://localhost:$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Run 'make pg-logs' to follow service logs$(NC)"

.PHONY: pg-down
pg-down:
	@echo -e "$(YELLOW)Stopping PostgreSQL stack (data volume preserved)…$(NC)"
	@$(call dc,$(COMPOSE_POSTGRES)) down
	@echo -e "$(GREEN)✓ Stopped$(NC)"

.PHONY: pg-destroy
pg-destroy:
	@echo -e "$(RED)Destroying PostgreSQL stack AND pg_data volume…$(NC)"
	@$(call dc,$(COMPOSE_POSTGRES)) down --volumes
	@echo -e "$(GREEN)✓ Stack and volumes removed$(NC)"

.PHONY: pg-logs
pg-logs:
	@$(call dc,$(COMPOSE_POSTGRES)) logs --follow

.PHONY: pg-ps
pg-ps:
	@$(call dc,$(COMPOSE_POSTGRES)) ps

.PHONY: pg-vacuum
pg-vacuum:
	@echo -e "$(BLUE)Running manual VACUUM ANALYZE oidc_cache…$(NC)"
	@$(call dc,$(COMPOSE_POSTGRES)) exec postgres \
		psql \
			--username="$${POSTGRES_USER:-oidc_user}" \
			--dbname="$${POSTGRES_DB:-oidc_cache}" \
			--command="VACUUM ANALYZE oidc_cache;" \
			--command="SELECT relname, n_dead_tup, n_live_tup, last_vacuum, last_analyze FROM pg_stat_user_tables WHERE relname = 'oidc_cache';"
	@echo -e "$(GREEN)✓ VACUUM ANALYZE complete$(NC)"

.PHONY: pg-psql
pg-psql:
	@$(call dc,$(COMPOSE_POSTGRES)) exec postgres \
		psql \
			--username="$${POSTGRES_USER:-oidc_user}" \
			--dbname="$${POSTGRES_DB:-oidc_cache}"

# ── MySQL ──────────────────────────────────────────────────────────────────────

.PHONY: mysql-up
mysql-up:
	@echo -e "$(GREEN)Starting MySQL stack…$(NC)"
	@$(call dc,$(COMPOSE_MYSQL)) up -d --build
	@echo -e "$(GREEN)✓ Stack started — http://localhost:$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Run 'make mysql-logs' to follow service logs$(NC)"

.PHONY: mysql-down
mysql-down:
	@echo -e "$(YELLOW)Stopping MySQL stack (data volume preserved)…$(NC)"
	@$(call dc,$(COMPOSE_MYSQL)) down
	@echo -e "$(GREEN)✓ Stopped$(NC)"

.PHONY: mysql-destroy
mysql-destroy:
	@echo -e "$(RED)Destroying MySQL stack AND mysql_data volume…$(NC)"
	@$(call dc,$(COMPOSE_MYSQL)) down --volumes
	@echo -e "$(GREEN)✓ Stack and volumes removed$(NC)"

.PHONY: mysql-logs
mysql-logs:
	@$(call dc,$(COMPOSE_MYSQL)) logs --follow

.PHONY: mysql-ps
mysql-ps:
	@$(call dc,$(COMPOSE_MYSQL)) ps

.PHONY: mysql-optimize
mysql-optimize:
	@echo -e "$(BLUE)Running manual OPTIMIZE TABLE + ANALYZE TABLE oidc_cache…$(NC)"
	@$(call dc,$(COMPOSE_MYSQL)) exec mysql \
		mysql \
			--user="$${MYSQL_USER:-oidc_user}" \
			--password="$${MYSQL_PASSWORD:-oidc_pass}" \
			--database="$${MYSQL_DATABASE:-oidc_cache}" \
			--execute="OPTIMIZE TABLE oidc_cache; ANALYZE TABLE oidc_cache;"
	@echo -e "$(GREEN)✓ OPTIMIZE + ANALYZE complete$(NC)"

.PHONY: mysql-shell
mysql-shell:
	@$(call dc,$(COMPOSE_MYSQL)) exec mysql \
		mysql \
			--user="$${MYSQL_USER:-oidc_user}" \
			--password="$${MYSQL_PASSWORD:-oidc_pass}" \
			--database="$${MYSQL_DATABASE:-oidc_cache}"

# ── SQLite ─────────────────────────────────────────────────────────────────────

.PHONY: sqlite-up
sqlite-up:
	@echo -e "$(GREEN)Starting SQLite stack…$(NC)"
	@$(call dc,$(COMPOSE_SQLITE)) up -d --build
	@echo -e "$(GREEN)✓ Stack started — http://localhost:$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  Run 'make sqlite-logs' to follow service logs$(NC)"

.PHONY: sqlite-down
sqlite-down:
	@echo -e "$(YELLOW)Stopping SQLite stack (data volume preserved)…$(NC)"
	@$(call dc,$(COMPOSE_SQLITE)) down
	@echo -e "$(GREEN)✓ Stopped$(NC)"

.PHONY: sqlite-destroy
sqlite-destroy:
	@echo -e "$(RED)Destroying SQLite stack AND sqlite_data volume…$(NC)"
	@$(call dc,$(COMPOSE_SQLITE)) down --volumes
	@echo -e "$(GREEN)✓ Stack and volumes removed$(NC)"

.PHONY: sqlite-logs
sqlite-logs:
	@$(call dc,$(COMPOSE_SQLITE)) logs --follow

.PHONY: sqlite-ps
sqlite-ps:
	@$(call dc,$(COMPOSE_SQLITE)) ps

.PHONY: sqlite-vacuum
sqlite-vacuum:
	@echo -e "$(BLUE)Running manual VACUUM + PRAGMA optimize on SQLite database…$(NC)"
	@$(call dc,$(COMPOSE_SQLITE)) run --rm sqlite-tools \
		sqlite3 /data/oidc_cache.db \
		"VACUUM; PRAGMA optimize; SELECT 'page_count', page_count FROM pragma_page_count; SELECT 'freelist_count', freelist_count FROM pragma_freelist_count;"
	@echo -e "$(GREEN)✓ VACUUM + PRAGMA optimize complete$(NC)"

.PHONY: sqlite-shell
sqlite-shell:
	@$(call dc,$(COMPOSE_SQLITE)) run --rm sqlite-tools \
		sqlite3 /data/oidc_cache.db

# ── Hiqlite (embedded node in www-server, no database container) ──────────────

.PHONY: hiqlite-up
hiqlite-up:
	@echo -e "$(GREEN)Starting Hiqlite stack…$(NC)"
	@$(call dc,$(COMPOSE_HIQLITE)) up -d --build
	@echo -e "$(GREEN)✓ Stack started — http://localhost:$(WWW_PORT)$(NC)"
	@echo -e "$(YELLOW)  HIQLITE_SECRET_API / HIQLITE_SECRET_RAFT must be set in $(ENV_FILE)$(NC)"
	@echo -e "$(YELLOW)  Run 'make hiqlite-logs' to follow service logs$(NC)"

.PHONY: hiqlite-down
hiqlite-down:
	@echo -e "$(YELLOW)Stopping Hiqlite stack (data volume preserved)…$(NC)"
	@$(call dc,$(COMPOSE_HIQLITE)) down
	@echo -e "$(GREEN)✓ Stopped$(NC)"

.PHONY: hiqlite-destroy
hiqlite-destroy:
	@echo -e "$(RED)Destroying Hiqlite stack AND hiqlite_data volume…$(NC)"
	@$(call dc,$(COMPOSE_HIQLITE)) down --volumes
	@echo -e "$(GREEN)✓ Stack and volumes removed$(NC)"

.PHONY: hiqlite-logs
hiqlite-logs:
	@$(call dc,$(COMPOSE_HIQLITE)) logs --follow

.PHONY: hiqlite-ps
hiqlite-ps:
	@$(call dc,$(COMPOSE_HIQLITE)) ps
