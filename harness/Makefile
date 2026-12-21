# Differential harness orchestration (SPEC.md §C3).
# Usage from repo root: make -C harness up run down
# Optional overrides: MODE=strict|compat, ONLY=<target>, PROFILE=<path>,
#                     MUTATIONS=<N> (default 10), SEED=<S> (default 1), CANDIDATES=<dir>

SHELL := /usr/bin/env bash
REPO_ROOT := $(abspath $(CURDIR)/..)
CORPUS ?= $(REPO_ROOT)/corpus
OUT_BASE ?= $(REPO_ROOT)/out/harness
MODES ?= strict compat
MODE ?=
ONLY ?=
PROFILE ?=
MUTATIONS ?= 10
SEED ?= 1
CANDIDATES ?=

RUN_MODES := $(if $(MODE),$(MODE),$(MODES))
EXTRA_ARGS := $(if $(ONLY),--only $(ONLY)) $(if $(PROFILE),--profile $(PROFILE))

ECHO_CTRL_PORT := 18100
TARGET_PORTS := 18101 18102 18103 18104 18105 18106

.PHONY: build up run down

build:
	cd "$(REPO_ROOT)" && bazel build \
		//harness/echo:safereq_echo \
		//harness/driver:safereq_harness \
		//adapters/sanitizer:safereq_sanitizer
	mkdir -p build
	install -m 0755 "$(REPO_ROOT)/bazel-bin/harness/echo/safereq_echo" build/safereq_echo
	install -m 0755 "$(REPO_ROOT)/bazel-bin/harness/driver/safereq_harness" build/safereq_harness
	install -m 0755 "$(REPO_ROOT)/bazel-bin/adapters/sanitizer/safereq_sanitizer" build/safereq_sanitizer

up: build
	docker compose up -d --build
	@set -euo pipefail; \
	probe_http() { \
		local port="$$1" req="$$2" line=""; \
		exec 3<>"/dev/tcp/127.0.0.1/$$port" 2>/dev/null || return 1; \
		printf '%b' "$$req" >&3 2>/dev/null || { exec 3<&- 3>&-; return 1; }; \
		IFS= read -r -t 2 line <&3 || { exec 3<&- 3>&-; return 1; }; \
		exec 3<&- 3>&-; \
		[[ "$$line" == HTTP/1.[01]\ 20[04]* ]]; \
	}; \
	wait_port() { \
		local port="$$1" req="$$2"; \
		for _ in $$(seq 1 60); do \
			if probe_http "$$port" "$$req"; then return 0; fi; \
			sleep 0.5; \
		done; \
		echo "harness: 127.0.0.1:$$port did not answer HTTP in time" >&2; \
		return 1; \
	}; \
	wait_port "$(ECHO_CTRL_PORT)" 'GET /log HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; \
	for port in $(TARGET_PORTS); do \
		wait_port "$$port" 'GET / HTTP/1.1\r\nHost: readiness.example\r\nConnection: close\r\n\r\n'; \
	done; \
	probe_http "$(ECHO_CTRL_PORT)" 'POST /reset HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'

run: build
	@set -euo pipefail; \
	for mode in $(RUN_MODES); do \
		cand_dir="$(CANDIDATES)"; \
		if [ -z "$$cand_dir" ]; then cand_dir="../out/harness/$$mode/candidates"; rm -rf "$$cand_dir"; fi; \
		echo "==> safereq_harness (mode=$$mode, mutations=$(MUTATIONS), seed=$(SEED)) -> $(OUT_BASE)/$$mode"; \
		./build/safereq_harness \
			--targets targets.toml \
			--echo-control "127.0.0.1:$(ECHO_CTRL_PORT)" \
			--corpus "$(CORPUS)" \
			--mode "$$mode" \
			--mutations "$(MUTATIONS)" \
			--seed "$(SEED)" \
			--save-candidates "$$cand_dir" \
			--out "$(OUT_BASE)/$$mode" \
			$(EXTRA_ARGS); \
	done

down:
	docker compose down --remove-orphans
