# Differential harness

Sends every corpus `request.bin` through pinned default-config gateways (nginx 1.30.9, Envoy 1.36.13, HAProxy
3.4.10, Traefik 3.8.3, Caddy 2.11.9, configs in `harness/gateways/`) and the local `safereq_sanitizer` hop to
`safereq_echo`, then classifies each forwarded capture against `check()` (SPEC.md §C3–C4). All container ports
bind only to `127.0.0.1` (`18100`–`18106`).

    make -C harness up run down

`up` builds the static binaries into `harness/build/` (gitignored), starts the Docker Compose stack, and waits
for every endpoint to answer HTTP. `run` executes `safereq_harness` in both `strict` and `compat` modes
(override with `MODE=strict`, `ONLY=nginx`, `PROFILE=path/to/profile.toml`, `MUTATIONS=10`, `SEED=1`, or
`CANDIDATES=path/to/dir`). `down` tears the stack down.

Mutation flags on `safereq_harness`:
- `--mutations N` (default `0`, corpus only; `make -C harness run` defaults to `MUTATIONS=10`): runs `N`
  deterministic parser-disagreement mutations per corpus case (`<case id>~<k>.<op>`, e.g. `SMG-001~03.te`)
  through every target against `check()`.
- `--seed S` (default `1`): PRNG seed for deterministic mutation generation.
- `--save-candidates DIR` (`make -C harness run` defaults to `../out/harness/<mode>/candidates`): writes
  `DIR/<mutation id>/request.bin` and a `case.toml` (with `tags = ["candidate", <op>]` and an `mkreq` `source`
  escape string) for each mutation that produces `split`, or `divergent` in method, path, query or body, on at
  least one gateway target. Over-accepts, partial streams, host rewrites and encoding-only differences are
  counted in `summary.md` but not saved: default-config gateways produce them by the hundred.

Results are written to `out/harness/strict/` and `out/harness/compat/` (`<target>.json` per target and
`summary.md`, which reports counts per target separately for corpus cases and mutations, plus counts per
mutation operator). `out/` is gitignored so findings stay local for responsible disclosure before publication
(§C3).

**Candidate review workflow.** The harness never writes to `corpus/`. Review saved candidates under
`out/harness/<mode>/candidates/` alongside the per-target JSON captures to confirm a real gateway disagreement;
for worthwhile cases, copy the folder into the appropriate `corpus/` category, assign a permanent ID and
`title`/`refs`/`tags` (plus `canonical_source` for accepts, and optionally `view_query`, the decoded query the view must hold), and regenerate `.bin` files with
`bazel run //tools/mkreq -- --corpus corpus` like any other corpus case.

Classes, per case and target:
- `agree-reject` / `agree-accept`: same verdict; for accepts the forwarded method, path, query, host and body match
  the canonical form (`byte_identical` when the whole forwarded request equals it: §C4 Strict Conformant).
- `over-accept`: Exunique rejects, the target forwarded it.
- `over-reject`: Exunique accepts, the target refused it (a compatibility note, not a vulnerability).
- `divergent`: both accept, the forwarded request differs; `path-encoding` marks a path that differs only in
  percent-encoding (same octets decoded), `path`, `query`, `host`, `method`, `body` a real difference.
- `split`: the origin received several requests from one client input (the smuggling shape). Pipelined bytes
  after a body, which Exunique rejects as `trailing_data`, show here.
- `partial`: the origin received one incomplete request: the target streamed the start of the request (a body
  cut short, or one it later found malformed) and stopped.

**WAF export test.** `make -C harness waf` starts ModSecurity v3 (nginx 1.30.9, the owasp/modsecurity-crs image
without CRS) and Coraza (Caddy 2.11.9 with coraza-caddy v2.7.1), each loading only
`rules/modsecurity/exunique-<mode>.conf` (ports `18107`–`18110`, compose profile `waf`), sends the corpus through
them in each mode, and runs `waf/check.sh`: it fails on any refusal of a request `check()` accepts, and on any
request a WAF let through whose rule is exported, unless `waf/known.tsv` explains it (each entry is the engine's
server changing the request before the rules run). Requests whose rule needs the raw bytes are only counted.
`WAF_MUTATIONS=10` adds the generated mutations; those fail only on a refusal of an accepted request.
`WAF_MUTATIONS=10` adds the generated mutations; those fail only on a refusal of an accepted request.

The `sanitizer` target is the control: it must show only agree classes, every accept `byte_identical`.
