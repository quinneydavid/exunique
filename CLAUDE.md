# Exunique: build notes for agents

Exunique is a formally verified HTTP/1.1 request checker written in **Rattle**, with specs and proofs in **AnTT**.
`SPEC.md` is the single source of truth: read it before changing behavior, and never weaken a rule to make a test pass.

## Rattle and AnTT skills (load these)
Rattle ships agent skills for contracts, loop invariants and proof goals. Load them before writing Rattle or AnTT:
- `third_party/rattle/skills/rattle/SKILL.md` (with `references/`): writing and proving Rattle.
- `third_party/rattle/skills/antt/SKILL.md`: AnTT syntax and tactics.
Their paths start at the root of Rattle's repository, which is `third_party/rattle/` here.
Also read `third_party/rattle/rattle/docs/GUIDE.md` once, and `third_party/rattle/rattle/tests/dialect/README.md` for the Rust dialect.

## Toolchain
- Rattle is a git submodule (`third_party/rattle`, pinned) used through `local_path_override` in `MODULE.bazel`, as in Rattle's `tests/outside` example. `tools/dev/fetch-rattle.sh` initializes it (or, in a copy without the gitlink such as the public release, shallow-clones the pinned commit).
- There is no prebuilt compiler. Bootstrap it once (hours; 32 GiB RAM, ~12 cores):
  `cd third_party/rattle/rattle && PATH=$HOME/.local/gnu-coreutils/bin:$PATH ./bootstrap.sh` (needs rustup with the
  `x86_64-unknown-linux-musl` target in `../antt`, and GNU coreutils first on PATH: this VM's default is uutils).
  The result is `third_party/rattle/rattle/build/rattle`, which the Bazel rules use.
- Build and prove: `bazel build //...`. Iterate on one crate: `bazel run //core:safereq_core.dev`.
- CI has no time for a bootstrap: `tools/dev/fetch-rattle.sh` installs the community rattleup build of the pinned
  commit (fixed SHA-256 sums) into `build/`. Locally, a gitignored `user.bazelrc` may point `--override_module=rattle`
  at such a checkout instead. `make test` = `bazel build //... && bazel test //...` (proofs, unit tests, corpus).

## Layout (SPEC.md §B1)
- `core/`: `check()`, pure, no I/O. Every module is a plain-Rattle `.rt` file and every function is
  `#[total]` (T1); contracts give callers the bounds they need. Loop invariants: `core/proofs/Invariants.antt`. Specs go in `core/specs/`, proofs in `core/proofs/` (AnTT only there).
- `oracle/`: the `safereq` CLI (check, corpus, version; SPEC.md §C1).
- `tools/support/`: TOML subset, mkreq escapes, base64, JSON, profile and case.toml loading.
- `tools/mkreq/`: escaped string -> exact octets. `tools/corpus/`: the corpus runner (lib in `runner/`).
- `tools/allocbound/`: T7 as a test (a counting global allocator, Rattle's `noting` example with its proofs;
  the measurements in `driver/`, Rust dialect). T7 can't be proved until Rattle's `Vec` contracts say how many
  bytes a call requests; README.md "Proof status" records the gap (upstream request: anthropics/rattle#1469).
- `corpus/`: Part D cases, one folder each: `case.toml`, `request.bin`, `canonical.bin` (accepts only).
  `case.toml` adds `source` / `canonical_source` and, for accepts, an optional `view_query` (decoded query, one `name=value` per parameter; all mkreq escapes) to §C2's keys; regenerate the .bin files with
  `mkreq --corpus corpus`, never edit them by hand (`.gitattributes`: `*.bin binary`).
  A case whose expectation differs in compat mode gets a second folder with id suffix `C` (e.g. `SMG-011C`).
- `rules/catalogue.toml`: the rules catalogue source (plain rule, why, compat, WAF export per reason code; attacks
  with refs, rules and cases). `tools/rules/` (`rulegen`, Rust dialect) joins it with core's `Reason::ALL` and the
  corpus and generates `RULES.md`, `rules/rules.json` and `rules/modsecurity/exunique-{strict,compat}.conf`:
  `make rules`, never edit those by hand; `//tools/rules:rules_test` fails when they are stale. The WAF export is
  tested in ModSecurity v3 and Coraza by `make -C harness waf` (`harness/waf/`: configs, `check.sh`, and
  `known.tsv`, the gaps where the engine's server changes the request before the rules run).
- `adapters/sanitizer/`: the sanitizer hop (`safereq_sanitizer`, logic in `lib/`, Rust dialect). One request per
  connection (§A9). It never frames HTTP itself: it reads until `check()` gives a verdict and waits for more only
  while a Reject's offset equals the buffer length (proved: every proper prefix of an accepted request is
  rejected at its end, `check`'s second Reject conjunct; the corpus runner also tests it). It forwards only `canonical`. Responses are relayed with `connection: close`.
- `adapters/authz/`: the HTTP/1.1 decision service (`safereq_authz`, logic in `lib/`, Rust dialect) for nginx
  `auth_request` (`/nginx`), Traefik/Caddy `forward_auth` (`/forward-auth`), and Envoy `ext_authz` HTTP mode
  (`/envoy/...`). Two-stage check: strips gateway framing lines and validates the auth head with a compat outer
  profile, then rebuilds the original request head and checks it against the user's profile. It never judges
  framing (the gateway framed the request already; that is the sanitizer's job), and it parses the auth request
  only after `check()` accepted it, so the simple line split it does is unambiguous.
- `harness/`: the differential harness (SPEC.md §C3–C4).
  - `harness/echo/`: `safereq_echo` (logic in `lib/`, Rust dialect), lenient framing echo origin on a data port
    and JSON `/log` + `/reset` on a control port.
  - `harness/mutate/`: `mutate` library (Rust dialect), deterministic HTTP/1.1 request mutation operators for
    differential fuzzing (`eol`, `name-case`, `colon-ws`, `dup-field`, `obs-fold`, `te`, `cl`, `chunk`, `line`,
    `path`, `query`, `host`, `byte`, `cut`).
  - `harness/driver/`: `safereq_harness` (logic in `lib/`, Rust dialect), sends every corpus `request.bin` and
    optional mutations (`--mutations`, `--seed`, `--save-candidates`) to each target in `targets.toml`,
    classifies echo captures against `check()`, and writes `<target>.json` and `summary.md`; includes an
    in-process echo + sanitizer e2e test over `//corpus` and mutations.
  - `harness/compose.yaml`, `harness/images/`, `harness/gateways/`, `harness/targets.toml`, `harness/Makefile`:
    pinned nginx, Envoy, HAProxy, Traefik, and Caddy (minimal default configs) plus local `echo` and `sanitizer`
    scratch images, published on `127.0.0.1` only (`harness/build/` and `/out/` gitignored).
- `mediation/` (`safereq_mediation`, §B5) checks an accepted view against an ordered policy. Plain Rattle
  in `src/*.rt`, AnTT in `specs/` and `proofs/`, tests in `src/tests.rs`. Iterate with
  `bazel run //mediation:safereq_mediation.dev`. No I/O or adapter integration.

## Decisions not spelled out in SPEC.md
- The sanitizer waits for more bytes only on rejection at the buffer end. For a valid profile, the second
  conjunct of `check`'s Reject arm proves that any accepted extension requires this offset (`core/proofs/Prefix.antt`).
- Precedence (§A10) is one left-to-right pass in layers: head lines and limits, request line (method, target,
  version), each field line in order, then Host present / absolute-form authority, then the body.
- Added reason code `bad_te` (400): a `te` field other than `trailers` (§A5.7 names no code).
- Strict refuses any `expect` field (`bad_expect`, 417, at its value), not just values other than `100-continue`:
  a front end that answers `100 Continue` or forwards the head before the body disagrees with the back end on
  where the next request starts (Kettle 2025, "HTTP/1.1 must die", vanilla Expect desync). Compat keeps `100-continue`.
  The sanitizer's 100 Continue path therefore only fires in compat.
- Added reason code `body_not_allowed` (400): strict refuses a `content-length` or `transfer-encoding` field on GET
  or HEAD, any value, at that field line, because many servers ignore such a body and read it as the next request
  (Kettle 2025, 0.CL desync). Both checks run after the field line's own rules, so a malformed framing field keeps
  its own reason; they are field-line checks in the left-to-right pass (`fields.rt`, `strict_ok` in `Accepts`).
- `RequestView` has `framed: bool` so `serialize(view)` knows whether to emit `content-length` (T5).
- A host whose last label looks numeric (all digits, or `0x` hex) must be strict IPv4, so no parser can read it as
  IPv4 in another notation. Bracketed IPv6 with embedded IPv4 or a zone id is refused in v0.1.
- Double encoding (§A4.3) is judged on decoded octets: a decoded `%` followed by two decoded hex digits, however
  each was written (`%25AB`, `%25%41B`). Judging raw octets let `/%25%41B` through to the canonical `/%25AB`,
  which strict mode then refused (breaking T5's round-trip) and which a second decoder reads as 0xAB.
- Compat absolute-form (§A4.1) accepts only the schemes `http` and `https` (any case), as SPEC.md now says;
  converting another one (`ftp://h/`) to origin-form would change what the request means.
- The §A2 limits apply to the canonical form too: its `host`, kept and `content-length` field lines must each fit
  `max_field_line` and together `max_header_bytes`. §A6 writes `name: value`, one octet more than a field line sent
  without OWS, so a request at a limit was accepted and its canonical form refused, breaking T5's round-trip.
- An accepted body is shorter than 10^19 octets (else `body_too_large`, at the body's start): the canonical form's
  `content-length` must be `1*19DIGIT` (§A5.5) like any other, and a chunked body under a `max_body` above that
  could otherwise be longer. Unreachable on a real machine; it makes T5 hold for every profile.
- T6's "any RFC 9112-conformant framing reading" is modelled in `core/specs/Rfc9112.antt` (`Reads`), with each
  latitude RFC 9112 grants a recipient as a choice: bare LF line ends (§2.2), bare CR as SP (§2.2), leading empty
  lines and whitespace-preceded lines ignored (§2.2), obs-fold joined (§5.2), TE overriding CL (§6.3 (3)), a CL
  list of one value (§6.3 (5)), empty list elements (RFC 9110 §5.6.1.2), chunk extensions and trailers ignored
  (§7.1). Where the RFC is silent it is lenient (bare LF in chunk lines too): more readings, stronger theorem.
  It is trusted: change it only with a citation.
- The harness does not fork HTTP Garden (§C3 prefers it "if its license permits"): it is GPL-3.0, which would carry
  into this repo, and it builds every server from source. The harness uses the official images, pinned by digest,
  with minimal default configs.

- The rules catalogue covers request-parsing ambiguity only; its coverage table names what is outside (injection,
  body formats, HTTP/2, responses). Harness findings about specific gateways stay out of it (responsible
  disclosure): their request shapes appear as the generic mutation rows.
- SecRule ids are `5690000 + 10 n + k` (unregistered range). Exported SecRules must work in both ModSecurity's PCRE
  and Coraza's RE2: no lookaround or backreferences (write `\x27` for a quote inside a character class).

### Mediation (§B5)

- `Policy::new(rules, key)` rejects fewer than 32 key octets with `PolicyError::ShortKey`. The policy owns
  the key and rules privately. The raw HMAC primitive accepts arbitrary key lengths. It hashes keys longer
  than 64 octets before zero padding (RFC 2104). SHA-256 uses the FIPS 180-4 bit length, reduced modulo
  2^64 for inputs outside the standard's domain.
- Methods are exact byte strings. Prefixes compare whole decoded canonical segments in order, including
  empty segments. An empty prefix covers all paths. The first matching rule decides even if authorization
  fails. No match gives 403 `no_rule`.
- §B5's bare forward becomes `Decision::Forward { view }` so T8 covers stripping. For public and token
  rules alike, forward only `serialize(&view)` on the returned view. Remove every lower-case
  `authorization` field, preserving all other fields and their order. Input is core's normalized view.
  Public rules ignore credentials entirely.
- Token rules require exactly one such field. Absence gives 401 `missing_token`. Duplicates or malformed
  credentials give 401 `bad_token`. The scheme is ASCII case-insensitive `Bearer` followed by one SP and
  a compact JWS. Each part uses the unpadded base64url alphabet, with no length of 1 modulo 4 and no
  nonzero unused bits (RFC 4648 §5).
- The RFC 7515 header permits only required `alg` (exactly `HS256`) and optional `typ` (ASCII
  case-insensitive `JWT`). Verify HMAC-SHA256 on the original encoded header, dot and encoded payload.
  Check lengths first, then compare all 32 octets using bitwise AND. Timing is neither proved nor measured.
- Header and payload must each be one complete UTF-8 JSON object (RFC 8259). Allow JSON whitespace,
  all number forms and escapes, join surrogate pairs, and reject unpaired surrogates, trailing data and
  duplicate decoded names in every object. Count open objects and arrays, including the root, up to 16.
  Validate unknown claims before ignoring them. String comparisons use decoded UTF-8 without normalization.
- `now`, required `exp` and optional `nbf` use unsigned Unix seconds. Dates must be JSON integers within
  u64, with no sign, leading zero, fraction or exponent. Missing `nbf` means zero. Check signature and
  syntax before the time window. Format, algorithm or signature errors give 401 `bad_token`. Outside
  `nbf ≤ now < exp` give 401 `expired`, without clock skew.
- Require the exact audience in a string or array of strings and every required role in an array of
  strings. Absent roles mean an empty array. Missing audience, wrong types, mixed arrays or insufficient
  permissions give 403 `forbidden`. `DenyReason::code()` supplies the lower-case codes.
