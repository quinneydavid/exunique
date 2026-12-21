# Exunique Specification v0.1 (draft)

*Formerly SafeReq (the tool and reason codes keep that name). Status: draft for implementation. Date: 2026-12-19. Revised 2026-12-20: the spec-conformance review's clarifications (§A4.1 absolute-form, §A5.1 field-value ABNF, §A5.3 numeric-looking hosts and the IPv6 subset, proof status in the Languages table); each states what the implementation and its formal specs already did. Revised 2026-12-21: strict mode refuses any `expect` field and framing on GET or HEAD (§A5.5, §A5.7, new code `body_not_allowed`), against the Expect and 0.CL desyncs (Kettle 2025).*

Exunique is a formally verified HTTP/1.1 request checker and canonicalizer that any gateway, proxy, WAF or framework can adopt. This document is the single source of truth for the build. It has four parts:

- **Part A: Safe Request Profile.** The normative rules: what is accepted, what is rejected, and the one canonical form.
- **Part B: Verified core.** The Rattle API, types and theorems to prove.
- **Part C: Oracle and conformance.** CLI contract, JSON schema, test-corpus format, conformance levels.
- **Part D: Starter corpus.** Initial test cases.

Keywords **MUST**, **MUST NOT**, **SHOULD** and **MAY** are as defined in RFC 2119. **REJECT(code)** means the checker returns `Reject` with that reason code (§A10). All lengths are in octets. ABNF follows RFC 5234. Rules referenced from RFC 9110 (HTTP Semantics), RFC 9112 (HTTP/1.1) and RFC 3986 (URI) apply unless this profile narrows them, and **this profile always wins**.

---

## Languages and toolchain

**Exunique is a Rattle project.** Every component that runs, including the tooling, is written in **Rattle**, with specs and proofs in **AnTT**. The only non-Rattle files are configuration: Bazel build files, Docker Compose YAML, TOML and the gateway configs under test.

| Component | Language | Proof coverage |
|---|---|---|
| **Core** (`core/`): parser, canonicalizer, `check()` | Rattle | ✅ T1–T6 proven down to the x86-64 executable; T7 tested, not proved (Rattle's `Vec` contracts don't state allocation sizes; README.md "Proof status") |
| **Specs and proofs** (`core/specs/`, `core/proofs/`) | AnTT | These *are* the proofs |
| **Mediation module** (`mediation/`, later) | Rattle + AnTT | ✅ T8–T9 |
| **Oracle CLI** (`oracle/`) | Rattle | Core call proven, memory safety proven. File and stdout I/O have no functional contracts in Rattle's std. |
| **Sanitizer hop** (`adapters/sanitizer/`) | Rattle (std `TcpListener`/`TcpStream`, threads) | Same as above |
| **Decision adapters** (`adapters/authz/`): nginx `auth_request`, Caddy/Traefik `forward_auth`, **Envoy `ext_authz` in HTTP-service mode** | Rattle (one HTTP/1.1 decision service serves all four) | Same as above. Envoy's gRPC mode isn't used: Rattle has no gRPC or HTTP/2. |
| **Corpus tooling** (`tools/mkreq`, `tools/corpus`) | Rattle | Memory safety proven (Rattle's Rust dialect is enough here, no contracts needed) |
| **Differential harness driver** (`harness/driver`) | Rattle: sends requests over TCP, reads echo-origin captures, compares with `core::check` | Memory safety proven |
| **Echo origin** (`harness/echo`) | Rattle: TCP server that records the exact bytes received | Memory safety proven |
| **Harness orchestration** | Docker Compose YAML + a Makefile (Rattle's std can't start processes) | n/a: config only |
| **Future embeddable library** (Tier 3) | Rattle, once Rattle supports verified code called from foreign code | Blocked today: Rattle requires `proved = False` for such code. Until then, vendors use Tiers 0–2. |

**Proof levels used in this repo:**
1. **Full contracts.** `core/` and `mediation/`: functional correctness against the AnTT spec.
2. **Rust dialect** (`#![dialect(Rust)]`). Tooling, harness and I/O shells: no contracts, but Rattle still proves memory safety and absence of undefined behavior.
3. **`--unproved`.** Fast iteration only, never shipped.

**Toolchain requirements** (from the Rattle repo):
- **To use Rattle:** x86-64 Linux with AVX2, 16 GiB RAM, about 10 GB disk, gcc, and Bazelisk installed as `bazel`.
- **To bootstrap the compiler:** 4–6 hours on 12 cores with 32 GiB RAM, plus rustup, Bash ≥ 4.4 and coreutils ≥ 8.31.
- **Build system:** Bazel monorepo. Rattle has no package registry. The Rattle repo is a Bazel dependency (see its `tests/outside` example).
- **AI assistance:** the Rattle repo ships agent skills (`skills/rattle`, `skills/antt`) for contracts, loop invariants and proof goals. Reference them from `CLAUDE.md`.

**Rattle limits that shaped the design:** it targets x86-64 Linux only (no glibc). It has no TLS, gRPC, HTTP/2 or process spawning, and no `mmap`/`io_uring`. Socket and file I/O have no functional contracts. It's a research preview: unmaintained, unaudited, with known holes. Everything security-critical sits in the pure `check()` function, which has no I/O, so it can be fully proven despite those limits. TLS is terminated by the gateway adopting Exunique.

---

## Design principles

1. **One interpretation.** An accepted request has exactly one parse. Anything a lenient parser might read two ways is rejected.
2. **Reject, don't repair**, for anything ambiguous or a known attack shape. **Normalize** only where the normalization is lossless and unambiguous (e.g. hex case, unreserved percent-decoding).
3. **What is checked is what is forwarded.** The output is a canonical re-serialization, never the original bytes.
4. **Idempotent.** Checking a canonical output returns that same output unchanged.
5. **Strict by default.** A `compat` mode relaxes specific rules (each listed explicitly) for real-world traffic. It's still unambiguous, just less narrow.

---

# Part A: Safe Request Profile

## A1. Scope

- Exactly **one HTTP/1.1 request message** per `check` call. Connection management, TLS, pipelining and responses are out of scope (§A9).
- The input is the full octet sequence from the first octet of the request line to the last octet of the body.
- HTTP/2 and HTTP/3 are out of scope for v0.1. (A future profile may define canonical HTTP/1.1 output from HTTP/2 input.)

## A2. Limits (configurable; defaults shown)

| Limit | Default | On violation |
|---|---|---|
| `max_request_line` | 8192 | REJECT(`request_line_too_long`) → 414 |
| `max_field_line` | 8192 | REJECT(`field_line_too_long`) → 431 |
| `max_header_bytes` (all field lines incl. CRLFs) | 16384 | REJECT(`headers_too_large`) → 431 |
| `max_header_count` | 100 | REJECT(`too_many_headers`) → 431 |
| `max_body` (decoded body) | 10 485 760 | REJECT(`body_too_large`) → 413 |
| `max_path_segments` | 64 | REJECT(`path_too_deep`) → 414 |
| `max_query_params` | 128 | REJECT(`too_many_params`) → 414 |
| `max_chunk_count` | 4096 | REJECT(`too_many_chunks`) → 400 |

The checker MUST allocate at most O(input length) memory, with a bound fixed by these limits (Theorem T7).

The line and header-section limits apply to the canonical serialization too: a request whose canonical form would exceed one (§A6 writes `name: value`, which can be one octet longer than the received line) is rejected with that limit's reason. Otherwise a request at a limit would be accepted and its canonical form refused, breaking T5.

## A3. Request line

```
request-line   = method SP request-target SP HTTP-version CRLF
method         = 1*tchar                      ; RFC 9110 §5.6.2
HTTP-version   = %s"HTTP/1.1"                 ; exact, case-sensitive
```

- The input MUST begin with the request line. Leading empty lines → REJECT(`leading_whitespace`). *(RFC 9112 lets servers ignore them, and this profile does not.)*
- Separators MUST be exactly one SP (0x20). Multiple SP, HTAB, or any other whitespace → REJECT(`bad_request_line`).
- `method` MUST be in `allowed_methods` (default: `GET HEAD POST PUT DELETE PATCH OPTIONS`). The match is exact and case-sensitive. Otherwise → REJECT(`method_not_allowed`) → 405. `CONNECT` and `TRACE` are never allowed in v0.1.
- `HTTP-version` other than `HTTP/1.1` → REJECT(`bad_version`) → 505. *(compat: none. HTTP/1.0 stays rejected in v0.1.)*
- Line terminator MUST be CRLF. Bare LF or bare CR anywhere in the head → REJECT(`bare_lf` / `bare_cr`).

## A4. Request target

### A4.1 Form

- Only **origin-form** is accepted: `absolute-path [ "?" query ]` (RFC 9112 §3.2.1).
- absolute-form → REJECT(`absolute_form`). *(compat: accept if the scheme is `http` or `https` (case-insensitive), the path is non-empty (starts with `/`), and its authority equals the Host field value exactly after host canonicalization (§A5.3); otherwise REJECT(`absolute_form`). The canonical output converts it to origin-form. Another scheme is refused because converting `ftp://h/` to origin-form would change what the request means.)*
- authority-form and asterisk-form → REJECT(`unsupported_target_form`).
- `#` anywhere in the target → REJECT(`fragment`).

### A4.2 Allowed octets

Every octet of the raw target MUST be one of:

```
unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~"
sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / "=" ; NOTE: ";" removed
other       = ":" / "@" / "/" / "?" / "%"
```

Anything else (SP, controls, `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`, `}`, `;`, `[`, `]`, octets ≥ 0x80) → REJECT(`bad_target_char`).

`;` is excluded on purpose: path-parameter confusion (`/admin;/`, `/..;/`) is a known bypass class.

### A4.3 Percent-encoding (applies to path and query)

- `%` MUST be followed by exactly two HEXDIG, otherwise REJECT(`bad_percent`).
- Let `o` be the decoded octet:
  - **In the path only:** `o` ∈ `/` (0x2F), `\` (0x5C), `.` (0x2E) → REJECT(`encoded_separator` / `encoded_dot`). **In query values**, these stay percent-encoded (uppercase hex) in canonical output and are decoded only in the view.
  - `o` < 0x20 or `o` = 0x7F → REJECT(`encoded_control`)
  - `o` = `%` (0x25) **and** the next two octets are HEXDIG → REJECT(`double_encoding`). *(compat: allowed and preserved as `%25`.)*
  - `o` is another unreserved character (ALPHA / DIGIT / `-` / `_` / `~`) → **normalize**: replace with the literal character
  - otherwise → **normalize**: keep it encoded with **uppercase** hex
- After decoding, the octets of the path, and of each query name and value, MUST form valid UTF-8 (RFC 3629): no overlong forms (e.g. `%C0%AE`), no surrogates (U+D800–DFFF), no code points > U+10FFFF. Otherwise REJECT(`bad_utf8`). Validation happens on the decoded sequence, while canonical output keeps non-ASCII percent-encoded.

### A4.4 Path

```
absolute-path = 1*( "/" segment )
```

- MUST begin with `/`.
- Empty segment (`//`, which includes a trailing `//`) → REJECT(`empty_segment`).
- Segment exactly `.` or `..` (after normalization) → REJECT(`dot_segment`).
- Trailing `/` on a non-root path → REJECT(`trailing_slash`). *(compat: preserved as-is.)*
- Segment count > `max_path_segments` → REJECT(`path_too_deep`).
- Case is preserved. The profile does not case-fold paths. Policy layers that match case-insensitively MUST say so explicitly.

### A4.5 Query

```
query  = param *( "&" param )
param  = name [ "=" value ]
name   = 1*unreserved          ; NO percent-encoding, NO sub-delims
value  = *( unreserved / pct-encoded / sub-delims-no-amp / ":" / "@" / "/" / "?" )
```

- An empty query (`?` followed by nothing) → REJECT(`empty_query`).
- Empty param (`&&`, leading `&`, trailing `&`) → REJECT(`empty_param`).
- `name` containing `%` or any non-unreserved octet → REJECT(`bad_param_name`). This kills percent-encoded parameter-name confusion (the Keycloak CVE-2026-117691 class).
- Duplicate `name` → REJECT(`duplicate_param`). *(compat: allowed and preserved in order.)*
- `+` is kept literally. The canonical form gives it no "space" meaning.
- Parameter order is **preserved**, never sorted, because sorting would break signed URLs.
- Count > `max_query_params` → REJECT(`too_many_params`).

## A5. Header fields

### A5.1 Syntax

```
field-line   = field-name ":" OWS field-value OWS CRLF
field-name   = 1*tchar
field-value  = [ field-vchar *( *( SP / HTAB ) field-vchar ) ]
field-vchar  = VCHAR                          ; obs-text NOT allowed
```

- Whitespace between `field-name` and `:` → REJECT(`space_before_colon`).
- A line starting with SP or HTAB (obs-fold) → REJECT(`obs_fold`).
- NUL, CR or LF inside a value, or any octet ≥ 0x80 → REJECT(`bad_field_char`). *(compat: octets ≥ 0x80 allowed in values and preserved.)*
- An empty field-name, or a line without `:` → REJECT(`bad_field_line`).
- The head ends at the first `CRLF CRLF`. A head without it → REJECT(`incomplete_head`).

### A5.2 Field names

Names are case-insensitive. The canonical form is **lowercase**.

### A5.3 Host

- Exactly one `host` field → otherwise REJECT(`missing_host` / `duplicate_host`).
- Value: `uri-host [ ":" port ]`, with no userinfo (`@` → REJECT(`bad_host`)).
- reg-name: LDH labels (`[a-z0-9-]`, no leading or trailing `-`), each 1–63 octets, total ≤ 253. No trailing dot. Canonical form is lowercase. Percent-encoding is not allowed. A host whose last label looks numeric (all digits, or `0x` followed by zero or more hex digits) is not a reg-name: it MUST be a valid IPv4 address as below, else REJECT(`bad_host`), so no parser can read it as IPv4 in another notation (`example.123`, `example.0x`, `0x7f.1` are refused).
- IPv4: dotted decimal, four octets, 0–255, no leading zeros.
- IPv6: bracketed, and MUST already be in RFC 5952 canonical form (lowercase, maximally compressed), written as hex groups only: an embedded IPv4 tail (`[::ffff:192.0.2.1]`) or a zone identifier is refused in v0.1. Otherwise REJECT(`bad_host`).
- port: 1–65535, no leading zeros. Preserved when present.
- If `allowed_hosts` is configured, the canonical host (without port) MUST be in it → otherwise REJECT(`host_not_allowed`) → 421.

### A5.4 Singleton fields

These MUST appear at most once (configurable `singleton_fields`). A second instance → REJECT(`duplicate_field`):

`host, content-length, transfer-encoding, authorization, proxy-authorization, content-type, cookie, expect, connection, upgrade, origin, referer`

### A5.5 Message framing (the anti-smuggling core)

| Present | Rule |
|---|---|
| Neither CL nor TE | Body length = 0. Any octets after the head → REJECT(`trailing_data`). |
| `content-length` only | Value MUST be `1*19DIGIT` with no sign, no whitespace inside, no list (`5, 5` → REJECT(`bad_content_length`)). No leading zeros unless the value is exactly `0`. Overflow beyond u64 or `max_body` → REJECT. Exactly that many body octets MUST follow. Fewer → REJECT(`incomplete_body`). More → REJECT(`trailing_data`). |
| `transfer-encoding` only | Value MUST be exactly the token `chunked` (case-insensitive) and nothing else. Any other coding or list → REJECT(`unsupported_te`) → 501. Body is parsed per §A5.6. |
| Both CL and TE | REJECT(`cl_and_te`). |

A `GET` or `HEAD` request MUST NOT carry framing: a `content-length` or `transfer-encoding` field line on either method, whatever its value (`Content-Length: 0` included), → REJECT(`body_not_allowed`) → 400, at the start of that field line. This is checked after the line's own framing rules above, so a malformed or conflicting framing field on GET keeps its own reason. Many servers ignore a body on GET or HEAD and read its octets as the next request (0.CL desync, Kettle 2025). *(compat: not checked; framing on GET or HEAD follows the table above.)*

### A5.6 Chunked body (strict)

```
chunked-body = *chunk last-chunk CRLF
chunk        = chunk-size CRLF chunk-data CRLF
chunk-size   = %x31-39 *15HEXDIG / %x41-46 *15HEXDIG / %x61-66 *15HEXDIG
               ; 1–16 hex digits, first digit non-zero (no leading zeros)
last-chunk   = "0" CRLF            ; exactly one "0"
```

- chunk-size: 1–16 HEXDIG with no leading zeros. The last chunk is exactly `0`, so `00` → REJECT(`bad_chunk`). Overflow or a running total > `max_body` → REJECT(`body_too_large`).
- Chunk extensions (`;…`) → REJECT(`chunk_ext`). *(compat: `;token` or `;token=token` allowed and discarded, with no whitespace.)*
- Chunk-data MUST be followed by exactly CRLF → otherwise REJECT(`bad_chunk`).
- Trailer fields → REJECT(`trailers`).
- Any octets after the final CRLF → REJECT(`trailing_data`).
- Chunk count > `max_chunk_count` → REJECT(`too_many_chunks`).

### A5.7 Hop-by-hop and dangerous fields

- `connection`: if present, its value MUST be exactly `close` or `keep-alive` (case-insensitive). Anything else, including listing other field names, → REJECT(`bad_connection`). This blocks hop-by-hop stripping attacks that make a proxy remove auth or forwarding headers.
- `upgrade` → REJECT(`upgrade_unsupported`) in v0.1. (WebSocket support is planned for v0.2.)
- `expect` → REJECT(`bad_expect`) → 417, at the start of its value, whatever the value. *(compat: only `100-continue` (case-insensitive) is allowed → otherwise REJECT(`bad_expect`).)* A client waiting for `100 Continue` and a front end that answers it, or forwards the head without its body, disagree on where the next request starts (the vanilla Expect desync, Kettle 2025).
- `te` (the TE field, not `transfer-encoding`): only `trailers` is allowed → otherwise REJECT(`bad_te`) → 400. It's stripped from canonical output.
- **Override headers**, the known access-control bypass vectors, are rejected when present: `x-original-url`, `x-rewrite-url`, `x-http-method-override`, `x-http-method`, `x-method-override` → REJECT(`override_header`).
- **Client-supplied forwarding headers**: `forwarded`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `x-forwarded-port`, `x-real-ip`, `x-client-ip`. Behavior depends on the `client_forwarding` setting:
  - `strip` (default): removed from canonical output. The adopting gateway sets its own.
  - `reject`: REJECT(`forwarding_header`).
  - `preserve`: kept (only for trusted internal hops).

## A6. Canonical form

On `Accept`, the checker emits these canonical octets:

```
canonical = method SP canonical-target SP "HTTP/1.1" CRLF
            "host: " canonical-host CRLF
            *( kept-field-line )
            [ "content-length: " decimal-length CRLF ]
            CRLF
            body
```

- `canonical-target` = the normalized path (§A4.3–A4.4), then `?` and the normalized query if one is present.
- `kept-field-line` = every field except `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `keep-alive`, `proxy-connection`, `trailer`, and stripped forwarding fields. Fields stay in their original relative order. The name is lowercased, followed by `: `, then the value with leading and trailing OWS removed and internal whitespace preserved byte-for-byte.
- `content-length` is emitted if and only if the original request carried CL or TE. Its value is the decoded body length. **Chunked bodies are de-chunked**, so canonical output never contains `transfer-encoding`.
- `body` = the decoded body octets.
- No `connection` field is emitted. Connection management belongs to the adopting gateway.

## A7. Request view (the semantic result)

Alongside the canonical bytes, `Accept` returns a structured view for policy layers:

```
RequestView {
  method:       Method
  host:         CanonicalHost         // host + optional port
  path:         [Segment]             // decoded segments (UTF-8); root is [], a compat trailing slash adds one empty segment
  path_raw:     Bytes                 // canonical encoded path
  query:        [(Name, Option<Value>)] // decoded, order preserved; None for `?a`, Some("") for `?a=`
  query_raw:    Option<Bytes>
  fields:       [(Name, Value)]       // kept fields, lowercase names, in order
  framed:       bool                  // the input carried Content-Length or Transfer-Encoding
  body:         Bytes
}
```

Invariant: `serialize(view) = canonical` (Theorem T5).

## A8. Modes

| Rule | strict | compat |
|---|---|---|
| absolute-form target | reject | accept if authority = Host, converted |
| double encoding `%25XX` | reject | preserve |
| trailing slash | reject | preserve |
| duplicate query names | reject | preserve in order |
| obs-text in field values | reject | preserve |
| chunk extensions | reject | discard |
| `expect` field | reject | `100-continue` only |
| framing (CL or TE) on GET or HEAD | reject | as §A5.5 |

Everything else is identical in both modes. **Both modes MUST satisfy T2 (unambiguity).**

## A9. Out of scope (v0.1)

Responses; pipelined or streamed request sequences (the caller splits connections); TLS; HTTP/2 and HTTP/3; WebSocket upgrades; multipart or body-content inspection; authentication semantics (see the optional mediation module, §B5); cookies beyond the singleton rule.

## A10. Reason codes

A stable enum. New codes may be added. Existing codes MUST NOT change meaning.

| Code | HTTP | Code | HTTP |
|---|---|---|---|
| `leading_whitespace` | 400 | `bad_field_line` | 400 |
| `bad_request_line` | 400 | `space_before_colon` | 400 |
| `method_not_allowed` | 405 | `obs_fold` | 400 |
| `bad_version` | 505 | `bad_field_char` | 400 |
| `bare_lf` / `bare_cr` | 400 | `incomplete_head` | 400 |
| `request_line_too_long` | 414 | `missing_host` / `duplicate_host` | 400 |
| `absolute_form` | 400 | `bad_host` | 400 |
| `unsupported_target_form` | 400 | `host_not_allowed` | 421 |
| `fragment` | 400 | `duplicate_field` | 400 |
| `bad_target_char` | 400 | `bad_content_length` | 400 |
| `bad_percent` | 400 | `cl_and_te` | 400 |
| `encoded_separator` / `encoded_dot` | 400 | `unsupported_te` | 501 |
| `encoded_control` | 400 | `incomplete_body` | 400 |
| `double_encoding` | 400 | `trailing_data` | 400 |
| `bad_utf8` | 400 | `bad_chunk` / `chunk_ext` / `trailers` | 400 |
| `empty_segment` | 400 | `too_many_chunks` | 400 |
| `dot_segment` | 400 | `bad_connection` | 400 |
| `trailing_slash` | 400 | `upgrade_unsupported` | 400 |
| `path_too_deep` | 414 | `bad_expect` | 417 |
| `bad_te` | 400 | `body_not_allowed` | 400 |
| `empty_query` / `empty_param` | 400 | `override_header` | 400 |
| `bad_param_name` | 400 | `forwarding_header` | 400 |
| `duplicate_param` | 400 | `field_line_too_long` / `headers_too_large` / `too_many_headers` | 431 |
| `too_many_params` | 414 | `body_too_large` | 413 |

**Precedence:** when several violations exist, the checker reports the first one its ordered parsing stages meet (CLAUDE.md "Precedence"). The order is defined by the reference implementation, and the corpus pins it.

Inside one field line, the strict-only `expect` and `body_not_allowed` checks come after that line's own rules (singleton, Host, framing value, §A5.7 value rules) and before the limits on its canonical form; an earlier field line's violation comes first, as for any field rule.

## A11. Configuration

```toml
# safereq.toml
mode               = "strict"          # strict | compat
allowed_methods    = ["GET","HEAD","POST","PUT","DELETE","PATCH","OPTIONS"]
allowed_hosts      = []                # empty = any valid host
client_forwarding  = "strip"           # strip | reject | preserve
singleton_fields   = ["host","content-length","transfer-encoding","authorization",
                      "proxy-authorization","content-type","cookie","expect",
                      "connection","upgrade","origin","referer"]

[limits]
max_request_line  = 8192
max_field_line    = 8192
max_header_bytes  = 16384
max_header_count  = 100
max_body          = 10485760
max_path_segments = 64
max_query_params  = 128
max_chunk_count   = 4096
```

---

# Part B: Verified core (Rattle)

## B1. Repository layout

```
safereq/
  SPEC.md                 # this document
  MODULE.bazel            # Rattle assumes a Bazel monorepo
  core/                   # Rattle (verified): parsing, canonicalization, no I/O
    src/lib.rt
    specs/                # AnTT: grammar, Canonical, Check
    proofs/               # AnTT: T1–T7
  mediation/              # Rattle + AnTT (optional, §B5): policy + HMAC tokens
  oracle/                 # Rattle: CLI, thin I/O shell around core::check
  adapters/               # Rattle: sanitizer hop + one HTTP decision service (auth_request, forward_auth, ext_authz http mode)
  corpus/                 # Part D test cases (.bin + case.toml)
  tools/                  # Rattle (Rust dialect): mkreq, corpus runner
  harness/                # Rattle driver + echo origin; Docker Compose for nginx, envoy, haproxy, traefik, caddy
  CLAUDE.md               # build notes; load rattle/antt skills from the Rattle repo
```

## B2. API

```rust
pub struct Profile { /* §A11, validated at construction */ }

pub enum Verdict {
    Accept { canonical: Vec<u8>, view: RequestView },
    Reject { reason: Reason, status: u16, offset: usize },   // offset = first offending octet
}

#[total]
pub fn check(input: &[u8], profile: &Profile) -> Verdict
    ensures { Spec.Check input profile result }
```

- `check` is pure: no I/O, no global state. It's `#[total]`, so it never panics and always terminates.
- Allocation uses ordinary Rattle vector allocation. T7 is not proved yet: a counting-allocator test checks `8 · min(|input|, limits_total) + 64 KiB` on inputs built to make the checker allocate (README "Proof status").
- The trusted I/O shell (oracle, adapters) is kept small and outside the proof boundary.

## B3. Spec objects (AnTT)

- `Grammar.Accepts profile input parse` is a relational definition of §A3–A5 that yields a `Parse`.
- `Canonical.Path p`, `Canonical.Query q`, `Canonical.Host h` encode §A4–A5.3.
- `Serialize view : Bytes` encodes §A6.
- `Spec.Check input profile v`:
  - `v = Accept{c, view}` ⇔ ∃! parse. `Grammar.Accepts profile input parse` ∧ `view = Normalize parse` ∧ `c = Serialize view`
  - `v = Reject{r,…}` ⇔ ¬∃ parse. `Grammar.Accepts profile input parse`, and `r` is the first violation per §A10's precedence.

## B4. Theorems

| ID | Statement | Priority |
|---|---|---|
| **T1 Safety** | `check` is memory-safe, panic-free and terminates for all `input`, `profile`. *(Provided by `#[total]` plus Rattle's backend theorem.)* | Must, first |
| **T2 Unambiguity** | For all inputs, `Grammar.Accepts profile input p1 ∧ Grammar.Accepts profile input p2 ⇒ p1 = p2` | Must (hardest) |
| **T3 Canonical path/host** | `Accept{_, v}` ⇒ `Canonical.Path v.path_raw ∧ Canonical.Host v.host` | Must |
| **T4 Canonical query** | `Accept{_, v}` ⇒ `Canonical.Query v.query_raw`, and the duplicate policy holds | Must |
| **T5 Round-trip** | `Accept{c, v}` ⇒ `c = Serialize v ∧ check c = Accept{c, v}` | Must |
| **T6 Framing exactness** | `Accept{_, v}` ⇒ the body boundary is uniquely determined by the input. No accepted input admits two body lengths under any RFC 9112-conformant framing reading. | Must |
| **T7 Bounded** | Allocation ≤ `k · min(|input|, limits_total)` for a constant `k` | Should |
| T8 Mediation | (optional module) `Forward ⇒ PublicRoute ∨ (ValidToken ∧ Permits)` | Later |
| T9 Token | (optional module) HMAC-SHA256 per FIPS 180-4 / FIPS 198-1, plus expiry and audience | Later |

**Not provable in Rattle today (track as tested-only):** constant-time comparison (T9), liveness of the I/O shell, and the correctness of FFI-based adapters.

## B5. Optional mediation module (v0.2+)

```rust
#[total]
pub fn decide(view: &RequestView, policy: &Policy, now: u64) -> Decision   // Forward | Deny{status}
```

- `Policy` is an ordered allowlist of `(method set, canonical path prefix, requirement)`, where requirement = `Public | Token { aud, roles }`. Default deny.
- Tokens are HMAC-SHA256 signed, verified only (never issued) by the core, and stripped before forwarding.

---

# Part C: Oracle and conformance

## C1. CLI

```
safereq check  [--profile safereq.toml] [--mode strict|compat] [FILE|-]   # one request
safereq corpus [--profile ...] DIR                                         # run a corpus, report pass/fail
safereq version
```

**`check` output (stdout, one JSON object):**

```json
{
  "safereq": "0.1",
  "mode": "strict",
  "verdict": "accept",
  "canonical_b64": "R0VUIC9hcGkvdjEvdXNlcnMgSFRUUC8xLjENCmhvc3Q6IGV4YW1wbGUuY29tDQoNCg==",
  "view": {
    "method": "GET",
    "host": "example.com",
    "path": ["api", "v1", "users"],
    "query": [],
    "fields": [],
    "body_len": 0
  }
}
```

```json
{ "safereq": "0.1", "mode": "strict", "verdict": "reject",
  "reason": "cl_and_te", "status": 400, "offset": 61 }
```

**Exit codes:** `0` accept, `1` reject, `2` usage or config error, `3` internal error (should be unreachable by T1).

## C2. Corpus format

```
corpus/
  smuggling/
    SMG-001-cl-te/
      request.bin        # exact octets
      case.toml
      canonical.bin      # only for expected accept
```

```toml
id        = "SMG-001"
title     = "Content-Length and Transfer-Encoding both present"
mode      = ["strict", "compat"]     # modes where the expectation holds
expect    = "reject"                 # accept | reject
reason    = "cl_and_te"              # required if reject
refs      = ["CWE-444", "RFC 9112 §6.3"]
tags      = ["smuggling", "framing"]
```

Request files are binary. Authors write them with a helper (`tools/mkreq`) that turns an escaped string (`\r\n`, `\x00`) into octets, so CRLFs are never mangled by editors or git (`.gitattributes`: `*.bin binary`).

## C3. Differential harness

For each target (nginx, Envoy, HAProxy, Traefik, Caddy, at pinned versions and default configs, in Docker):

1. Send every corpus request plus fuzzer-generated mutations through the target to an echo origin that records the exact bytes received.
2. Compare the result with the oracle verdict:
   - **Over-accept:** the oracle rejects, but the target forwards. Record what it forwarded.
   - **Divergent interpretation:** both accept, but the target's forwarded request ≠ the oracle's canonical form in method, path, query, framing or Host. **This is the high-value class.**
   - **Over-reject:** the target rejects what the oracle accepts. That's a compatibility note, not a vulnerability.
3. Output a per-target report. Exploitable findings follow responsible disclosure before publication.

Reusing HTTP Garden's container setup is preferred if its license permits. Check before forking.

## C4. Conformance levels (for vendors)

| Level | Requirement |
|---|---|
| **Exunique-Strict Reject-Conformant** | The implementation rejects every corpus case the oracle rejects in strict mode |
| **Exunique-Strict Conformant** | The above, plus for every accepted case, the request the implementation forwards equals the oracle's canonical form, byte for byte |
| **Exunique-Compat Conformant** | Same as above, in compat mode |

---

# Part D: Starter corpus (v0.1)

Notation: `\r\n` is CRLF. `H` = `Host: example.com\r\n`. Expectations are strict mode unless noted.

## D1. Baseline accepts

| ID | Request (abridged) | Expect | Canonical notes |
|---|---|---|---|
| BAS-001 | `GET / HTTP/1.1\r\nH\r\n` | accept | `host: example.com` |
| BAS-002 | `GET /api/v1/users?id=7&sort=asc HTTP/1.1\r\nH\r\n` | accept | query order preserved |
| BAS-003 | `POST /login HTTP/1.1\r\nH Content-Length: 5\r\n\r\nhello` | accept | `content-length: 5` |
| BAS-004 | `POST /up HTTP/1.1\r\nH Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n` | accept | de-chunked → `content-length: 5` |
| BAS-005 | `GET /%7Euser/%41bc HTTP/1.1\r\nH\r\n` | accept | path → `/~user/Abc` |
| BAS-006 | `GET /caf%c3%a9 HTTP/1.1\r\nH\r\n` | accept | path → `/caf%C3%A9` (uppercase hex) |
| BAS-007 | `GET / HTTP/1.1\r\nHOST: Example.COM\r\n\r\n` | accept | `host: example.com` |
| BAS-008 | `GET / HTTP/1.1\r\nH X-Forwarded-For: 1.2.3.4\r\n\r\n` | accept | XFF stripped (`client_forwarding=strip`) |
| BAS-009 | `GET / HTTP/1.1\r\nH Accept:   text/html  \r\n\r\n` | accept | `accept: text/html` |
| BAS-010 | `GET / HTTP/1.1\r\nH Connection: keep-alive\r\n\r\n` | accept | connection removed |

## D2. Smuggling and framing

| ID | Shape | Expect |
|---|---|---|
| SMG-001 | CL + TE both present | `cl_and_te` |
| SMG-002 | `Content-Length: 5` twice | `duplicate_field` |
| SMG-003 | `Content-Length: 5, 5` | `bad_content_length` |
| SMG-004 | `Content-Length: +5` | `bad_content_length` |
| SMG-005 | `Content-Length: 05` | `bad_content_length` |
| SMG-006 | `Transfer-Encoding: chunked, identity` | `unsupported_te` |
| SMG-007 | `Transfer-Encoding: xchunked` | `unsupported_te` |
| SMG-008 | `Transfer-Encoding : chunked` (space before colon) | `space_before_colon` |
| SMG-009 | TE header continued via obs-fold | `obs_fold` |
| SMG-010 | bare LF line endings in head | `bare_lf` |
| SMG-011 | chunk size `5;ext=1` | `chunk_ext` (compat: accept) |
| SMG-012 | chunk data followed by LF only | `bad_chunk` |
| SMG-013 | trailer field after last chunk | `trailers` |
| SMG-014 | extra request after body (`…0\r\n\r\nGET /admin…`) | `trailing_data` |
| SMG-015 | CL shorter than body | `trailing_data` |
| SMG-016 | chunk size `00005` | `bad_chunk` |
| SMG-017 | chunk size 17 hex digits | `bad_chunk` |
| SMG-018 | `Content-Length: 99999999999999999999` | `bad_content_length` |
| SMG-019 | leading CRLF before request line | `leading_whitespace` |
| SMG-020 | two SP between method and target | `bad_request_line` |
| SMG-022 | `GET` with `Content-Length: 5` and a 5-octet body | `body_not_allowed` (compat: accept) |
| SMG-023 | `GET` with `Content-Length: 0` | `body_not_allowed` (compat: accept) |
| SMG-024 | `HEAD` with `Transfer-Encoding: chunked` | `body_not_allowed` (compat: accept) |

## D3. Path normalization and access-control bypass

| ID | Target | Expect | Ref |
|---|---|---|---|
| PTH-001 | `/admin//users` | `empty_segment` | Portainer CVE-2026-72533 class |
| PTH-002 | `/public/../admin` | `dot_segment` | |
| PTH-003 | `/public/./admin` | `dot_segment` | |
| PTH-004 | `/public/%2e%2e/admin` | `encoded_dot` | |
| PTH-005 | `/admin%2fusers` | `encoded_separator` | |
| PTH-006 | `/admin%5cusers` | `encoded_separator` | |
| PTH-007 | `/public/%252e%252e/admin` | `double_encoding` | |
| PTH-008 | `/admin;/users` | `bad_target_char` | Tomcat-style path params |
| PTH-009 | `/public/..;/admin` | `bad_target_char` | |
| PTH-010 | `/%c0%ae%c0%ae/admin` | `bad_utf8` | overlong dot |
| PTH-011 | `/admin%00.html` | `encoded_control` | |
| PTH-012 | `/admin/` | `trailing_slash` (compat: accept) | |
| PTH-013 | `/admin\users` (literal backslash) | `bad_target_char` | |
| PTH-014 | `/admin#frag` | `fragment` | |
| PTH-015 | `http://evil.com/admin` with Host example.com | `absolute_form` (compat: reject, authority ≠ Host) | Host confusion |
| PTH-016 | `http://example.com/admin` with Host example.com | `absolute_form` (compat: accept → `/admin`) | |
| PTH-017 | `/%41dmin` | accept → `/Admin` | normalization |
| PTH-018 | `*` with OPTIONS | `unsupported_target_form` | |

## D4. Query parameters

| ID | Query | Expect | Ref |
|---|---|---|---|
| QRY-001 | `?SAMLRequest=a&SAML%52equest=b` | `bad_param_name` | Keycloak CVE-2026-117691 class |
| QRY-002 | `?role=user&role=admin` | `duplicate_param` (compat: accept) | HTTP parameter pollution |
| QRY-003 | `?a=1&&b=2` | `empty_param` | |
| QRY-004 | `?a=1;b=2` | `bad_target_char` | `;` separator confusion |
| QRY-005 | `?` (empty) | `empty_query` | |
| QRY-006 | `?next=%2Fadmin` | accept, value decoded to `/admin` in view, raw stays `%2F` | encoded separator allowed in **values** |
| QRY-007 | `?q=a+b` | accept, `+` literal | |
| QRY-008 | `?q=%zz` | `bad_percent` | |

## D5. Headers, Host and override vectors

| ID | Shape | Expect |
|---|---|---|
| HDR-001 | no Host | `missing_host` |
| HDR-002 | two Host headers | `duplicate_host` |
| HDR-003 | `Host: user@example.com` | `bad_host` |
| HDR-004 | `Host: example.com.` | `bad_host` |
| HDR-005 | `Host: 010.0.0.1` | `bad_host` |
| HDR-006 | `Host: [2001:DB8::1]` (uppercase) | `bad_host` |
| HDR-007 | `X-Original-URL: /admin` | `override_header` |
| HDR-008 | `X-HTTP-Method-Override: DELETE` | `override_header` |
| HDR-009 | `Connection: close, Authorization` | `bad_connection` |
| HDR-010 | `Upgrade: websocket` | `upgrade_unsupported` |
| HDR-011 | header value containing `\x00` | `bad_field_char` |
| HDR-012 | header value with octet `\xC3\xA9` | `bad_field_char` (compat: accept) |
| HDR-013 | 101 headers | `too_many_headers` |
| HDR-014 | `Expect: 200-ok` | `bad_expect` |
| HDR-015 | two Authorization headers | `duplicate_field` |
| HDR-016 | method `get` (lowercase) | `method_not_allowed` |
| HDR-017 | method `TRACE` | `method_not_allowed` |
| HDR-018 | `HTTP/1.0` | `bad_version` |
| HDR-019 | `GET` with `Expect: 100-continue` | `bad_expect` (compat: accept) |

## D6. Idempotence checks

For every accept case: feeding `canonical.bin` back into `check` MUST return `accept` with identical canonical bytes (T5). The corpus runner performs this automatically.

---

## Open questions for v0.2

1. Should query *names* permit a restricted percent-encoding for non-ASCII names, or stay unreserved-only?
2. WebSocket `Upgrade`, with a canonical handshake subset.
3. A streaming mode for large bodies (canonical head first, body passthrough with verified framing).
4. An HTTP/2 → canonical HTTP/1.1 mapping profile.
5. An optional `path_case = fold` policy for case-insensitive backends (IIS, Windows-hosted apps).
6. Precedence rules for multiple violations: currently pinned by the reference implementation. Should they be specified normatively?
7. Whether `cookie` stays a singleton, or a canonical merge rule (`; `-joined) is preferable for compatibility.
