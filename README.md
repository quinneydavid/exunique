# ∃! Exunique

*There exists exactly one:* under its strict profile, every request Exunique accepts has exactly one reading.

A formally verified HTTP/1.1 request checker. `check(input, profile)` either accepts one request and returns
its canonical form, or rejects it with a reason code and the octet offset where checking stopped. It is written in
[Rattle](https://github.com/anthropics/rattle), with specs and proofs in AnTT. [SPEC.md](SPEC.md) is the
specification. Exunique was called SafeReq while it was built; the command-line tool, binaries and Bazel targets
still use the name `safereq`.

Created and directed by David Quinney; much of the code, specifications and proofs were written by AI
coding agents. Exunique is a research prototype, open source under the [Apache License 2.0](LICENSE) (see
[NOTICE](NOTICE); to cite it, see [CITATION.cff](CITATION.cff)). It is not audited, and Rattle itself is a research
preview: do not deploy it in production.

## Status and limits

- A research prototype: not independently audited, not benchmarked, not for production. Rattle is itself a
  research preview (x86-64 Linux only).
- HTTP/1.1 only. HTTP/2 and HTTP/3, TLS and body contents are out of scope.
- The strict profile deliberately refuses some legitimate requests (a trailing slash, for one); compat mode is
  looser. Measure it against your own traffic.
- Some published desync attacks use shapes Exunique accepts today, such as a plain `Expect: 100-continue` or a
  body on GET.
- Only the sanitizer hop sees the raw bytes, so only it stops request smuggling; the decision service judges a
  head rebuilt from what the gateway passes on.

## The problem

A request usually passes through several HTTP parsers on its way in: a CDN, a load balancer, a gateway, the
application server. Each is lenient in its own way, and when two of them read the same bytes differently, an
attacker can have the front end check one request while the back end runs another:

- **Request smuggling.** A request with both `Content-Length` and `Transfer-Encoding`, or a malformed length, gets
  a different body length in each parser. The leftover bytes become a hidden second request on the back-end
  connection.
- **Path confusion.** `/public/%2e%2e/admin`, `/public/..;/admin`, `/admin//users`: a proxy that allows
  `/public/*` passes them, and a server that decodes or normalizes differently serves `/admin`.
- **Header ambiguity.** Two `Host` fields, a space before the colon, a folded line, `X-Original-URL`: one parser
  takes the first value, another the last, a third ignores the field.

Each new variant is usually fixed one parser at a time, after it's found. Exunique instead goes after the root
cause: it accepts only requests that have exactly one reading under a deliberately strict profile of RFC 9112,
refuses everything else, and forwards only its own canonical re-serialization, never the original bytes. That an
accepted request has one parse under the profile's grammar is proved, not tested, and so is the stronger
property that matters between parsers: every framing reading RFC 9112 permits (as modelled in
`core/specs/Rfc9112.antt`) finds the same end of the request. Agreement with any particular deployed server is a
separate question, which the differential harness tests.

```
$ printf 'GET /public/%%2e%%2e/admin HTTP/1.1\r\nHost: example.com\r\n\r\n' | safereq check -
{"safereq":"0.1","mode":"strict","verdict":"reject","reason":"encoded_dot","status":400,"offset":12}

$ printf 'GET /%%7Euser/%%41bc HTTP/1.1\r\nHOST: Example.COM\r\n\r\n' | safereq check -
{"safereq":"0.1","mode":"strict","verdict":"accept","canonical_b64":"R0VUIC9+dXNlci9BYmMgSFRUUC8xLjENCmhvc3Q6IGV4YW1wbGUuY29tDQoNCg==", ...}
```

The second request's canonical form is `GET /~user/Abc HTTP/1.1`, `host: example.com`: unreserved escapes
decoded, names and host lowercased. Checking it again gives the same bytes.

## Why Rattle and AnTT

A request checker sits on the hot path of every service, and a bug in it is a vulnerability. It needs native
speed with no runtime, and proofs that cover the code that actually runs rather than a model of it.

- **Proofs reach the executable.** Rattle's verified backends carry each function's proved contract down to the
  x86-64 binary, so the theorems are carried to the bytes that run. Still trusted: Rattle's front end (source to
  its intermediate form), its proof kernel and its machine model; see Rattle's threat model.
- **Code and proof in one place.** Contracts sit on the functions they describe, and `bazel build` fails when any
  proof breaks, so behaviour can't drift away from its proof.
- **Safety by default.** Every function in `core/` is `#[total]`: memory-safe, panic-free and proved to
  terminate (T1).
- **Built for proofs written with AI.** Rattle is designed so that capable models write the proofs and its kernel
  decides. Exunique's proofs were written that way, by AI models, then checked by Rattle;
  deliberately broken changes made during development were refused. A reader still has to check that the specs
  (also AI-written) say what they mean.
- **Systems speed.** Rust-like code compiles to native x86-64 with no garbage collector. Exunique's throughput
  and latency under proxy workloads have not been benchmarked.

Verified parsers and compilers have a long history: EverParse (F*/Low*) proves binary-format parsers, CompCert
is a verified C compiler, and Verus (deductive) and Kani (bounded model checking) check Rust. Each draws its trust
boundary differently. Rattle offered a convenient combination for this experiment: systems code, contracts and
machine-checked proofs in one language, with a verified backend to x86-64. We have not shown that another
toolchain could not do the same.

The cost: Rattle is a research preview (unmaintained, unaudited, x86-64 Linux only, no TLS or HTTP/2), and its
socket I/O has no functional contracts. Exunique therefore keeps the parsing and canonicalization in the pure
`check()` function, which does no I/O, and keeps the I/O shells thin.

## Proof status (SPEC.md §B4)

| Theorem | Status | Where |
|---|---|---|
| T1 Safety: memory-safe, panic-free, terminates | Proved | every `core/` function is `#[total]` |
| T2 Unambiguity: at most one parse | Proved | `core/proofs/Unambiguity.antt` |
| §B3 `check` accepts exactly what `Accepts` allows (both directions), for a validated profile (`ProfileOk`, which `Profile::new` guarantees) | Proved | `check`'s contract, `core/proofs/Reject.antt` |
| A rejection's HTTP status is §A10's for its reason | Proved | `check`'s third Reject conjunct, `status_of` in `core/specs/Code.antt` |
| Every proper prefix of an accepted request is rejected at its end under the same valid profile | Proved | `check`'s second Reject conjunct in `core/src/lib.rt`, `core/proofs/Prefix.antt` |
| T3 Canonical path and host | Proved | `check`'s contract |
| T4 Canonical query, duplicate policy | Proved | `check`'s contract |
| T5 Round-trip: `c = Serialize v` and `check c = Accept{c, v}` | Proved | `core/proofs/RoundTrip.antt` |
| T6 Framing exactness under any RFC 9112 reading, as modelled by `Reads` | Proved | `core/specs/Rfc9112.antt` (the model), `core/proofs/Framing9112.antt` |
| T7 Bounded allocation | **Tested, not proved** | `tools/allocbound` |
| T8 Mediation, both directions, and stripping of `authorization` fields | Proved | `decide` in `mediation/src/lib.rt`, `mediation/proofs/Lib.antt` |
| T9 SHA-256, HMAC-SHA256, HS256 verification, dates and audience | Proved | `mediation/specs/{Sha,Token,Access}.antt`, `mediation/proofs/Lib.antt` |
| T9 Constant-time signature comparison | **Not proved, not measured** | The comparison has no early exit (all 32 octets, bitwise AND; see `token.rt`), and `signature_positions` checks a mismatch at each position is refused. Timing itself is outside what Rattle can prove (SPEC.md §B4). |

The proofs rest on no axioms of their own. The trusted base is Rattle (its front end, kernel, machine model and
library; Rattle's own threat model lists them) and the specs in `core/specs/` and `mediation/specs/`, which say what the theorems mean. `Rfc9112.antt` is this project's model of what
RFC 9112 lets a recipient do. CI installs a prebuilt Rattle (`tools/dev/fetch-rattle.sh`), which reuses Rattle's
pre-checked library and logic proofs (`--define checked=take`); Exunique's own proofs are checked on every build.
The SHA-256 and HMAC specs are this project's definitions, written from FIPS 180-4 and 198-1, not a certified
implementation.

**The gap, T7.** Rattle's `Vec` contracts say what a `Vec` holds but not how many bytes each call asks the
allocator for, so no proof can sum `check()`'s allocations (requested upstream as
[anthropics/rattle#1469](https://github.com/anthropics/rattle/issues/1469)). Until they do, `tools/allocbound` runs `check()`
under a counting allocator on inputs built to make it allocate (largest bodies, 4096 chunks, the widest head,
inputs far over the limits), and fails if any run takes more than `8 * min(|input|, limits_total) + 64 KiB`.
Measured: about 2 bytes per body octet with Content-Length, 4 when chunked, 9 for a full head, and under 1 KiB
for each of the oversized inputs tested.

**What a rejection says.** The Reject arm proves that no parse of the input is accepted, and that the offset is
the input's end whenever some extension would be. It does not prove that the reason code names the rule that was
broken, nor the offset otherwise (the status is proved to match the reason): the corpus tests those (every Part D case pins its reason). Precedence among
several violations (§A10) is, by the spec, "defined by the reference implementation, and the corpus pins it".

**The RFC 9112 model.** `Reads` is deliberately broader than RFC 9112 where that only adds readings (a stronger
T6): bare LF in chunk lines, chunk extensions checked only by their first octet, trailers as any lines, the
coding name of a transfer-coding found by splitting on commas (a quoted comma in a parameter is not modelled;
Exunique accepts only `chunked`), and an obs-fold kept with its indentation. One place to know: it reads an empty
framing field (`Content-Length:` with no value) as absent; Exunique itself refuses such a field.

## Optional mediation (§B5)

`//mediation:safereq_mediation` is a pure library. Construct a policy with `Policy::new(rules, key)`
using at least 32 key octets. After `check` accepts, call `decide(&view, &policy, now)` with Unix seconds.
The first matching method and decoded segment prefix selects either a public route or HS256 JWT
verification with audience and role checks. Unmatched requests are denied.

On `Decision::Forward { view }`, send **only `serialize(&view)` from this decision**. The original
accepted bytes may still contain credentials. On denial use `status` and `reason.code()`.
The adapters do not invoke this optional step.

## Build and test

    git submodule update --init
    tools/dev/fetch-rattle.sh   # the pinned prebuilt Rattle compiler (checked SHA-256 sums), and Bazelisk
    make test                   # bazel build //... (all proofs) && bazel test //... (unit tests, corpus, allocbound)

Rattle publishes no compiler binaries: `fetch-rattle.sh` installs the community rattleup build of the pinned
commit. To build the compiler yourself instead (hours; 32 GiB RAM), run `./bootstrap.sh` in
`third_party/rattle/rattle`. Rattle runs on x86-64 Linux only.

## Use

    bazel run //oracle:safereq -- check request.bin
    bazel run //oracle:safereq -- corpus corpus/

### Sanitizer hop

A reverse-proxy hop in front of an origin. It reads one request per connection, sends the origin exactly the
canonical bytes of an accepted request, and answers a rejected one itself (status and reason code) without
connecting to the origin:

    bazel run //adapters/sanitizer:safereq_sanitizer -- --listen 127.0.0.1:8080 --upstream 127.0.0.1:8081

Options: `--profile FILE`, `--mode strict|compat`, `--max-connections N` (256), `--client-timeout SECS` (10),
`--upstream-timeout SECS` (60), `--request-timeout SECS` (30, the whole request). Terminate TLS in front of it. The hop does no HTTP framing of its own: it reads
until `check()` gives a verdict, and waits for more octets only while the rejection offset equals the end of what
has arrived (a necessary condition for a longer input to be accepted, not a promise that it will be). The prefix proof guarantees that every proper prefix of an accepted request is rejected at its
end. The corpus runner also tests this on every accepted case. The hop's I/O is memory-safe Rattle (Rust
dialect), with no functional proofs. See SPEC.md's Languages table.

### Decision service

One HTTP/1.1 service that gateways ask before forwarding a request. It answers 200 to allow and denies with the
reason code (body and `x-safereq-reason`; the real status in `x-safereq-status`):

    bazel run //adapters/authz:safereq_authz -- --listen 127.0.0.1:9000 [--profile FILE] [--mode strict|compat]

It first runs `check()` on the auth request itself (compat, forwarding fields kept, the gateway's framing fields
removed), then rebuilds a request head from the metadata the gateway passes (method, URI, host and the
other forwarded fields), without the gateway's own fields, and checks that with
your profile. Each gateway has an endpoint:

| Gateway | Endpoint | It must send | Deny status |
|---|---|---|---|
| nginx `auth_request` | `/nginx` | `X-Original-Method $request_method`, `X-Original-URI $request_uri`, `Host $http_host`, `proxy_http_version 1.1`, `proxy_pass_request_body off`, `Content-Length ""` | 403 (nginx also accepts 401; this adapter uses 403) |
| Traefik `forwardAuth`, Caddy `forward_auth` | `/forward-auth` | `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host` (both send these; Traefik: `trustForwardHeader` false, so a client can't set them) | the reason's own |
| Envoy `ext_authz` (HTTP service) | `/envoy` + the original path (`path_prefix: /envoy`) | all request headers (`allowed_headers` matching everything) | the reason's own |

What the decision tier can't see: framing (§A5.5–A5.6, it needs the octets; the gateway has already framed the
request) and how the gateway itself rewrites what it forwards. Put the sanitizer hop behind the gateway for those.
A minimal nginx setup, tested with nginx 1.30 (the configs in `harness/gateways/` are plain reverse proxies for
the differential harness, not decision-service examples):

```nginx
location / {
    auth_request /_exunique;
    proxy_pass http://127.0.0.1:8081;          # your app
}
location = /_exunique {
    internal;
    proxy_pass http://127.0.0.1:9000/nginx;    # safereq_authz --listen 127.0.0.1:9000
    proxy_http_version 1.1;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header Host $http_host;
}
```

### Differential harness

`harness/` sends the corpus, plus generated mutations, through pinned versions of nginx, Envoy, HAProxy,
Traefik and Caddy with minimal reverse-proxy configurations, and compares what each forwards with `check()`'s verdict (SPEC.md §C3–C4). See
[harness/README.md](harness/README.md).
