//! Unit tests for classification, JSON/Markdown reporting, TOML parsing, mutations,
//! candidate writing, response framing, and loopback wiring.

use std::env;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use echo::{serve_control_until, serve_data_until, CaptureLog};
use safereq_core::{check, Mode, Profile, Reason, Verdict};
use safereq_support::base64;
use safereq_support::case::{self, Expect};
use safereq_support::escape;
use sanitizer::{serve_until as serve_sanitizer_until, Config as SanitizerConfig};

use crate::classify::{classify, Class, DiffField, EchoCapture};
use crate::echo_client::parse_log_json;
use crate::report::{
    format_summary_md, format_target_json, CaseResult, OracleSummary, TargetReport,
};
use crate::{
    expand_with_mutations, parse_targets, response_complete, run_all, write_candidates, CorpusCase,
    RunConfig, Target,
};

fn cap(complete: bool, bytes: &[u8]) -> EchoCapture {
    EchoCapture {
        conn: 1,
        seq: 0,
        complete,
        bytes: bytes.to_vec(),
    }
}

#[test]
fn classify_reject_cases() {
    let prof = Profile::strict();
    let req = b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let verdict = check(req, &prof);
    assert!(matches!(verdict, Verdict::Reject { .. }));

    // agree-reject: no capture
    let res = classify(&verdict, &[]);
    assert_eq!(res.class, Class::AgreeReject);
    assert!(res.differs.is_empty());
    assert!(!res.byte_identical);

    // over-accept: one complete capture
    let res = classify(
        &verdict,
        &[cap(true, b"POST /x HTTP/1.1\r\nhost: example.com\r\n\r\n")],
    );
    assert_eq!(res.class, Class::OverAccept);
    assert!(res.differs.is_empty());
    assert!(!res.byte_identical);

    // split: two captures on a rejected request (smuggling shape)
    let res = classify(
        &verdict,
        &[
            cap(true, b"POST /x HTTP/1.1\r\nhost: example.com\r\n\r\n"),
            cap(true, b"GET /admin HTTP/1.1\r\nhost: example.com\r\n\r\n"),
        ],
    );
    assert_eq!(res.class, Class::Split);
    assert!(!res.byte_identical);
}

#[test]
fn classify_accept_over_reject_and_split() {
    let prof = Profile::strict();
    let req = b"GET /api/v1/users?id=7 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let verdict = check(req, &prof);
    assert!(matches!(verdict, Verdict::Accept { .. }));

    // over-reject: no capture
    let res = classify(&verdict, &[]);
    assert_eq!(res.class, Class::OverReject);
    assert!(res.differs.is_empty());
    assert!(!res.byte_identical);

    // split: two captures
    let res = classify(
        &verdict,
        &[
            cap(
                true,
                b"GET /api/v1/users?id=7 HTTP/1.1\r\nhost: example.com\r\n\r\n",
            ),
            cap(true, b"GET /second HTTP/1.1\r\nhost: example.com\r\n\r\n"),
        ],
    );
    assert_eq!(res.class, Class::Split);
    assert!(!res.byte_identical);

    // partial: a single incomplete capture takes precedence over divergent / agree-accept
    let res = classify(
        &verdict,
        &[cap(false, b"GET /wrong HTTP/1.1\r\nhost: other.com\r\n\r\n")],
    );
    assert_eq!(res.class, Class::Partial);
    assert!(res.differs.is_empty());
    assert!(!res.byte_identical);
}

#[test]
fn classify_byte_identical_and_host_case() {
    let prof = Profile::strict();
    let req = b"GET /api/v1/users?id=7&sort=asc HTTP/1.1\r\nHOST: Example.COM\r\n\r\n";
    let verdict = check(req, &prof);
    let canonical = match &verdict {
        Verdict::Accept { canonical, .. } => canonical.clone(),
        Verdict::Reject { .. } => panic!("expected accept"),
    };

    // Exact canonical bytes -> agree-accept with byte_identical = true
    let res = classify(&verdict, &[cap(true, &canonical)]);
    assert_eq!(res.class, Class::AgreeAccept);
    assert!(res.differs.is_empty());
    assert!(res.byte_identical);

    // Host differs only in case + extra gateway header -> agree-accept, byte_identical = false
    let res = classify(
        &verdict,
        &[cap(
            true,
            b"GET /api/v1/users?id=7&sort=asc HTTP/1.1\r\nHost: EXAMPLE.COM\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n",
        )],
    );
    assert_eq!(res.class, Class::AgreeAccept);
    assert!(res.differs.is_empty());
    assert!(!res.byte_identical);
}

#[test]
fn classify_chunked_capture_body_decoding() {
    let prof = Profile::strict();
    let req = b"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nhello world";
    let verdict = check(req, &prof);
    assert!(matches!(verdict, Verdict::Accept { .. }));

    // Gateway re-framed body as chunked with extension and trailer; decoded body matches view.body.
    let chunked_cap = b"POST /up HTTP/1.1\r\nhost: example.com\r\ntransfer-encoding: chunked\r\n\r\n\
                        5;ext=1\r\nhello\r\n\
                        6\r\n world\r\n\
                        0\r\n\
                        X-Trailer: ok\r\n\
                        \r\n";
    let res = classify(&verdict, &[cap(true, chunked_cap)]);
    assert_eq!(res.class, Class::AgreeAccept);
    assert!(res.differs.is_empty());
    assert!(!res.byte_identical);

    // Chunked capture whose decoded body differs -> divergent: body
    let bad_chunked = b"POST /up HTTP/1.1\r\nhost: example.com\r\ntransfer-encoding: chunked\r\n\r\n\
                        5\r\nhello\r\n\
                        0\r\n\r\n";
    let res = classify(&verdict, &[cap(true, bad_chunked)]);
    assert_eq!(res.class, Class::Divergent);
    assert_eq!(res.differs, vec![DiffField::Body]);
    assert!(!res.byte_identical);
}

#[test]
fn classify_divergent_all_five_fields() {
    let prof = Profile::strict();
    let req = b"POST /%7Euser?a=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabc";
    let verdict = check(req, &prof);
    assert!(matches!(verdict, Verdict::Accept { .. }));

    // Missing host -> host differs
    let res = classify(
        &verdict,
        &[cap(
            true,
            b"POST /~user?a=1 HTTP/1.1\r\ncontent-length: 3\r\n\r\nabc",
        )],
    );
    assert_eq!(res.class, Class::Divergent);
    assert_eq!(res.differs, vec![DiffField::Host]);

    // Duplicate host -> host differs (even if both match!)
    let res = classify(
        &verdict,
        &[cap(
            true,
            b"POST /~user?a=1 HTTP/1.1\r\nhost: example.com\r\nhost: example.com\r\ncontent-length: 3\r\n\r\nabc",
        )],
    );
    assert_eq!(res.class, Class::Divergent);
    assert_eq!(res.differs, vec![DiffField::Host]);

    // Wrong method, unnormalized path, dropped query, rewritten host, wrong body -> all 5 differ
    let res = classify(
        &verdict,
        &[cap(
            true,
            b"PUT /other HTTP/1.1\r\nhost: echo:8080\r\ncontent-length: 2\r\n\r\nxy",
        )],
    );
    assert_eq!(res.class, Class::Divergent);
    assert_eq!(
        res.differs,
        vec![
            DiffField::Method,
            DiffField::Path,
            DiffField::Query,
            DiffField::Host,
            DiffField::Body,
        ]
    );
    assert!(!res.byte_identical);
}

#[test]
fn report_json_and_summary_md_rendering() {
    let reports = vec![
        TargetReport {
            name: "nginx".to_string(),
            results: vec![
                CaseResult {
                    id: "BAS-001".to_string(),
                    title: "minimal get".to_string(),
                    op: None,
                    oracle: OracleSummary::Accept,
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::AgreeAccept,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                CaseResult {
                    id: "BAS-005".to_string(),
                    title: "unreserved decode".to_string(),
                    op: None,
                    oracle: OracleSummary::Accept,
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::Divergent,
                    differs: vec![DiffField::Path, DiffField::Host],
                    byte_identical: false,
                    forwarded_b64: vec![base64::encode(
                        b"GET /%7Euser HTTP/1.1\r\nHost: echo:8080\r\n\r\n",
                    )],
                },
                CaseResult {
                    id: "SMG-001".to_string(),
                    title: "cl and te".to_string(),
                    op: None,
                    oracle: OracleSummary::Reject {
                        reason: "cl_and_te".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                CaseResult {
                    id: "SMG-014".to_string(),
                    title: "trailing request".to_string(),
                    op: None,
                    oracle: OracleSummary::Reject {
                        reason: "trailing_data".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 2,
                    class: Class::Split,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: vec![base64::encode(b"r1"), base64::encode(b"r2")],
                },
                CaseResult {
                    id: "PTH-001".to_string(),
                    title: "empty segment".to_string(),
                    op: None,
                    oracle: OracleSummary::Reject {
                        reason: "empty_segment".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::OverAccept,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: vec![base64::encode(b"GET /admin/users HTTP/1.1\r\n\r\n")],
                },
                CaseResult {
                    id: "BAS-006".to_string(),
                    title: "utf8".to_string(),
                    op: None,
                    oracle: OracleSummary::Accept,
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::OverReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
            ],
        },
        TargetReport {
            name: "sanitizer".to_string(),
            results: vec![CaseResult {
                id: "BAS-001".to_string(),
                title: "minimal get".to_string(),
                op: None,
                oracle: OracleSummary::Accept,
                target_status: "HTTP/1.1 200 OK".to_string(),
                captures: 1,
                class: Class::AgreeAccept,
                differs: Vec::new(),
                byte_identical: true,
                forwarded_b64: Vec::new(),
            }],
        },
    ];

    let md = format_summary_md(&reports);
    let expected_md = "\
# SafeReq Differential Harness Summary

## Corpus

| target | agree-accept | byte_identical | agree-reject | over-reject | over-accept | split | partial | divergent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nginx | 1 | 0 | 1 | 1 | 1 | 1 | 0 | 1 |
| sanitizer | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |

## nginx

- `BAS-005` (divergent: path, host)
- `SMG-014` (split)
- `PTH-001` (over-accept)

## sanitizer

- (none)
";
    assert_eq!(md, expected_md);

    // Check forwarded_b64 omission vs inclusion in JSON output.
    let json = format_target_json(&reports[0].results);
    assert!(json.contains("\"class\":\"agree-accept\",\"differs\":[],\"byte_identical\":false}"));
    assert!(json.contains("\"class\":\"agree-reject\",\"differs\":[],\"byte_identical\":false}"));
    assert!(json.contains("\"class\":\"over-reject\",\"differs\":[],\"byte_identical\":false}"));
    assert!(json.contains("\"class\":\"divergent\",\"differs\":[\"path\",\"host\"],\"byte_identical\":false,\"forwarded_b64\":["));
    assert!(json.contains("\"class\":\"split\",\"differs\":[],\"byte_identical\":false,\"forwarded_b64\":["));
    assert!(json.contains("\"class\":\"over-accept\",\"differs\":[],\"byte_identical\":false,\"forwarded_b64\":["));
}

#[test]
fn summary_md_splits_corpus_mutations_and_operators() {
    let reports = vec![
        TargetReport {
            name: "nginx".to_string(),
            results: vec![
                CaseResult {
                    id: "SMG-001".to_string(),
                    title: "cl and te".to_string(),
                    op: None,
                    oracle: OracleSummary::Reject {
                        reason: "cl_and_te".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                CaseResult {
                    id: "SMG-001~01.te".to_string(),
                    title: "cl and te (mutation te)".to_string(),
                    op: Some("te".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "cl_and_te".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::OverAccept,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: vec![base64::encode(b"POST / HTTP/1.1\r\n\r\n")],
                },
                CaseResult {
                    id: "SMG-001~02.eol".to_string(),
                    title: "cl and te (mutation eol)".to_string(),
                    op: Some("eol".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "bare_lf".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 2,
                    class: Class::Split,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: vec![base64::encode(b"r1"), base64::encode(b"r2")],
                },
            ],
        },
        TargetReport {
            name: "sanitizer".to_string(),
            results: vec![
                CaseResult {
                    id: "SMG-001".to_string(),
                    title: "cl and te".to_string(),
                    op: None,
                    oracle: OracleSummary::Reject {
                        reason: "cl_and_te".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                CaseResult {
                    id: "SMG-001~01.te".to_string(),
                    title: "cl and te (mutation te)".to_string(),
                    op: Some("te".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "cl_and_te".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                CaseResult {
                    id: "SMG-001~02.eol".to_string(),
                    title: "cl and te (mutation eol)".to_string(),
                    op: Some("eol".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "bare_lf".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
            ],
        },
    ];

    let md = format_summary_md(&reports);
    let expected = "\
# SafeReq Differential Harness Summary

## Corpus

| target | agree-accept | byte_identical | agree-reject | over-reject | over-accept | split | partial | divergent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nginx | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| sanitizer | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |

## Mutations

| target | agree-accept | byte_identical | agree-reject | over-reject | over-accept | split | partial | divergent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nginx | 0 | 0 | 0 | 0 | 1 | 1 | 0 | 0 |
| sanitizer | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 |

## Mutations by operator

| operator | agree-accept | byte_identical | agree-reject | over-reject | over-accept | split | partial | divergent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| eol | 0 | 0 | 1 | 0 | 0 | 1 | 0 | 0 |
| te | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 0 |

## nginx

- `SMG-001~01.te` (over-accept)
- `SMG-001~02.eol` (split)

## sanitizer

- (none)
";
    assert_eq!(md, expected);

    let json = format_target_json(&reports[0].results);
    assert!(json.contains("\"id\":\"SMG-001~01.te\",\"title\":\"cl and te (mutation te)\",\"op\":\"te\""));
}

#[test]
fn expand_with_mutations_ids_and_determinism() {
    let corpus = vec![
        CorpusCase {
            id: "SMG-001".to_string(),
            title: "cl and te".to_string(),
            request: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
            op: None,
        },
        CorpusCase {
            id: "BAS-001".to_string(),
            title: "minimal get".to_string(),
            request: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            op: None,
        },
    ];

    // 0 mutations returns corpus unchanged.
    let zero = expand_with_mutations(&corpus, 0, 1);
    assert_eq!(zero.len(), 2);
    assert_eq!(zero[0].id, "SMG-001");
    assert!(zero[0].op.is_none());

    // 5 mutations per case produces 1 + 5 = 6 entries per case with `<id>~0k.<op>` IDs.
    let exp1 = expand_with_mutations(&corpus, 5, 1);
    let exp2 = expand_with_mutations(&corpus, 5, 1);
    assert_eq!(exp1.len(), 12);
    for (a, b) in exp1.iter().zip(exp2.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.op, b.op);
        assert_eq!(a.request, b.request);
    }

    assert_eq!(exp1[0].id, "SMG-001");
    assert!(exp1[0].op.is_none());
    for k in 1..=5 {
        let c = &exp1[k];
        let op = c.op.as_deref().expect("mutation should have op");
        let want_id = format!("SMG-001~{:02}.{}", k, op);
        assert_eq!(c.id, want_id);
        assert_ne!(c.request, corpus[0].request);
    }

    assert_eq!(exp1[6].id, "BAS-001");
    assert!(exp1[6].op.is_none());
    for k in 1..=5 {
        let c = &exp1[6 + k];
        let op = c.op.as_deref().expect("mutation should have op");
        let want_id = format!("BAS-001~{:02}.{}", k, op);
        assert_eq!(c.id, want_id);
        assert_ne!(c.request, corpus[1].request);
    }
}

#[test]
fn write_candidates_filters_and_roundtrips_case_toml() {
    let base = env::var("TEST_TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    let cand_dir = PathBuf::from(base).join(format!("safereq_candidates_test_{}", process::id()));
    let _ = fs::remove_dir_all(&cand_dir);

    let req_over_accept = b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n".to_vec();
    let req_div_path = b"GET /a'b HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let req_div_enc_only = b"GET /%41 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let req_san_only = b"GET / HTTP/1.1\r\nHost: example.com\x00\r\n\r\n".to_vec();
    let req_corpus = b"GET /admin//x HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();

    let cases = vec![
        CorpusCase {
            id: "PTH-001".to_string(),
            title: "corpus case".to_string(),
            request: req_corpus.clone(),
            op: None,
        },
        CorpusCase {
            id: "SMG-001~01.te".to_string(),
            title: "mut te".to_string(),
            request: req_over_accept.clone(),
            op: Some("te".to_string()),
        },
        CorpusCase {
            id: "BAS-001~02.path".to_string(),
            title: "mut path".to_string(),
            request: req_div_path.clone(),
            op: Some("path".to_string()),
        },
        CorpusCase {
            id: "BAS-001~03.path".to_string(),
            title: "mut path enc".to_string(),
            request: req_div_enc_only.clone(),
            op: Some("path".to_string()),
        },
        CorpusCase {
            id: "BAS-001~04.byte".to_string(),
            title: "mut byte".to_string(),
            request: req_san_only.clone(),
            op: Some("byte".to_string()),
        },
    ];

    let reports = vec![
        TargetReport {
            name: "nginx".to_string(),
            results: vec![
                // Corpus case over-accept: must NOT be written as a candidate.
                CaseResult {
                    id: "PTH-001".to_string(),
                    title: "corpus case".to_string(),
                    op: None,
                    oracle: OracleSummary::Reject {
                        reason: "empty_segment".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::OverAccept,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                // Mutation over-accept on nginx -> WRITE.
                CaseResult {
                    id: "SMG-001~01.te".to_string(),
                    title: "mut te".to_string(),
                    op: Some("te".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "unsupported_te".to_string(),
                        status: 501,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 2,
                    class: Class::Split,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                // Mutation divergent on Path (accept case with single quote in request) -> WRITE.
                CaseResult {
                    id: "BAS-001~02.path".to_string(),
                    title: "mut path".to_string(),
                    op: Some("path".to_string()),
                    oracle: OracleSummary::Accept,
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::Divergent,
                    differs: vec![DiffField::Path],
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                // Mutation divergent ONLY on PathEncoding -> SKIP.
                CaseResult {
                    id: "BAS-001~03.path".to_string(),
                    title: "mut path enc".to_string(),
                    op: Some("path".to_string()),
                    oracle: OracleSummary::Accept,
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::Divergent,
                    differs: vec![DiffField::PathEncoding],
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
                // Mutation agree-reject on nginx -> SKIP.
                CaseResult {
                    id: "BAS-001~04.byte".to_string(),
                    title: "mut byte".to_string(),
                    op: Some("byte".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "bad_field_char".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 400 Bad Request".to_string(),
                    captures: 0,
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
            ],
        },
        TargetReport {
            name: "haproxy".to_string(),
            results: vec![
                CaseResult {
                    id: "SMG-001~01.te".to_string(),
                    title: "mut te".to_string(),
                    op: Some("te".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "unsupported_te".to_string(),
                        status: 501,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 2,
                    class: Class::Split,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
            ],
        },
        TargetReport {
            name: "sanitizer".to_string(),
            results: vec![
                // Disagreement only on `sanitizer` (not a gateway target) -> SKIP.
                CaseResult {
                    id: "BAS-001~04.byte".to_string(),
                    title: "mut byte".to_string(),
                    op: Some("byte".to_string()),
                    oracle: OracleSummary::Reject {
                        reason: "bad_field_char".to_string(),
                        status: 400,
                    },
                    target_status: "HTTP/1.1 200 OK".to_string(),
                    captures: 1,
                    class: Class::OverAccept,
                    differs: Vec::new(),
                    byte_identical: false,
                    forwarded_b64: Vec::new(),
                },
            ],
        },
    ];

    let written = write_candidates(&cand_dir, &Profile::strict(), &cases, &reports).unwrap();
    assert_eq!(written, 2);

    // Corpus case, path-encoding-only, and sanitizer-only must not exist.
    assert!(!cand_dir.join("PTH-001").exists());
    assert!(!cand_dir.join("BAS-001~03.path").exists());
    assert!(!cand_dir.join("BAS-001~04.byte").exists());

    // Candidate 1: reject case (SMG-001~01.te) disagreed on nginx and haproxy.
    let c1_dir = cand_dir.join("SMG-001~01.te");
    assert_eq!(fs::read(c1_dir.join("request.bin")).unwrap(), req_over_accept);
    let c1 = case::load_file(&c1_dir.join("case.toml")).unwrap();
    assert_eq!(c1.id, "SMG-001~01.te");
    assert!(c1.title.contains("te"));
    assert!(c1.title.contains("nginx"));
    assert!(c1.title.contains("haproxy"));
    assert_eq!(c1.mode, vec![Mode::Strict]);
    assert_eq!(c1.expect, Expect::Reject);
    assert_eq!(c1.reason, Some(Reason::UnsupportedTe));
    assert_eq!(c1.tags, vec!["candidate".to_string(), "te".to_string()]);
    assert_eq!(
        escape::unescape(c1.source.as_deref().unwrap()).unwrap(),
        req_over_accept
    );

    // Candidate 2: accept case containing a single quote (BAS-001~02.path).
    let c2_dir = cand_dir.join("BAS-001~02.path");
    assert_eq!(fs::read(c2_dir.join("request.bin")).unwrap(), req_div_path);
    let c2 = case::load_file(&c2_dir.join("case.toml")).unwrap();
    assert_eq!(c2.id, "BAS-001~02.path");
    assert!(c2.title.contains("path"));
    assert!(c2.title.contains("nginx"));
    assert_eq!(c2.mode, vec![Mode::Strict]);
    assert_eq!(c2.expect, Expect::Accept);
    assert_eq!(c2.reason, None);
    assert_eq!(c2.tags, vec!["candidate".to_string(), "path".to_string()]);
    assert_eq!(
        escape::unescape(c2.source.as_deref().unwrap()).unwrap(),
        req_div_path
    );

    let _ = fs::remove_dir_all(&cand_dir);
}

#[test]
fn response_complete_handles_cl_chunked_and_bodyless_statuses() {
    // Incomplete head
    assert!(!response_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"));

    // Content-Length body
    assert!(!response_complete(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"
    ));
    assert!(response_complete(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    ));
    assert!(response_complete(
        b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n"
    ));

    // Chunked body
    assert!(!response_complete(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
    ));
    assert!(!response_complete(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n"
    ));
    assert!(response_complete(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ));
    assert!(response_complete(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: 1\r\n\r\n"
    ));

    // 1xx, 204, 304 have no body
    assert!(response_complete(b"HTTP/1.1 100 Continue\r\n\r\n"));
    assert!(response_complete(b"HTTP/1.1 204 No Content\r\n\r\n"));
    assert!(response_complete(b"HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n"));

    // No CL and no TE -> not complete until EOF/timeout
    assert!(!response_complete(b"HTTP/1.1 200 OK\r\n\r\nbody"));
}

#[test]
fn keep_alive_response_stops_without_waiting_for_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Server sends a complete HTTP/1.1 response with Content-Length and holds socket open for 2s.
    let h = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = stream.flush();
            thread::sleep(Duration::from_secs(2));
        }
    });

    let t0 = Instant::now();
    let status = crate::send_to_target(
        &[addr],
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        Duration::from_millis(1500),
    )
    .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(
        elapsed < Duration::from_millis(500),
        "keep-alive response took too long: {:?}",
        elapsed
    );
    let _ = h.join();
}

#[test]
fn parse_targets_and_echo_log_json() {
    let toml = r#"
targets = [
  "nginx=127.0.0.1:18101",
  "sanitizer=127.0.0.1:18106",
]
"#;
    let parsed = parse_targets(toml).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].name, "nginx");
    assert_eq!(parsed[0].addr, "127.0.0.1:18101");
    assert_eq!(parsed[1].name, "sanitizer");
    assert_eq!(parsed[1].addr, "127.0.0.1:18106");

    assert!(parse_targets("targets = []\n").is_err());
    assert!(parse_targets("targets = [\"dup=127.0.0.1:1\", \"dup=127.0.0.1:2\"]\n").is_err());
    assert!(parse_targets("targets = [\"bad_entry_no_eq\"]\n").is_err());

    let empty = parse_log_json("[]").unwrap();
    assert!(empty.is_empty());

    let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let log_str = format!(
        "[{{\"conn\":2,\"seq\":1,\"complete\":true,\"b64\":\"{}\"}}]",
        base64::encode(raw)
    );
    let entries = parse_log_json(&log_str).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].conn, 2);
    assert_eq!(entries[0].seq, 1);
    assert!(entries[0].complete);
    assert_eq!(entries[0].bytes, raw);
}

#[test]
fn loopback_echo_and_sanitizer_synthetic() {
    let data_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let san_listener = TcpListener::bind("127.0.0.1:0").unwrap();

    let data_addr = data_listener.local_addr().unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let san_addr = san_listener.local_addr().unwrap();

    let log = Arc::new(CaptureLog::new());
    let stop = Arc::new(AtomicBool::new(false));

    let d_log = Arc::clone(&log);
    let d_stop = Arc::clone(&stop);
    let h_data = thread::spawn(move || {
        serve_data_until(data_listener, d_log, Duration::from_millis(500), d_stop);
    });

    let c_log = Arc::clone(&log);
    let c_stop = Arc::clone(&stop);
    let h_ctrl = thread::spawn(move || {
        serve_control_until(ctrl_listener, c_log, c_stop);
    });

    let s_stop = Arc::clone(&stop);
    let san_cfg = SanitizerConfig {
        upstream: vec![data_addr],
        profile: Profile::strict(),
        max_connections: 32,
        client_timeout: Duration::from_secs(2),
        upstream_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(30),
    };
    let h_san = thread::spawn(move || {
        serve_sanitizer_until(san_listener, san_cfg, s_stop);
    });

    let cases = vec![
        CorpusCase {
            id: "ACC-1".to_string(),
            title: "accept chunked".to_string(),
            request: b"POST /up HTTP/1.1\r\nHost: Example.COM\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
            op: None,
        },
        CorpusCase {
            id: "REJ-1".to_string(),
            title: "reject cl+te".to_string(),
            request: b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
            op: None,
        },
    ];

    let cfg = RunConfig {
        targets: vec![Target {
            name: "sanitizer".to_string(),
            addr: san_addr.to_string(),
        }],
        echo_control: vec![ctrl_addr],
        profile: Profile::strict(),
        read_timeout: Duration::from_millis(1000),
        echo_initial_wait: Duration::from_millis(5),
        echo_poll_interval: Duration::from_millis(5),
        echo_max_wait: Duration::from_millis(100),
    };

    let reports = run_all(&cfg, &cases).unwrap();
    assert_eq!(reports.len(), 1);
    let results = &reports[0].results;
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].class, Class::AgreeAccept);
    assert!(results[0].byte_identical);
    assert_eq!(results[0].target_status, "HTTP/1.1 200 OK");
    assert_eq!(results[1].class, Class::AgreeReject);
    assert_eq!(results[1].captures, 0);
    assert_eq!(results[1].target_status, "HTTP/1.1 400 Bad Request");

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(data_addr);
    let _ = TcpStream::connect(ctrl_addr);
    let _ = TcpStream::connect(san_addr);
    let _ = h_san.join();
    let _ = h_data.join();
    let _ = h_ctrl.join();
}

#[test]
fn path_that_differs_only_in_encoding_is_path_encoding() {
    let input = b"GET /%7Euser/%41bc HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let oracle = check(input, &Profile::strict());
    let same_meaning = EchoCapture {
        conn: 1,
        seq: 0,
        complete: true,
        bytes: input.to_vec(),
    };
    let c = classify(&oracle, &[same_meaning]);
    assert_eq!(c.class, Class::Divergent);
    assert_eq!(c.differs, vec![DiffField::PathEncoding]);
    let other = EchoCapture {
        conn: 1,
        seq: 0,
        complete: true,
        bytes: b"GET /%7Euser/%42bc HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
    };
    assert_eq!(classify(&oracle, &[other]).differs, vec![DiffField::Path]);
}
