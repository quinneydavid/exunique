//! Unit tests for the HTTP/1.1 mutation library.

use std::collections::HashSet;

use crate::{apply_op, mutations, ParsedRequest, XorShift64Star, OPERATORS};

const GET_QUERY: &[u8] =
    b"GET /api/v1/users?id=7&sort=asc HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n\r\n";

const POST_CL: &[u8] =
    b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";

const POST_CHUNKED: &[u8] = b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";

#[test]
fn determinism_and_seed_variation() {
    let a = mutations(GET_QUERY, 42, 20);
    let b = mutations(GET_QUERY, 42, 20);
    assert_eq!(a, b);
    assert_eq!(a.len(), 20);

    let c = mutations(GET_QUERY, 43, 20);
    assert_ne!(a, c);

    // Seed 0 also works deterministically.
    let z1 = mutations(POST_CL, 0, 12);
    let z2 = mutations(POST_CL, 0, 12);
    assert_eq!(z1, z2);
    assert_eq!(z1.len(), 12);
}

#[test]
fn count_respected_and_no_duplicates_or_identity() {
    assert!(mutations(GET_QUERY, 1, 0).is_empty());
    assert!(mutations(b"", 1, 10).is_empty());

    for &(input, seed, count) in &[
        (GET_QUERY, 1u64, 50usize),
        (POST_CL, 7, 50),
        (POST_CHUNKED, 99, 50),
    ] {
        let muts = mutations(input, seed, count);
        assert_eq!(muts.len(), count);
        let mut seen: HashSet<&[u8]> = HashSet::new();
        for m in &muts {
            assert!(OPERATORS.contains(&m.op), "unknown op {}", m.op);
            assert_ne!(m.bytes.as_slice(), input, "returned input unchanged");
            assert!(seen.insert(m.bytes.as_slice()), "duplicate mutation bytes");
        }
    }
}

#[test]
fn every_operator_changes_applicable_input() {
    // Rich input that every operator except `cl`-on-CL-only applies to, plus POST_CL for `cl`.
    let rich_chunked: &[u8] = b"POST /api/items?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nAccept: text/plain\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";
    let parsed_chunked = ParsedRequest::parse(rich_chunked);
    let parsed_cl = ParsedRequest::parse(POST_CL);

    for &op in &OPERATORS {
        let mut rng = XorShift64Star::new(12345);
        let (input, parsed) = if op == "cl" {
            (POST_CL, &parsed_cl)
        } else {
            (rich_chunked, &parsed_chunked)
        };
        let mut changed = 0usize;
        for _ in 0..20 {
            if let Some(out) = apply_op(op, input, parsed, &mut rng) {
                if out.as_slice() != input {
                    changed += 1;
                }
            }
        }
        assert!(
            changed >= 10,
            "operator '{}' did not reliably mutate applicable input (changed={}/20)",
            op,
            changed
        );
    }
}

#[test]
fn non_applicable_operators_are_skipped() {
    // No query, no TE, no CL, no chunked body, no CRLF (bare LF only), no Host.
    let minimal_lf = b"GET / HTTP/1.1\n\n";
    let parsed = ParsedRequest::parse(minimal_lf);
    let mut rng = XorShift64Star::new(1);

    for &op in &["eol", "name-case", "colon-ws", "dup-field", "obs-fold", "te", "cl", "chunk", "query", "host"] {
        assert!(
            apply_op(op, minimal_lf, &parsed, &mut rng).is_none(),
            "operator '{}' should not apply to bare-LF headerless input",
            op
        );
    }

    // `mutations()` still succeeds by drawing from applicable operators (`line`, `path`, `byte`, `cut`).
    let muts = mutations(minimal_lf, 1, 10);
    assert_eq!(muts.len(), 10);
    for m in &muts {
        assert!(
            matches!(m.op, "line" | "path" | "byte" | "cut"),
            "unexpected op '{}' on minimal input",
            m.op
        );
    }
}

#[test]
fn exact_expected_outputs() {
    // 1. name-case on single header flips every letter of `Host` -> `hOST`.
    let single_hdr = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let parsed = ParsedRequest::parse(single_hdr);
    let mut rng = XorShift64Star::new(1);
    let out = apply_op("name-case", single_hdr, &parsed, &mut rng).unwrap();
    assert_eq!(out, b"GET / HTTP/1.1\r\nhOST: example.com\r\n\r\n");

    // 2. `te` on a CL-only request adds `Transfer-Encoding: chunked\r\n` after Content-Length.
    let parsed_cl = ParsedRequest::parse(POST_CL);
    let mut rng = XorShift64Star::new(7);
    let out = apply_op("te", POST_CL, &parsed_cl, &mut rng).unwrap();
    assert_eq!(
        out,
        b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello"
    );

    // 3. `cl` on a chunked-only request adds `Content-Length: <raw body len>\r\n` after TE.
    let parsed_ch = ParsedRequest::parse(POST_CHUNKED);
    let mut rng = XorShift64Star::new(7);
    let out = apply_op("cl", POST_CHUNKED, &parsed_ch, &mut rng).unwrap();
    // Raw chunked body `a\r\n0123456789\r\n0\r\n\r\n` is 20 bytes.
    assert_eq!(
        out,
        b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 20\r\n\r\na\r\n0123456789\r\n0\r\n\r\n"
    );

    // 4. `colon-ws` on a single header produces either `Host :` or `Host\t:`.
    let mut saw_sp = false;
    let mut saw_tab = false;
    let mut rng = XorShift64Star::new(3);
    for _ in 0..30 {
        let out = apply_op("colon-ws", single_hdr, &parsed, &mut rng).unwrap();
        if out == b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n" {
            saw_sp = true;
        } else if out == b"GET / HTTP/1.1\r\nHost\t: example.com\r\n\r\n" {
            saw_tab = true;
        } else {
            panic!("unexpected colon-ws output: {:?}", String::from_utf8_lossy(&out));
        }
    }
    assert!(saw_sp && saw_tab);

    // 5. `eol` produces all four variants: LF, CR, CRCRLF, LF CR.
    let mut saw_eol = [false; 4];
    let mut rng = XorShift64Star::new(9);
    for _ in 0..80 {
        let out = apply_op("eol", single_hdr, &parsed, &mut rng).unwrap();
        if out.len() == single_hdr.len() + 1 && out.windows(3).any(|w| w == b"\r\r\n") {
            saw_eol[2] = true;
        } else if out.len() == single_hdr.len() && out.windows(2).any(|w| w == b"\n\r") {
            saw_eol[3] = true;
        } else if out.len() == single_hdr.len() - 1 {
            // Either LF-only or CR-only replaced one CRLF.
            let cr_count = out.iter().filter(|&&b| b == b'\r').count();
            let lf_count = out.iter().filter(|&&b| b == b'\n').count();
            if cr_count == 2 && lf_count == 3 {
                saw_eol[0] = true;
            } else if cr_count == 3 && lf_count == 2 {
                saw_eol[1] = true;
            }
        }
    }
    assert!(saw_eol.iter().all(|&x| x), "missing eol variant: {:?}", saw_eol);

    // 6. `chunk` exercises all chunk variants including uppercase hex, trailers, and `00`.
    let mut saw_upper = false;
    let mut saw_00 = false;
    let mut saw_trailer = false;
    let mut saw_ext = false;
    let mut rng = XorShift64Star::new(11);
    for _ in 0..120 {
        let out = apply_op("chunk", POST_CHUNKED, &parsed_ch, &mut rng).unwrap();
        if out == b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n" {
            saw_upper = true;
        }
        if out == b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n00\r\n\r\n" {
            saw_00 = true;
        }
        if out == b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\nX-Trailer: 1\r\n\r\n" {
            saw_trailer = true;
        }
        if out.windows(6).any(|w| w == b";ext=1") {
            saw_ext = true;
        }
    }
    assert!(saw_upper, "did not observe uppercase chunk hex");
    assert!(saw_00, "did not observe last-chunk 00");
    assert!(saw_trailer, "did not observe chunk trailer");
    assert!(saw_ext, "did not observe chunk extension");
}
