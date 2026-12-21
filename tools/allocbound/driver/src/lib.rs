//! `allocbound`'s measurements for T7 (see tools/allocbound/src/main.rt). Rust dialect: only proved safe.

use std::process;

use safereq_core::{check, ClientForwarding, Limits, Mode, Profile, ProfileConfig, Verdict};

/// Bytes `check()` may request per octet of `min(|input|, limits_total)`.
const K: usize = 8;
/// A fixed allowance for small inputs.
const C: usize = 65536;


fn head(fields: &[u8]) -> Vec<u8> {
    let mut r = b"POST /x HTTP/1.1\r\nHost: example.com\r\n".to_vec();
    r.extend_from_slice(fields);
    r
}

fn with_length(n: usize) -> Vec<u8> {
    let mut r = head(format!("Content-Length: {}\r\n\r\n", n).as_bytes());
    r.resize(r.len() + n, b'a');
    r
}

fn chunked(chunks: usize, size: usize) -> Vec<u8> {
    let mut r = head(b"Transfer-Encoding: chunked\r\n\r\n");
    let mut i = 0;
    while i < chunks {
        r.extend_from_slice(format!("{:x}\r\n", size).as_bytes());
        r.resize(r.len() + size, b'b');
        r.extend_from_slice(b"\r\n");
        i += 1;
    }
    r.extend_from_slice(b"0\r\n\r\n");
    r
}

/// The widest head: the longest path and query, and as many long fields as the limits allow.
fn wide_head(l: &Limits) -> Vec<u8> {
    let mut target = Vec::new();
    let mut i = 0;
    while i < l.max_path_segments {
        target.extend_from_slice(b"/%41%42");
        i += 1;
    }
    target.push(b'?');
    i = 0;
    while i < l.max_query_params && target.len() + 16 < l.max_request_line - 32 {
        if i > 0 {
            target.push(b'&');
        }
        target.extend_from_slice(format!("p{}=%7E%7E", i).as_bytes());
        i += 1;
    }
    let mut r = b"GET ".to_vec();
    r.extend_from_slice(&target);
    r.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\n");
    let mut fields = 0;
    let mut bytes = 19;
    while fields + 2 < l.max_header_count && bytes + 400 < l.max_header_bytes {
        r.extend_from_slice(format!("x-f{}: ", fields).as_bytes());
        r.resize(r.len() + 150, b'v');
        r.extend_from_slice(b"\r\n");
        bytes += 160;
        fields += 1;
    }
    r.extend_from_slice(b"\r\n");
    r
}

fn small_limits() -> Profile {
    let mut config = ProfileConfig::defaults();
    config.mode = Mode::Strict;
    config.client_forwarding = ClientForwarding::Strip;
    config.limits.max_body = 1024;
    config.limits.max_chunk_count = 16;
    match Profile::new(config) {
        Ok(p) => p,
        Err(_) => {
            eprintln!("allocbound: the small profile is invalid");
            process::exit(2);
        }
    }
}

/// `noted` gives the bytes the allocator has noted so far (requests and frees); `stats` gives (bytes
/// requested, requests, live bytes, peak live bytes); `reset_peak` starts a new peak from the live bytes.
pub fn run(noted: fn() -> usize, stats: fn() -> (usize, usize, usize, usize), reset_peak: fn()) -> u8 {
    let strict = Profile::strict();
    let small = small_limits();
    let wide = wide_head(strict.limits());
    let cases: Vec<(&str, &Profile, Vec<u8>)> = vec![
        ("no body", &strict, with_length(0)),
        ("1 MiB body", &strict, with_length(1 << 20)),
        ("8 MiB body", &strict, with_length(8 << 20)),
        ("4096 chunks of 1", &strict, chunked(4096, 1)),
        ("4096 chunks of 2 KiB", &strict, chunked(4096, 2048)),
        ("widest head", &strict, wide),
        ("64 MiB body over max_body", &strict, with_length(64 << 20)),
        ("4 MiB body, max_body 1 KiB", &small, with_length(4 << 20)),
        ("4 MiB chunked, max_body 1 KiB", &small, chunked(1024, 4096)),
    ];
    let mut failed = false;
    for (name, profile, input) in cases.iter() {
        let l = profile.limits();
        let limits_total = l.max_request_line + l.max_header_bytes + l.max_body as usize;
        let scale = if input.len() < limits_total { input.len() } else { limits_total };
        reset_peak();
        let before = noted();
        let (req0, n0, live0, _) = stats();
        let verdict = check(input, profile);
        let used = noted() - before;
        let (req1, n1, live1, peak1) = stats();
        let accepted = matches!(verdict, Verdict::Accept { .. });
        drop(verdict);
        // The ordered requests, summarised: how many, their bytes, the most live at once, and the bytes
        // requested and given back inside check() (temporaries), which a final-state count would miss.
        let requested = req1 - req0;
        let requests = n1 - n0;
        let peak = peak1 - live0;
        let kept = live1.wrapping_sub(live0);
        let temporaries = requested.wrapping_sub(kept);
        let bound = K * scale + C;
        // The total notes every request and every free, so it covers temporaries; the peak can't exceed
        // what was requested, and what stays live can't exceed the peak.
        let ok = used <= bound && peak <= requested && kept <= peak;
        println!(
            "{} {:32} input={:>9} scale={:>9} noted={:>10} ({:.2} per octet) requests={:>5} requested={:>10} peak={:>10} temporaries={:>10} {}",
            if ok { "ok  " } else { "FAIL" },
            name,
            input.len(),
            scale,
            used,
            used as f64 / scale as f64,
            requests,
            requested,
            peak,
            temporaries,
            if accepted { "accept" } else { "reject" }
        );
        failed |= !ok;
    }
    if failed {
        eprintln!("allocbound: check() allocated more than {} * min(|input|, limits_total) + {}", K, C);
        return 1;
    }
    0
}
