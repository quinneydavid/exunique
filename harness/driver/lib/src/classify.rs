//! Classification of differential harness captures against the SafeReq oracle (SPEC.md §C3–C4).

use safereq_core::{RequestView, Verdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchoCapture {
    pub conn: u64,
    pub seq: u64,
    pub complete: bool,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    AgreeReject,
    OverAccept,
    OverReject,
    Split,
    /// One incomplete capture: the target streamed the start of a request upstream and stopped.
    Partial,
    Divergent,
    AgreeAccept,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::AgreeReject => "agree-reject",
            Class::OverAccept => "over-accept",
            Class::OverReject => "over-reject",
            Class::Split => "split",
            Class::Partial => "partial",
            Class::Divergent => "divergent",
            Class::AgreeAccept => "agree-accept",
        }
    }

    pub fn records_forwarded(self) -> bool {
        matches!(self, Class::OverAccept | Class::Split | Class::Partial | Class::Divergent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffField {
    Method,
    Path,
    /// The path differs only in percent-encoding: both decode to the same octets (e.g. `%41` for `A`).
    PathEncoding,
    Query,
    Host,
    Body,
}

impl DiffField {
    pub fn as_str(self) -> &'static str {
        match self {
            DiffField::Method => "method",
            DiffField::Path => "path",
            DiffField::PathEncoding => "path-encoding",
            DiffField::Query => "query",
            DiffField::Host => "host",
            DiffField::Body => "body",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub class: Class,
    pub differs: Vec<DiffField>,
    pub byte_identical: bool,
}

/// Classifies the captures observed at the echo origin against the oracle verdict.
pub fn classify(oracle: &Verdict, captures: &[EchoCapture]) -> Classification {
    if captures.len() > 1 {
        return Classification {
            class: Class::Split,
            differs: Vec::new(),
            byte_identical: false,
        };
    }
    if captures.iter().any(|c| !c.complete) {
        return Classification {
            class: Class::Partial,
            differs: Vec::new(),
            byte_identical: false,
        };
    }

    match oracle {
        Verdict::Reject { .. } => {
            if captures.is_empty() {
                Classification {
                    class: Class::AgreeReject,
                    differs: Vec::new(),
                    byte_identical: false,
                }
            } else {
                Classification {
                    class: Class::OverAccept,
                    differs: Vec::new(),
                    byte_identical: false,
                }
            }
        }
        Verdict::Accept { canonical, view } => {
            if captures.is_empty() {
                return Classification {
                    class: Class::OverReject,
                    differs: Vec::new(),
                    byte_identical: false,
                };
            }
            let cap = &captures[0];
            let differs = diff_capture(&cap.bytes, view);
            if !differs.is_empty() {
                Classification {
                    class: Class::Divergent,
                    differs,
                    byte_identical: false,
                }
            } else {
                Classification {
                    class: Class::AgreeAccept,
                    differs: Vec::new(),
                    byte_identical: cap.bytes.as_slice() == canonical.as_slice(),
                }
            }
        }
    }
}

fn diff_capture(raw: &[u8], view: &RequestView) -> Vec<DiffField> {
    let mut diffs = Vec::new();
    let Some(head_end) = find_head_end(raw) else {
        // Malformed capture with no head boundary differs on all five fields.
        return vec![
            DiffField::Method,
            DiffField::Path,
            DiffField::Query,
            DiffField::Host,
            DiffField::Body,
        ];
    };

    let head = &raw[..head_end];
    let raw_body = &raw[head_end..];

    let first_nl = match find_byte(head, b'\n') {
        Some(idx) => idx,
        None => head.len(),
    };
    let req_line = strip_cr(&head[..first_nl]);
    let (cap_method, cap_target) = split_request_line(req_line);

    if cap_method != view.method.as_slice() {
        diffs.push(DiffField::Method);
    }

    let (cap_path, cap_query) = match find_byte(cap_target, b'?') {
        Some(q) => (&cap_target[..q], Some(&cap_target[q + 1..])),
        None => (cap_target, None),
    };

    if cap_path != view.path_raw.as_slice() {
        if percent_decode(cap_path) == percent_decode(&view.path_raw) {
            diffs.push(DiffField::PathEncoding);
        } else {
            diffs.push(DiffField::Path);
        }
    }

    let want_query = view.query_raw.as_deref();
    if cap_query != want_query {
        diffs.push(DiffField::Query);
    }

    let mut hosts: Vec<&[u8]> = Vec::new();
    let mut has_chunked = false;
    let mut first_cl: Option<u64> = None;

    if first_nl < head.len() {
        let mut pos = first_nl + 1;
        while pos < head.len() {
            let nl_rel = match find_byte(&head[pos..], b'\n') {
                Some(idx) => idx,
                None => head.len() - pos,
            };
            let line = strip_cr(&head[pos..pos + nl_rel]);
            pos += nl_rel + 1;
            if line.is_empty() {
                break;
            }
            let Some(colon) = find_byte(line, b':') else {
                continue;
            };
            let name = &line[..colon];
            let val = trim_ows(&line[colon + 1..]);
            if eq_ignore_ascii_case(name, b"host") {
                hosts.push(val);
            } else if eq_ignore_ascii_case(name, b"transfer-encoding") {
                if contains_ignore_ascii_case(val, b"chunked") {
                    has_chunked = true;
                }
            } else if eq_ignore_ascii_case(name, b"content-length") {
                if first_cl.is_none() && !val.is_empty() && all_ascii_digits(val) {
                    if let Some(n) = parse_u64_digits(val) {
                        first_cl = Some(n);
                    }
                }
            }
        }
    }

    if hosts.len() != 1 || !eq_ignore_ascii_case(hosts[0], &view.host) {
        diffs.push(DiffField::Host);
    }

    let decoded_body: Option<Vec<u8>> = if has_chunked {
        decode_chunked_body(raw_body)
    } else if let Some(cl) = first_cl {
        match usize::try_from(cl) {
            Ok(n) if raw_body.len() == n => Some(raw_body.to_vec()),
            _ => None,
        }
    } else if raw_body.is_empty() {
        Some(Vec::new())
    } else {
        None
    };

    if decoded_body.as_deref() != Some(view.body.as_slice()) {
        diffs.push(DiffField::Body);
    }

    diffs
}

fn split_request_line(line: &[u8]) -> (&[u8], &[u8]) {
    let Some(sp1) = find_byte(line, b' ') else {
        return (line, b"");
    };
    let method = &line[..sp1];
    let rest = &line[sp1 + 1..];
    match rfind_byte(rest, b' ') {
        Some(sp2) => (method, &rest[..sp2]),
        None => (method, rest),
    }
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let nl_rel = find_byte(&raw[pos..], b'\n')?;
        let line = strip_cr(&raw[pos..pos + nl_rel]);
        pos += nl_rel + 1;
        let size = parse_chunk_size(line)?;
        if size == 0 {
            loop {
                let tnl_rel = find_byte(&raw[pos..], b'\n')?;
                let tline = strip_cr(&raw[pos..pos + tnl_rel]);
                pos += tnl_rel + 1;
                if tline.is_empty() {
                    if pos == raw.len() {
                        return Some(out);
                    }
                    return None;
                }
            }
        }
        let size_usize = usize::try_from(size).ok()?;
        let data_end = pos.checked_add(size_usize)?;
        if data_end > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..data_end]);
        pos = data_end;
        if pos >= raw.len() {
            return None;
        }
        if raw[pos] == b'\r' {
            if pos + 1 >= raw.len() || raw[pos + 1] != b'\n' {
                return None;
            }
            pos += 2;
        } else if raw[pos] == b'\n' {
            pos += 1;
        } else {
            return None;
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn rfind_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    let mut i = haystack.len();
    while i > 0 {
        i -= 1;
        if haystack[i] == needle {
            return Some(i);
        }
    }
    None
}

fn strip_cr(line: &[u8]) -> &[u8] {
    match line.strip_suffix(b"\r") {
        Some(rest) => rest,
        None => line,
    }
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if eq_ignore_ascii_case(&haystack[i..i + needle.len()], needle) {
            return true;
        }
        i += 1;
    }
    false
}

fn all_ascii_digits(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    true
}

fn parse_u64_digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let before_ext = match find_byte(line, b';') {
        Some(idx) => &line[..idx],
        None => line,
    };
    let digits = trim_ows(before_ext);
    if digits.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => return None,
        };
        acc = acc.checked_mul(16)?.checked_add(d)?;
    }
    Some(acc)
}

/// Decodes every `%XX` (either hex case); anything else, a malformed `%` included, is kept as it is.
fn percent_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(h), Some(l)) = (hex_val(s[i + 1]), hex_val(s[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
