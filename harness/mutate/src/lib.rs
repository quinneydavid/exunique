//! Deterministic HTTP/1.1 request mutation library for the differential harness (SPEC.md §C3).

#[cfg(test)]
mod tests;

use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    pub op: &'static str,
    pub bytes: Vec<u8>,
}

/// Ordered list of all mutation operators.
pub const OPERATORS: [&str; 14] = [
    "eol",
    "name-case",
    "colon-ws",
    "dup-field",
    "obs-fold",
    "te",
    "cl",
    "chunk",
    "line",
    "path",
    "query",
    "host",
    "byte",
    "cut",
];

/// Generates up to `count` deterministic, distinct mutations of `input` seeded by `seed`.
///
/// Never returns `input` itself or duplicate byte sequences. Operators that do not apply to
/// `input` are skipped.
pub fn mutations(input: &[u8], seed: u64, count: usize) -> Vec<Mutation> {
    if count == 0 || input.is_empty() {
        return Vec::new();
    }

    let parsed = ParsedRequest::parse(input);
    let mut rng = XorShift64Star::new(seed);
    let mut out = Vec::with_capacity(count);
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    seen.insert(input.to_vec());

    let max_tries = count.saturating_mul(40).max(200);
    let mut tries = 0usize;
    while out.len() < count && tries < max_tries {
        tries += 1;
        let op = OPERATORS[rng.gen_range(OPERATORS.len())];
        if let Some(bytes) = apply_op(op, input, &parsed, &mut rng) {
            if bytes != input && seen.insert(bytes.clone()) {
                out.push(Mutation { op, bytes });
            }
        }
    }
    out
}

/// Small deterministic xorshift64* PRNG.
struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        let mut s = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        if s == 0 {
            s = 0x2545_F491_4F6C_DD1D;
        }
        let mut rng = Self { state: s };
        let _ = rng.next_u64();
        rng
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }
}

#[derive(Debug, Clone)]
struct FieldSpan {
    line_start: usize,
    colon: usize,
    val_start: usize,
    val_end: usize,
    line_end: usize,
    eol_end: usize,
}

#[derive(Debug, Clone)]
struct RequestLineSpan {
    sp1: usize,
    sp2: usize,
    line_end: usize,
    path_start: usize,
    path_end: usize,
    query: Option<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct ChunkSpan {
    size_line_start: usize,
    digits_start: usize,
    digits_end: usize,
    size_line_end: usize,
    size_eol_end: usize,
    has_crlf: bool,
    size_val: u64,
    is_last: bool,
    final_blank_start: Option<usize>,
}

struct ParsedRequest {
    head_end: usize,
    crlf_positions: Vec<usize>,
    req_line: Option<RequestLineSpan>,
    fields: Vec<FieldSpan>,
    chunks: Vec<ChunkSpan>,
}

impl ParsedRequest {
    fn parse(input: &[u8]) -> Self {
        let head_end = find_head_end(input).unwrap_or(input.len());

        let mut crlf_positions = Vec::new();
        let mut i = 0;
        while i + 1 < head_end {
            if input[i] == b'\r' && input[i + 1] == b'\n' {
                crlf_positions.push(i);
                i += 2;
            } else {
                i += 1;
            }
        }

        // Split head into lines.
        let mut lines: Vec<(usize, usize, usize)> = Vec::new();
        let mut pos = 0;
        while pos < head_end {
            let start = pos;
            let mut nl = pos;
            while nl < head_end && input[nl] != b'\n' {
                nl += 1;
            }
            let eol_end = if nl < head_end { nl + 1 } else { head_end };
            let line_end = if nl > start && input[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            };
            lines.push((start, line_end, eol_end));
            pos = eol_end;
        }

        let req_line = lines.first().and_then(|&(start, line_end, _)| {
            parse_req_line(input, start, line_end)
        });

        let mut fields = Vec::new();
        for &(line_start, line_end, eol_end) in lines.iter().skip(1) {
            if line_start == line_end {
                break;
            }
            let line = &input[line_start..line_end];
            if line[0] == b' ' || line[0] == b'\t' {
                continue;
            }
            if let Some(colon_rel) = find_byte(line, b':') {
                if colon_rel == 0 {
                    continue;
                }
                let colon = line_start + colon_rel;
                let mut val_start = colon + 1;
                while val_start < line_end
                    && (input[val_start] == b' ' || input[val_start] == b'\t')
                {
                    val_start += 1;
                }
                let mut val_end = line_end;
                while val_end > val_start
                    && (input[val_end - 1] == b' ' || input[val_end - 1] == b'\t')
                {
                    val_end -= 1;
                }
                fields.push(FieldSpan {
                    line_start,
                    colon,
                    val_start,
                    val_end,
                    line_end,
                    eol_end,
                });
            }
        }

        let has_chunked_te = fields.iter().any(|f| {
            eq_ignore_ascii_case(&input[f.line_start..f.colon], b"transfer-encoding")
                && contains_ignore_ascii_case(&input[f.val_start..f.val_end], b"chunked")
        });

        let chunks = if has_chunked_te && head_end < input.len() {
            parse_chunks(input, head_end)
        } else {
            Vec::new()
        };

        Self {
            head_end,
            crlf_positions,
            req_line,
            fields,
            chunks,
        }
    }
}

fn parse_req_line(input: &[u8], start: usize, line_end: usize) -> Option<RequestLineSpan> {
    let line = &input[start..line_end];
    let sp1_rel = find_byte(line, b' ')?;
    let rest = &line[sp1_rel + 1..];
    let sp2_rel_in_rest = rfind_byte(rest, b' ')?;
    let sp1 = start + sp1_rel;
    let sp2 = sp1 + 1 + sp2_rel_in_rest;
    if sp1 == start || sp2 <= sp1 + 1 || sp2 + 1 >= line_end {
        return None;
    }
    let target_start = sp1 + 1;
    let target_end = sp2;
    let target = &input[target_start..target_end];
    let (path_end, query) = match find_byte(target, b'?') {
        Some(q) => (
            target_start + q,
            Some((target_start + q + 1, target_end)),
        ),
        None => (target_end, None),
    };
    Some(RequestLineSpan {
        sp1,
        sp2,
        line_end,
        path_start: target_start,
        path_end,
        query,
    })
}

fn parse_chunks(input: &[u8], body_start: usize) -> Vec<ChunkSpan> {
    let mut chunks = Vec::new();
    let mut pos = body_start;
    while pos < input.len() {
        let size_line_start = pos;
        let Some(nl_rel) = find_byte(&input[pos..], b'\n') else {
            break;
        };
        let nl = pos + nl_rel;
        let has_crlf = nl > size_line_start && input[nl - 1] == b'\r';
        let size_line_end = if has_crlf { nl - 1 } else { nl };
        let size_eol_end = nl + 1;

        let line = &input[size_line_start..size_line_end];
        let mut d_start = 0usize;
        while d_start < line.len() && (line[d_start] == b' ' || line[d_start] == b'\t') {
            d_start += 1;
        }
        let mut d_end = d_start;
        while d_end < line.len() && line[d_end].is_ascii_hexdigit() {
            d_end += 1;
        }
        if d_end == d_start {
            break;
        }
        let Some(size_val) = parse_hex_u64(&line[d_start..d_end]) else {
            break;
        };

        let is_last = size_val == 0;
        if is_last {
            // Find the final empty line after any trailers.
            let mut tpos = size_eol_end;
            let mut final_blank_start = None;
            while tpos < input.len() {
                let line_s = tpos;
                let Some(tnl_rel) = find_byte(&input[tpos..], b'\n') else {
                    break;
                };
                let tnl = tpos + tnl_rel;
                let tend = if tnl > line_s && input[tnl - 1] == b'\r' {
                    tnl - 1
                } else {
                    tnl
                };
                if tend == line_s {
                    final_blank_start = Some(line_s);
                    break;
                }
                tpos = tnl + 1;
            }
            chunks.push(ChunkSpan {
                size_line_start,
                digits_start: size_line_start + d_start,
                digits_end: size_line_start + d_end,
                size_line_end,
                size_eol_end,
                has_crlf,
                size_val,
                is_last: true,
                final_blank_start,
            });
            break;
        }

        chunks.push(ChunkSpan {
            size_line_start,
            digits_start: size_line_start + d_start,
            digits_end: size_line_start + d_end,
            size_line_end,
            size_eol_end,
            has_crlf,
            size_val,
            is_last: false,
            final_blank_start: None,
        });

        let Ok(size_usize) = usize::try_from(size_val) else {
            break;
        };
        let Some(data_end) = size_eol_end.checked_add(size_usize) else {
            break;
        };
        if data_end >= input.len() {
            break;
        }
        if input[data_end] == b'\r' && data_end + 1 < input.len() && input[data_end + 1] == b'\n' {
            pos = data_end + 2;
        } else if input[data_end] == b'\n' {
            pos = data_end + 1;
        } else {
            break;
        }
    }
    chunks
}

fn apply_op(
    op: &'static str,
    input: &[u8],
    parsed: &ParsedRequest,
    rng: &mut XorShift64Star,
) -> Option<Vec<u8>> {
    match op {
        "eol" => op_eol(input, parsed, rng),
        "name-case" => op_name_case(input, parsed, rng),
        "colon-ws" => op_colon_ws(input, parsed, rng),
        "dup-field" => op_dup_field(input, parsed, rng),
        "obs-fold" => op_obs_fold(input, parsed, rng),
        "te" => op_te(input, parsed, rng),
        "cl" => op_cl(input, parsed, rng),
        "chunk" => op_chunk(input, parsed, rng),
        "line" => op_line(input, parsed, rng),
        "path" => op_path(input, parsed, rng),
        "query" => op_query(input, parsed, rng),
        "host" => op_host(input, parsed, rng),
        "byte" => op_byte(input, parsed, rng),
        "cut" => op_cut(input, parsed, rng),
        _ => None,
    }
}

/// `eol`: one CRLF in the head -> LF, CR, CRCRLF, or LF CR.
fn op_eol(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    if parsed.crlf_positions.is_empty() {
        return None;
    }
    let idx = parsed.crlf_positions[rng.gen_range(parsed.crlf_positions.len())];
    let repl: &[u8] = match rng.gen_range(4) {
        0 => b"\n",
        1 => b"\r",
        2 => b"\r\r\n",
        _ => b"\n\r",
    };
    Some(splice(input, idx, idx + 2, repl))
}

/// `name-case`: flip the case of one field name's letters.
fn op_name_case(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    let mut candidates = Vec::new();
    for (idx, f) in parsed.fields.iter().enumerate() {
        if input[f.line_start..f.colon]
            .iter()
            .any(|b| b.is_ascii_alphabetic())
        {
            candidates.push(idx);
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let f = &parsed.fields[candidates[rng.gen_range(candidates.len())]];
    let mut out = input.to_vec();
    for b in &mut out[f.line_start..f.colon] {
        if b.is_ascii_lowercase() {
            *b = b.to_ascii_uppercase();
        } else if b.is_ascii_uppercase() {
            *b = b.to_ascii_lowercase();
        }
    }
    Some(out)
}

/// `colon-ws`: SP or HTAB before a field's colon.
fn op_colon_ws(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    if parsed.fields.is_empty() {
        return None;
    }
    let f = &parsed.fields[rng.gen_range(parsed.fields.len())];
    let ws = if rng.gen_range(2) == 0 { b' ' } else { b'\t' };
    Some(splice(input, f.colon, f.colon, &[ws]))
}

/// `dup-field`: duplicate one field line (prefer content-length, transfer-encoding, host),
/// same or altered value.
fn op_dup_field(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    if parsed.fields.is_empty() {
        return None;
    }
    let mut preferred = Vec::new();
    for (idx, f) in parsed.fields.iter().enumerate() {
        let name = &input[f.line_start..f.colon];
        if eq_ignore_ascii_case(name, b"content-length")
            || eq_ignore_ascii_case(name, b"transfer-encoding")
            || eq_ignore_ascii_case(name, b"host")
        {
            preferred.push(idx);
        }
    }
    let chosen = if !preferred.is_empty() && rng.gen_range(4) < 3 {
        &parsed.fields[preferred[rng.gen_range(preferred.len())]]
    } else {
        &parsed.fields[rng.gen_range(parsed.fields.len())]
    };

    let same = rng.gen_range(2) == 0;
    let eol = &input[chosen.line_end..chosen.eol_end];
    let eol = if eol.is_empty() { b"\r\n" } else { eol };

    let dup_line: Vec<u8> = if same {
        let mut v = input[chosen.line_start..chosen.line_end].to_vec();
        v.extend_from_slice(eol);
        v
    } else {
        let name = &input[chosen.line_start..chosen.colon];
        let orig_val = &input[chosen.val_start..chosen.val_end];
        let alt: Vec<u8> = if eq_ignore_ascii_case(name, b"content-length") {
            if orig_val == b"0" {
                b"5".to_vec()
            } else {
                b"0".to_vec()
            }
        } else if eq_ignore_ascii_case(name, b"transfer-encoding") {
            if eq_ignore_ascii_case(orig_val, b"identity") {
                b"chunked".to_vec()
            } else {
                b"identity".to_vec()
            }
        } else if eq_ignore_ascii_case(name, b"host") {
            if eq_ignore_ascii_case(orig_val, b"evil.example") {
                b"other.example".to_vec()
            } else {
                b"evil.example".to_vec()
            }
        } else {
            let mut v = orig_val.to_vec();
            v.extend_from_slice(b"-alt");
            v
        };
        let mut line = Vec::with_capacity(name.len() + 2 + alt.len() + eol.len());
        line.extend_from_slice(name);
        line.extend_from_slice(b": ");
        line.extend_from_slice(&alt);
        line.extend_from_slice(eol);
        line
    };

    Some(splice(input, chosen.eol_end, chosen.eol_end, &dup_line))
}

/// `obs-fold`: split one field value into a folded continuation line (CRLF + SP/HTAB).
fn op_obs_fold(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    if parsed.fields.is_empty() {
        return None;
    }
    let f = &parsed.fields[rng.gen_range(parsed.fields.len())];
    let fold: &[u8] = if rng.gen_range(2) == 0 {
        b"\r\n "
    } else {
        b"\r\n\t"
    };
    let val_len = f.val_end.saturating_sub(f.val_start);
    if val_len >= 2 && rng.gen_range(2) == 0 {
        let split_at = f.val_start + 1 + rng.gen_range(val_len - 1);
        Some(splice(input, split_at, split_at, fold))
    } else {
        // Fold immediately after the colon (e.g. `Name:\r\n value`).
        Some(splice(input, f.colon + 1, f.val_start, fold))
    }
}

/// `te`: mutate Transfer-Encoding value or add a TE field to a CL request.
fn op_te(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    const TE_VALUES: [&[u8]; 9] = [
        b"Chunked",
        b" chunked",
        b"chunked ",
        b"\tchunked",
        b"chunked, identity",
        b"identity, chunked",
        b"chunked\x0b",
        b"xchunked",
        b"chunked;q=1",
    ];

    let mut te_fields = Vec::new();
    let mut cl_fields = Vec::new();
    for (idx, f) in parsed.fields.iter().enumerate() {
        let name = &input[f.line_start..f.colon];
        if eq_ignore_ascii_case(name, b"transfer-encoding") {
            te_fields.push(idx);
        } else if eq_ignore_ascii_case(name, b"content-length") {
            cl_fields.push(idx);
        }
    }

    if !te_fields.is_empty() {
        let f = &parsed.fields[te_fields[rng.gen_range(te_fields.len())]];
        let val = TE_VALUES[rng.gen_range(TE_VALUES.len())];
        Some(splice(input, f.val_start, f.line_end, val))
    } else if !cl_fields.is_empty() {
        let f = &parsed.fields[cl_fields[rng.gen_range(cl_fields.len())]];
        let insert = b"Transfer-Encoding: chunked\r\n";
        Some(splice(input, f.eol_end, f.eol_end, insert))
    } else {
        None
    }
}

/// `cl`: mutate Content-Length value or add a CL field to a chunked request.
fn op_cl(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    let mut cl_fields = Vec::new();
    let mut te_fields = Vec::new();
    for (idx, f) in parsed.fields.iter().enumerate() {
        let name = &input[f.line_start..f.colon];
        if eq_ignore_ascii_case(name, b"content-length") {
            cl_fields.push(idx);
        } else if eq_ignore_ascii_case(name, b"transfer-encoding")
            && contains_ignore_ascii_case(&input[f.val_start..f.val_end], b"chunked")
        {
            te_fields.push(idx);
        }
    }

    if !cl_fields.is_empty() {
        let f = &parsed.fields[cl_fields[rng.gen_range(cl_fields.len())]];
        let raw_val = &input[f.val_start..f.val_end];
        let body_len = input.len().saturating_sub(parsed.head_end) as u64;
        let n = parse_dec_u64(raw_val).unwrap_or(body_len);

        let mut variants: Vec<String> = Vec::with_capacity(10);
        variants.push(format!("0{}", n));
        variants.push(format!("+{}", n));
        variants.push(format!("{} ", n));
        variants.push(format!(" {}", n));
        variants.push(format!("{},{}", n, n));
        variants.push(format!("{}, {}", n, n));
        variants.push(format!("{}", n.saturating_add(1)));
        if n > 0 {
            variants.push(format!("{}", n - 1));
        }
        variants.push("99999999999999999999".to_string());
        variants.push(format!("0x{:x}", n));

        let choice = &variants[rng.gen_range(variants.len())];
        Some(splice(input, f.val_start, f.line_end, choice.as_bytes()))
    } else if !te_fields.is_empty() {
        let f = &parsed.fields[te_fields[rng.gen_range(te_fields.len())]];
        let body_len = input.len().saturating_sub(parsed.head_end);
        let insert = format!("Content-Length: {}\r\n", body_len);
        Some(splice(input, f.eol_end, f.eol_end, insert.as_bytes()))
    } else {
        None
    }
}

/// `chunk`: mutate a chunk-size line or add trailer fields after the last chunk.
fn op_chunk(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    if parsed.chunks.is_empty() {
        return None;
    }

    // Collect applicable variant tags:
    // 0: flip hex case, 1: leading zeros, 2: ;ext, 3: trailing space after size,
    // 4: 0x prefix, 5: LF-only end, 6: size off by one, 7: last-chunk 00, 8: trailer fields
    let mut hex_letter_chunks = Vec::new();
    let mut crlf_chunks = Vec::new();
    let mut nonzero_chunks = Vec::new();
    let mut last_zero_chunk: Option<usize> = None;
    let mut trailer_chunk: Option<usize> = None;

    for (idx, c) in parsed.chunks.iter().enumerate() {
        if input[c.digits_start..c.digits_end]
            .iter()
            .any(|b| b.is_ascii_alphabetic())
        {
            hex_letter_chunks.push(idx);
        }
        if c.has_crlf {
            crlf_chunks.push(idx);
        }
        if !c.is_last {
            nonzero_chunks.push(idx);
        } else {
            if &input[c.digits_start..c.digits_end] == b"0" {
                last_zero_chunk = Some(idx);
            }
            if c.final_blank_start.is_some() {
                trailer_chunk = Some(idx);
            }
        }
    }

    let mut choices: Vec<u8> = Vec::with_capacity(9);
    if !hex_letter_chunks.is_empty() {
        choices.push(0);
    }
    choices.push(1); // leading zeros
    choices.push(2); // ;ext
    choices.push(3); // trailing space after size
    choices.push(4); // 0x prefix
    if !crlf_chunks.is_empty() {
        choices.push(5);
    }
    if !nonzero_chunks.is_empty() {
        choices.push(6);
    }
    if last_zero_chunk.is_some() {
        choices.push(7);
    }
    if trailer_chunk.is_some() {
        choices.push(8);
    }

    let kind = choices[rng.gen_range(choices.len())];
    match kind {
        0 => {
            let c = &parsed.chunks[hex_letter_chunks[rng.gen_range(hex_letter_chunks.len())]];
            let mut out = input.to_vec();
            for b in &mut out[c.digits_start..c.digits_end] {
                if b.is_ascii_lowercase() {
                    *b = b.to_ascii_uppercase();
                } else if b.is_ascii_uppercase() {
                    *b = b.to_ascii_lowercase();
                }
            }
            Some(out)
        }
        1 => {
            let c = if !nonzero_chunks.is_empty() {
                &parsed.chunks[nonzero_chunks[rng.gen_range(nonzero_chunks.len())]]
            } else {
                &parsed.chunks[rng.gen_range(parsed.chunks.len())]
            };
            Some(splice(input, c.digits_start, c.digits_start, b"00"))
        }
        2 => {
            let c = &parsed.chunks[rng.gen_range(parsed.chunks.len())];
            Some(splice(input, c.digits_end, c.digits_end, b";ext=1"))
        }
        3 => {
            let c = &parsed.chunks[rng.gen_range(parsed.chunks.len())];
            Some(splice(input, c.digits_end, c.digits_end, b" "))
        }
        4 => {
            let c = &parsed.chunks[rng.gen_range(parsed.chunks.len())];
            Some(splice(input, c.digits_start, c.digits_start, b"0x"))
        }
        5 => {
            let c = &parsed.chunks[crlf_chunks[rng.gen_range(crlf_chunks.len())]];
            Some(splice(input, c.size_line_end, c.size_eol_end, b"\n"))
        }
        6 => {
            let c = &parsed.chunks[nonzero_chunks[rng.gen_range(nonzero_chunks.len())]];
            let new_size = if c.size_val > 1 && rng.gen_range(2) == 0 {
                c.size_val - 1
            } else {
                c.size_val.saturating_add(1)
            };
            let s = format!("{:x}", new_size);
            Some(splice(input, c.digits_start, c.digits_end, s.as_bytes()))
        }
        7 => {
            let c = &parsed.chunks[last_zero_chunk?];
            Some(splice(input, c.digits_start, c.digits_end, b"00"))
        }
        8 => {
            let c = &parsed.chunks[trailer_chunk?];
            let pos = c.final_blank_start?;
            Some(splice(input, pos, pos, b"X-Trailer: 1\r\n"))
        }
        _ => None,
    }
}

/// `line`: mutate the request line.
fn op_line(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    let rl = parsed.req_line.as_ref()?;
    let method = &input[..rl.sp1];
    let target = &input[rl.sp1 + 1..rl.sp2];
    let version = &input[rl.sp2 + 1..rl.line_end];

    let mut choices: Vec<u8> = vec![0, 1, 4];
    if version != b"HTTP/1.0" {
        choices.push(2);
    }
    if version != b"http/1.1" {
        choices.push(3);
    }
    if target.starts_with(b"/") {
        choices.push(5);
    }
    if method.iter().any(|b| b.is_ascii_uppercase()) {
        choices.push(6);
    }

    let kind = choices[rng.gen_range(choices.len())];
    match kind {
        0 => {
            // two spaces
            let sp = if rng.gen_range(2) == 0 { rl.sp1 } else { rl.sp2 };
            Some(splice(input, sp, sp, b" "))
        }
        1 => {
            // HTAB separator
            let sp = if rng.gen_range(2) == 0 { rl.sp1 } else { rl.sp2 };
            Some(splice(input, sp, sp + 1, b"\t"))
        }
        2 => Some(splice(input, rl.sp2 + 1, rl.line_end, b"HTTP/1.0")),
        3 => Some(splice(input, rl.sp2 + 1, rl.line_end, b"http/1.1")),
        4 => Some(splice(input, rl.line_end, rl.line_end, b" ")),
        5 => {
            // absolute-form http://<host><target>
            let host = first_host_value(input, parsed).unwrap_or(b"example.com");
            let mut abs = Vec::with_capacity(7 + host.len() + target.len());
            abs.extend_from_slice(b"http://");
            abs.extend_from_slice(host);
            abs.extend_from_slice(target);
            Some(splice(input, rl.sp1 + 1, rl.sp2, &abs))
        }
        6 => {
            let lower: Vec<u8> = method.iter().map(|b| b.to_ascii_lowercase()).collect();
            Some(splice(input, 0, rl.sp1, &lower))
        }
        _ => None,
    }
}

/// `path`: insert ambiguous/traversal tokens into the request path.
fn op_path(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    const TOKENS: [&[u8]; 12] = [
        b"%2e",
        b"%2E%2e",
        b"%2f",
        b"//",
        b"/./",
        b"/../",
        b"\\",
        b"%00",
        b"%252e",
        b"%c0%ae",
        b";x",
        b"#frag",
    ];

    let rl = parsed.req_line.as_ref()?;
    let path = &input[rl.path_start..rl.path_end];
    if path.is_empty() || !path.contains(&b'/') {
        return None;
    }

    let tok = TOKENS[rng.gen_range(TOKENS.len())];
    if tok == b"#frag" {
        // Append fragment at the end of target (or path).
        Some(splice(input, rl.sp2, rl.sp2, tok))
    } else {
        // Insert after the leading `/` (or any `/` if absolute-form) up to path_end.
        let min_pos = if path[0] == b'/' {
            rl.path_start + 1
        } else {
            rl.path_start
        };
        let span = rl.path_end.saturating_sub(min_pos);
        let pos = min_pos + rng.gen_range(span + 1);
        Some(splice(input, pos, pos, tok))
    }
}

/// `query`: duplicate a parameter, empty `&&`, `%26` inside a value, or `?` twice.
fn op_query(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    let rl = parsed.req_line.as_ref()?;
    let (q_start, q_end) = rl.query?;
    let qmark = q_start - 1;
    let query = &input[q_start..q_end];

    // Collect non-empty params and params that have `=`.
    let mut params: Vec<(usize, usize)> = Vec::new();
    let mut eq_params: Vec<(usize, usize, usize)> = Vec::new();
    let mut amp_positions: Vec<usize> = Vec::new();
    let mut p_start = q_start;
    let mut i = q_start;
    while i <= q_end {
        if i == q_end || input[i] == b'&' {
            if i < q_end {
                amp_positions.push(i);
            }
            if i > p_start {
                params.push((p_start, i));
                if let Some(eq_rel) = find_byte(&input[p_start..i], b'=') {
                    eq_params.push((p_start, p_start + eq_rel, i));
                }
            }
            p_start = i + 1;
        }
        i += 1;
    }

    let mut choices: Vec<u8> = vec![1, 3]; // empty &&, ? twice
    if !params.is_empty() {
        choices.push(0); // duplicate a parameter
    }
    if !eq_params.is_empty() {
        choices.push(2); // %26 inside a value
    }

    let kind = choices[rng.gen_range(choices.len())];
    match kind {
        0 => {
            let (ps, pe) = params[rng.gen_range(params.len())];
            let mut insert = Vec::with_capacity(1 + (pe - ps));
            insert.push(b'&');
            insert.extend_from_slice(&input[ps..pe]);
            Some(splice(input, q_end, q_end, &insert))
        }
        1 => {
            if !amp_positions.is_empty() {
                let amp = amp_positions[rng.gen_range(amp_positions.len())];
                Some(splice(input, amp, amp, b"&"))
            } else if query.is_empty() {
                Some(splice(input, q_end, q_end, b"&&"))
            } else {
                Some(splice(input, q_end, q_end, b"&&x=1"))
            }
        }
        2 => {
            let (_, eq_pos, pe) = eq_params[rng.gen_range(eq_params.len())];
            let val_start = eq_pos + 1;
            let pos = if pe > val_start {
                val_start + rng.gen_range(pe - val_start + 1)
            } else {
                val_start
            };
            Some(splice(input, pos, pos, b"%26"))
        }
        3 => Some(splice(input, qmark, qmark, b"?")),
        _ => None,
    }
}

/// `host`: uppercase, trailing dot, `:80`, `:`, `user@` prefix, two hosts comma-joined, `[::1]`.
fn op_host(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    let mut host_fields = Vec::new();
    for (idx, f) in parsed.fields.iter().enumerate() {
        if eq_ignore_ascii_case(&input[f.line_start..f.colon], b"host") {
            host_fields.push(idx);
        }
    }
    if host_fields.is_empty() {
        return None;
    }
    let f = &parsed.fields[host_fields[rng.gen_range(host_fields.len())]];
    let val = &input[f.val_start..f.val_end];

    let mut choices: Vec<u8> = vec![1, 2, 3, 4, 5];
    if val.iter().any(|b| b.is_ascii_lowercase()) {
        choices.push(0);
    }
    if val != b"[::1]" {
        choices.push(6);
    }

    let kind = choices[rng.gen_range(choices.len())];
    let repl: Vec<u8> = match kind {
        0 => val.iter().map(|b| b.to_ascii_uppercase()).collect(),
        1 => {
            // trailing dot (before :port if present and not bracketed IPv6)
            let dot_pos = if !val.starts_with(b"[") {
                find_byte(val, b':').unwrap_or(val.len())
            } else {
                val.len()
            };
            splice(val, dot_pos, dot_pos, b".")
        }
        2 => {
            let mut v = val.to_vec();
            v.extend_from_slice(b":80");
            v
        }
        3 => {
            let mut v = val.to_vec();
            v.push(b':');
            v
        }
        4 => {
            let mut v = Vec::with_capacity(5 + val.len());
            v.extend_from_slice(b"user@");
            v.extend_from_slice(val);
            v
        }
        5 => {
            let mut v = Vec::with_capacity(val.len() * 2 + 2);
            v.extend_from_slice(val);
            v.extend_from_slice(b", ");
            v.extend_from_slice(val);
            v
        }
        6 => b"[::1]".to_vec(),
        _ => return None,
    };

    Some(splice(input, f.val_start, f.val_end, &repl))
}

/// `byte`: insert one of 0x00 0x09 0x0b 0x0c 0x0d 0x7f 0x80 0xff at a position in the head.
fn op_byte(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    const BYTES: [u8; 8] = [0x00, 0x09, 0x0b, 0x0c, 0x0d, 0x7f, 0x80, 0xff];
    if parsed.head_end == 0 {
        return None;
    }
    let b = BYTES[rng.gen_range(BYTES.len())];
    let pos = rng.gen_range(parsed.head_end);
    Some(splice(input, pos, pos, &[b]))
}

/// `cut`: drop one byte of the head, or truncate/extend the body by one byte.
fn op_cut(input: &[u8], parsed: &ParsedRequest, rng: &mut XorShift64Star) -> Option<Vec<u8>> {
    if input.is_empty() {
        return None;
    }
    let body_len = input.len().saturating_sub(parsed.head_end);
    let mut choices: Vec<u8> = Vec::with_capacity(3);
    if parsed.head_end > 0 {
        choices.push(0); // drop one byte of head
    }
    if body_len > 0 {
        choices.push(1); // truncate body by 1 byte
    }
    choices.push(2); // extend body by 1 byte

    let kind = choices[rng.gen_range(choices.len())];
    match kind {
        0 => {
            let pos = rng.gen_range(parsed.head_end);
            Some(splice(input, pos, pos + 1, b""))
        }
        1 => Some(input[..input.len() - 1].to_vec()),
        2 => {
            let mut out = Vec::with_capacity(input.len() + 1);
            out.extend_from_slice(input);
            out.push(b'X');
            Some(out)
        }
        _ => None,
    }
}

fn first_host_value<'a>(input: &'a [u8], parsed: &ParsedRequest) -> Option<&'a [u8]> {
    for f in &parsed.fields {
        if eq_ignore_ascii_case(&input[f.line_start..f.colon], b"host") && f.val_end > f.val_start {
            return Some(&input[f.val_start..f.val_end]);
        }
    }
    None
}

fn splice(input: &[u8], start: usize, end: usize, repl: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() - (end - start) + repl.len());
    out.extend_from_slice(&input[..start]);
    out.extend_from_slice(repl);
    out.extend_from_slice(&input[end..]);
    out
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

fn parse_dec_u64(bytes: &[u8]) -> Option<u64> {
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

fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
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
