//! SafeReq differential harness driver library (SPEC.md §C3–C4).
//!
//! Sends every `request.bin` under a corpus directory (and optionally fuzzer-generated mutations
//! of each case) through each target gateway to the echo origin, compares the captured upstream
//! bytes against `safereq_core::check`, writes per-target JSON reports plus `summary.md`, and
//! optionally exports disagreeing mutations as candidate cases for review.

pub mod classify;
pub mod echo_client;
pub mod report;

#[cfg(test)]
mod tests;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use safereq_core::{check, Mode, Profile, Verdict};
use safereq_support::base64;
use safereq_support::case;
use safereq_support::escape;
use safereq_support::toml::{self, Value};

use crate::classify::{classify, Class, DiffField, EchoCapture};
use crate::echo_client::EchoClientError;
use crate::report::{
    format_summary_md, format_target_json, CaseResult, OracleSummary, TargetReport,
};

pub const DEFAULT_READ_TIMEOUT_MS: u64 = 1500;
pub const DEFAULT_ECHO_INITIAL_WAIT_MS: u64 = 100;
pub const DEFAULT_ECHO_POLL_INTERVAL_MS: u64 = 50;
pub const DEFAULT_ECHO_MAX_WAIT_MS: u64 = 1000;
pub const DEFAULT_SEED: u64 = 1;

const CONNECT_TIMEOUT_SECS: u64 = 3;
const WRITE_TIMEOUT_SECS: u64 = 5;
const MAX_DRAIN_BYTES: usize = 16 * 1024 * 1024;
const MAX_STATUS_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub addr: String,
}

#[derive(Debug, Clone)]
pub struct CorpusCase {
    pub id: String,
    pub title: String,
    pub request: Vec<u8>,
    pub op: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub targets: Vec<Target>,
    pub echo_control: Vec<SocketAddr>,
    pub profile: Profile,
    pub read_timeout: Duration,
    pub echo_initial_wait: Duration,
    pub echo_poll_interval: Duration,
    pub echo_max_wait: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    Config(String),
    Unreachable(String),
}

/// Resolves a `host:port` string to one or more `SocketAddr`s.
pub fn resolve_addrs(addr: &str) -> Result<Vec<SocketAddr>, String> {
    let iter = addr
        .to_socket_addrs()
        .map_err(|e| format!("invalid address '{}': {}", addr, e))?;
    let addrs: Vec<SocketAddr> = iter.collect();
    if addrs.is_empty() {
        return Err(format!("address '{}' resolved to no socket addresses", addr));
    }
    Ok(addrs)
}

/// Parses a `targets.toml` file of the form `targets = ["nginx=127.0.0.1:18101", ...]`.
pub fn parse_targets(text: &str) -> Result<Vec<Target>, String> {
    let entries = toml::parse(text).map_err(|e| format!("TOML error: {}", e))?;
    let mut targets_val: Option<Vec<String>> = None;

    for (key, value) in entries {
        if key == "targets" {
            let arr = match value {
                Value::Array(items) => items,
                other => {
                    return Err(format!(
                        "key 'targets' expects an array of strings, got {}",
                        other.type_name()
                    ));
                }
            };
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::Str(s) => list.push(s),
                    other => {
                        return Err(format!(
                            "key 'targets' expects strings, got {}",
                            other.type_name()
                        ));
                    }
                }
            }
            targets_val = Some(list);
        } else {
            return Err(format!("unknown key '{}' in targets file", key));
        }
    }

    let raw_list = targets_val.ok_or_else(|| "missing required key 'targets'".to_string())?;
    if raw_list.is_empty() {
        return Err("'targets' list must not be empty".to_string());
    }

    let mut targets: Vec<Target> = Vec::with_capacity(raw_list.len());
    for entry in raw_list {
        let Some((name, addr)) = entry.split_once('=') else {
            return Err(format!(
                "invalid target entry '{}': expected 'name=host:port'",
                entry
            ));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid target name '{}'", name));
        }
        if addr.is_empty() {
            return Err(format!("missing address for target '{}'", name));
        }
        if targets.iter().any(|t| t.name == name) {
            return Err(format!("duplicate target name '{}'", name));
        }
        targets.push(Target {
            name: name.to_string(),
            addr: addr.to_string(),
        });
    }

    Ok(targets)
}

/// Loads `targets.toml` from disk.
pub fn load_targets_file(path: &Path) -> Result<Vec<Target>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read targets file '{}': {}", path.display(), e))?;
    parse_targets(&text).map_err(|e| format!("in targets file '{}': {}", path.display(), e))
}

/// Recursively finds every `request.bin` under `root` (following symlinks for Bazel runfiles),
/// sorted by path, loading `id` and `title` from a sibling `case.toml` when present.
pub fn load_corpus_cases(root: &Path) -> Result<Vec<CorpusCase>, String> {
    let meta = fs::metadata(root)
        .map_err(|e| format!("cannot access corpus '{}': {}", root.display(), e))?;
    if !meta.is_dir() {
        return Err(format!("corpus '{}' is not a directory", root.display()));
    }
    let mut req_paths: Vec<PathBuf> = Vec::new();
    walk_request_bins(root, &mut req_paths)?;
    req_paths.sort();

    if req_paths.is_empty() {
        return Err(format!("no request.bin found under '{}'", root.display()));
    }

    let mut cases = Vec::with_capacity(req_paths.len());
    for req_path in req_paths {
        let request = fs::read(&req_path)
            .map_err(|e| format!("failed to read '{}': {}", req_path.display(), e))?;
        let dir = req_path.parent().unwrap_or(root);
        let fallback_id = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| req_path.display().to_string());
        let case_toml = dir.join("case.toml");
        let (id, title) = if fs::metadata(&case_toml).map(|m| m.is_file()).unwrap_or(false) {
            match case::load_file(&case_toml) {
                Ok(c) => (c.id, c.title),
                Err(_) => (fallback_id, String::new()),
            }
        } else {
            (fallback_id, String::new())
        };
        cases.push(CorpusCase {
            id,
            title,
            request,
            op: None,
        });
    }
    Ok(cases)
}

/// Expands `corpus` with up to `mutations_per_case` deterministic mutations per corpus case.
///
/// Mutation IDs follow `<case id>~<k>.<op>` (e.g. `SMG-001~03.te`), with `k` 1-indexed and
/// zero-padded to at least 2 digits.
pub fn expand_with_mutations(
    corpus: &[CorpusCase],
    mutations_per_case: usize,
    seed: u64,
) -> Vec<CorpusCase> {
    if mutations_per_case == 0 {
        return corpus.to_vec();
    }
    let width = mutations_per_case.to_string().len().max(2);
    let mut expanded = Vec::with_capacity(corpus.len().saturating_mul(mutations_per_case + 1));

    for (idx, c) in corpus.iter().enumerate() {
        expanded.push(c.clone());
        let cseed = mix_case_seed(seed, idx, &c.id);
        let muts = mutate::mutations(&c.request, cseed, mutations_per_case);
        for (k, m) in muts.into_iter().enumerate() {
            let num = format!("{:0width$}", k + 1, width = width);
            let id = format!("{}~{}.{}", c.id, num, m.op);
            let title = if c.title.is_empty() {
                format!("mutation {} of {}", m.op, c.id)
            } else {
                format!("{} (mutation {})", c.title, m.op)
            };
            expanded.push(CorpusCase {
                id,
                title,
                request: m.bytes,
                op: Some(m.op.to_string()),
            });
        }
    }

    expanded
}

fn mix_case_seed(seed: u64, idx: usize, id: &str) -> u64 {
    let mut h = seed ^ 0xCBF2_9CE4_8422_2325u64;
    h = h.wrapping_mul(0x0000_0100_0000_01B3u64) ^ (idx as u64);
    for &b in id.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3u64);
    }
    h
}

fn walk_request_bins(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let iter = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {}", dir.display(), e))?;
    for entry_res in iter {
        let entry = entry_res
            .map_err(|e| format!("failed to read entry in '{}': {}", dir.display(), e))?;
        let path = entry.path();
        let meta = fs::metadata(&path)
            .map_err(|e| format!("failed to inspect '{}': {}", path.display(), e))?;
        if meta.is_dir() {
            subdirs.push(path);
        } else if meta.is_file() && entry.file_name() == "request.bin" {
            out.push(path);
        }
    }
    subdirs.sort();
    for sub in subdirs {
        walk_request_bins(&sub, out)?;
    }
    Ok(())
}

/// Runs all `cases` against each configured target and returns the per-target reports.
pub fn run_all(config: &RunConfig, cases: &[CorpusCase]) -> Result<Vec<TargetReport>, RunError> {
    // Verify echo control is reachable before running any case.
    echo_client::reset(&config.echo_control).map_err(map_echo_err)?;

    // Resolve and probe each target up front so unreachable targets fail fast with exit 3.
    let mut resolved: Vec<(String, Vec<SocketAddr>)> = Vec::with_capacity(config.targets.len());
    for t in &config.targets {
        let addrs = resolve_addrs(&t.addr).map_err(RunError::Config)?;
        probe_target(&t.name, &addrs)?;
        resolved.push((t.name.clone(), addrs));
    }

    let mut reports = Vec::with_capacity(resolved.len());
    for (name, addrs) in resolved {
        let mut results = Vec::with_capacity(cases.len());
        let mut connected_any = false;

        for c in cases {
            echo_client::reset(&config.echo_control).map_err(map_echo_err)?;

            let target_status = match send_to_target(&addrs, &c.request, config.read_timeout) {
                Ok(status) => {
                    connected_any = true;
                    status
                }
                Err(_) => "connection reset".to_string(),
            };

            let captures = poll_echo_log(
                &config.echo_control,
                config.echo_initial_wait,
                config.echo_poll_interval,
                config.echo_max_wait,
            )
            .map_err(map_echo_err)?;
            let verdict = check(&c.request, &config.profile);
            let classification = classify(&verdict, &captures);

            let oracle = match &verdict {
                Verdict::Accept { .. } => OracleSummary::Accept,
                Verdict::Reject { reason, status, .. } => OracleSummary::Reject {
                    reason: reason.code().to_string(),
                    status: *status,
                },
            };

            let forwarded_b64 = if classification.class.records_forwarded() {
                captures
                    .iter()
                    .map(|cap| base64::encode(&cap.bytes))
                    .collect()
            } else {
                Vec::new()
            };

            results.push(CaseResult {
                id: c.id.clone(),
                title: c.title.clone(),
                op: c.op.clone(),
                oracle,
                target_status,
                captures: captures.len(),
                class: classification.class,
                differs: classification.differs,
                byte_identical: classification.byte_identical,
                forwarded_b64,
            });
        }

        if !cases.is_empty() && !connected_any {
            return Err(RunError::Unreachable(format!(
                "target '{}' could not be reached for any case",
                name
            )));
        }

        reports.push(TargetReport { name, results });
    }

    Ok(reports)
}

/// Writes `DIR/<target>.json` for each target and `DIR/summary.md`.
pub fn write_reports(out_dir: &Path, reports: &[TargetReport]) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "failed to create output directory '{}': {}",
            out_dir.display(),
            e
        )
    })?;
    for report in reports {
        let json_path = out_dir.join(format!("{}.json", report.name));
        let json = format_target_json(&report.results);
        fs::write(&json_path, json.as_bytes())
            .map_err(|e| format!("failed to write '{}': {}", json_path.display(), e))?;
    }
    let summary_path = out_dir.join("summary.md");
    let summary = format_summary_md(reports);
    fs::write(&summary_path, summary.as_bytes())
        .map_err(|e| format!("failed to write '{}': {}", summary_path.display(), e))?;
    Ok(())
}

/// Writes candidate cases for every mutation that triggered `over-accept`, `split`, or
/// `divergent` (with a differing field other than `path-encoding`) on at least one gateway
/// target (`name != "sanitizer"`).
///
/// Writes `DIR/<mutation id>/request.bin` and `DIR/<mutation id>/case.toml`. Returns the number
/// of candidate cases written.
pub fn write_candidates(
    dir: &Path,
    profile: &Profile,
    cases: &[CorpusCase],
    reports: &[TargetReport],
) -> Result<usize, String> {
    fs::create_dir_all(dir).map_err(|e| {
        format!(
            "failed to create candidates directory '{}': {}",
            dir.display(),
            e
        )
    })?;

    let mode_str = match profile.mode() {
        Mode::Strict => "strict",
        Mode::Compat => "compat",
    };

    let mut written = 0usize;
    for c in cases {
        let Some(op) = &c.op else {
            continue;
        };

        let mut disagreed: Vec<String> = Vec::new();
        for report in reports {
            if report.name == "sanitizer" {
                continue;
            }
            let Some(res) = report.results.iter().find(|r| r.id == c.id) else {
                continue;
            };
            if !is_candidate_disagreement(res) {
                continue;
            }
            match res.class {
                Class::OverAccept => disagreed.push(format!("{} (over-accept)", report.name)),
                Class::Split => disagreed.push(format!("{} (split)", report.name)),
                Class::Divergent => {
                    let mut fields = String::new();
                    for (idx, d) in res.differs.iter().enumerate() {
                        if idx > 0 {
                            fields.push_str(", ");
                        }
                        fields.push_str(d.as_str());
                    }
                    disagreed.push(format!("{} (divergent: {})", report.name, fields));
                }
                _ => {}
            }
        }

        if disagreed.is_empty() {
            continue;
        }

        let case_dir = dir.join(&c.id);
        fs::create_dir_all(&case_dir).map_err(|e| {
            format!(
                "failed to create candidate directory '{}': {}",
                case_dir.display(),
                e
            )
        })?;

        let req_path = case_dir.join("request.bin");
        fs::write(&req_path, &c.request)
            .map_err(|e| format!("failed to write '{}': {}", req_path.display(), e))?;

        let verdict = check(&c.request, profile);
        let title = format!("mutation {}: {}", op, disagreed.join(", "));
        let escaped_source = escape::escape(&c.request);

        let mut toml_out = String::new();
        toml_out.push_str(&format!("id     = {}\n", toml_basic_string(&c.id)));
        toml_out.push_str(&format!("title  = {}\n", toml_basic_string(&title)));
        toml_out.push_str(&format!("mode   = [\"{}\"]\n", mode_str));
        match verdict {
            Verdict::Accept { .. } => {
                toml_out.push_str("expect = \"accept\"\n");
            }
            Verdict::Reject { reason, .. } => {
                toml_out.push_str("expect = \"reject\"\n");
                toml_out.push_str(&format!(
                    "reason = {}\n",
                    toml_basic_string(reason.code())
                ));
            }
        }
        toml_out.push_str(&format!(
            "tags   = [\"candidate\", {}]\n",
            toml_basic_string(op)
        ));
        toml_out.push_str(&format!(
            "source = {}\n",
            toml_source_string(&escaped_source)
        ));

        let toml_path = case_dir.join("case.toml");
        fs::write(&toml_path, toml_out.as_bytes())
            .map_err(|e| format!("failed to write '{}': {}", toml_path.display(), e))?;
        written += 1;
    }

    Ok(written)
}

/// The high-value classes (SPEC.md §C3): several upstream requests from one input, or a forwarded request
/// whose method, path, query or body differs from the canonical form. Over-accepts, partial streams, host
/// rewrites and percent-encoding differences are counted in summary.md but are not candidates: default-config
/// gateways produce them by the hundred.
fn is_candidate_disagreement(r: &CaseResult) -> bool {
    match r.class {
        Class::Split => true,
        Class::Divergent => r.differs.iter().any(|&d| {
            matches!(d, DiffField::Method | DiffField::Path | DiffField::Query | DiffField::Body)
        }),
        _ => false,
    }
}

fn toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_source_string(escaped: &str) -> String {
    if !escaped.contains('\'') {
        format!("'{}'", escaped)
    } else {
        toml_basic_string(escaped)
    }
}

fn poll_echo_log(
    addrs: &[SocketAddr],
    initial_wait: Duration,
    poll_interval: Duration,
    max_wait: Duration,
) -> Result<Vec<EchoCapture>, EchoClientError> {
    let start = Instant::now();
    if !initial_wait.is_zero() {
        thread::sleep(initial_wait);
    }
    let mut prev = echo_client::get_log(addrs)?;
    if poll_interval.is_zero() || max_wait.is_zero() {
        return Ok(prev);
    }
    loop {
        let elapsed = start.elapsed();
        if elapsed >= max_wait {
            return Ok(prev);
        }
        let remaining = max_wait.saturating_sub(elapsed);
        let wait = if poll_interval < remaining {
            poll_interval
        } else {
            remaining
        };
        thread::sleep(wait);
        let curr = echo_client::get_log(addrs)?;
        if curr == prev {
            return Ok(curr);
        }
        prev = curr;
    }
}

fn map_echo_err(err: EchoClientError) -> RunError {
    match err {
        EchoClientError::Unreachable(msg) => RunError::Unreachable(msg),
        EchoClientError::Protocol(msg) => RunError::Unreachable(msg),
    }
}

fn probe_target(name: &str, addrs: &[SocketAddr]) -> Result<(), RunError> {
    let mut last_err = String::from("no addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(CONNECT_TIMEOUT_SECS)) {
            Ok(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
                return Ok(());
            }
            Err(e) => last_err = format!("{}: {}", addr, e),
        }
    }
    Err(RunError::Unreachable(format!(
        "target '{}' unreachable: {}",
        name, last_err
    )))
}

fn send_to_target(
    addrs: &[SocketAddr],
    request: &[u8],
    read_timeout: Duration,
) -> Result<String, ()> {
    let mut stream = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(addr, Duration::from_secs(CONNECT_TIMEOUT_SECS)) {
            stream = Some(s);
            break;
        }
    }
    let mut stream = stream.ok_or(())?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(WRITE_TIMEOUT_SECS)));

    let mut write_reset = false;
    let mut pos = 0;
    while pos < request.len() {
        match stream.write(&request[pos..]) {
            Ok(0) => {
                write_reset = true;
                break;
            }
            Ok(n) => pos += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                write_reset = true;
                break;
            }
        }
    }
    let _ = stream.flush();

    let mut buf: Vec<u8> = Vec::new();
    let mut saw_reset = false;
    let mut scratch = [0u8; 8192];

    while buf.len() < MAX_DRAIN_BYTES {
        let want = scratch.len().min(MAX_DRAIN_BYTES - buf.len());
        match stream.read(&mut scratch[..want]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&scratch[..n]);
                if response_complete(&buf) {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                ) =>
            {
                saw_reset = true;
                break;
            }
            Err(_) => break,
        }
    }

    let _ = stream.shutdown(Shutdown::Both);

    if !buf.is_empty() {
        let line_end = match find_byte(&buf, b'\n') {
            Some(idx) => idx.min(MAX_STATUS_LINE_BYTES),
            None => buf.len().min(MAX_STATUS_LINE_BYTES),
        };
        let mut first_line = &buf[..line_end];
        if let Some(stripped) = first_line.strip_suffix(b"\r") {
            first_line = stripped;
        }
        Ok(String::from_utf8_lossy(first_line).into_owned())
    } else if saw_reset || write_reset {
        Ok("connection reset".to_string())
    } else {
        Ok("no response".to_string())
    }
}

/// Returns `true` as soon as `buf` holds one complete HTTP/1.x response: status line, head,
/// then its `Content-Length` body, or chunked body to the end, or no body for 1xx/204/304.
pub(crate) fn response_complete(buf: &[u8]) -> bool {
    let Some(head_end) = find_head_end(buf) else {
        return false;
    };
    let head = &buf[..head_end];
    let first_nl = find_byte(head, b'\n').unwrap_or(head.len());
    let status_line = strip_cr(&head[..first_nl]);
    let Some(status_code) = parse_status_code(status_line) else {
        return false;
    };

    if (100..=199).contains(&status_code) || status_code == 204 || status_code == 304 {
        return true;
    }

    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    if first_nl < head.len() {
        let mut pos = first_nl + 1;
        while pos < head.len() {
            let nl_rel = find_byte(&head[pos..], b'\n').unwrap_or(head.len() - pos);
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
            if eq_ignore_ascii_case(name, b"transfer-encoding") {
                if contains_ignore_ascii_case(val, b"chunked") {
                    is_chunked = true;
                }
            } else if eq_ignore_ascii_case(name, b"content-length") {
                if content_length.is_none() {
                    if let Some(n) = parse_u64_digits(val) {
                        content_length = Some(n);
                    }
                }
            }
        }
    }

    if is_chunked {
        chunked_body_complete(&buf[head_end..])
    } else if let Some(cl) = content_length {
        match usize::try_from(cl) {
            Ok(n) => buf.len() >= head_end.saturating_add(n),
            Err(_) => false,
        }
    } else {
        false
    }
}

fn chunked_body_complete(raw: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(nl_rel) = find_byte(&raw[pos..], b'\n') else {
            return false;
        };
        let line = strip_cr(&raw[pos..pos + nl_rel]);
        pos += nl_rel + 1;
        let Some(size) = parse_chunk_size(line) else {
            return false;
        };
        if size == 0 {
            loop {
                let Some(tnl_rel) = find_byte(&raw[pos..], b'\n') else {
                    return false;
                };
                let tline = strip_cr(&raw[pos..pos + tnl_rel]);
                pos += tnl_rel + 1;
                if tline.is_empty() {
                    return true;
                }
            }
        }
        let Ok(size_usize) = usize::try_from(size) else {
            return false;
        };
        let Some(data_end) = pos.checked_add(size_usize) else {
            return false;
        };
        if raw.len() < data_end {
            return false;
        }
        pos = data_end;
        if pos >= raw.len() {
            return false;
        }
        if raw[pos] == b'\r' {
            if pos + 1 >= raw.len() || raw[pos + 1] != b'\n' {
                return false;
            }
            pos += 2;
        } else if raw[pos] == b'\n' {
            pos += 1;
        } else {
            return false;
        }
    }
}

fn parse_status_code(line: &[u8]) -> Option<u16> {
    if !line.starts_with(b"HTTP/") {
        return None;
    }
    let sp = find_byte(line, b' ')?;
    let rest = &line[sp + 1..];
    if rest.len() < 3 {
        return None;
    }
    let mut code: u16 = 0;
    for &b in &rest[..3] {
        if !b.is_ascii_digit() {
            return None;
        }
        code = code * 10 + (b - b'0') as u16;
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return None;
    }
    Some(code)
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
