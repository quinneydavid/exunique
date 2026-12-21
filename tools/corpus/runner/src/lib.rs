//! SafeReq conformance corpus runner (SPEC.md §C2, §D6).

use std::fs;
use std::path::Path;

use safereq_core::{check, Profile, Verdict};
use safereq_support::case::{self, Expect};
use safereq_support::escape;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub mode: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub cases: usize,
    pub entries: Vec<Entry>,
}

impl Report {
    pub fn checks(&self) -> usize {
        self.entries.len()
    }

    pub fn failed(&self) -> usize {
        let mut count = 0;
        for entry in &self.entries {
            if !entry.passed {
                count += 1;
            }
        }
        count
    }

    pub fn print(&self) {
        for entry in &self.entries {
            if entry.passed {
                println!("PASS {} [{}]", entry.id, entry.mode);
            } else {
                println!("FAIL {} [{}]: {}", entry.id, entry.mode, entry.detail);
            }
        }
        println!("{} cases, {} checks, {} failed", self.cases, self.checks(), self.failed());
    }
}

/// Runs all corpus cases found recursively under `dir` against `base`.
pub fn run(dir: &Path, base: &Profile) -> Result<Report, String> {
    let case_dirs = case::find_case_dirs(dir)?;
    if case_dirs.is_empty() {
        return Err(format!("no case.toml found under '{}'", dir.display()));
    }
    let mut report = Report { cases: case_dirs.len(), entries: Vec::new() };

    for case_dir in &case_dirs {
        run_one(case_dir, base, &mut report.entries);
    }

    Ok(report)
}

fn dir_fallback_id(dir: &Path) -> String {
    match dir.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => dir.display().to_string(),
    }
}

fn push_fail(entries: &mut Vec<Entry>, id: &str, mode: &str, detail: String) {
    entries.push(Entry {
        id: id.to_string(),
        mode: mode.to_string(),
        passed: false,
        detail,
    });
}

fn push_pass(entries: &mut Vec<Entry>, id: &str, mode: &str) {
    entries.push(Entry {
        id: id.to_string(),
        mode: mode.to_string(),
        passed: true,
        detail: String::new(),
    });
}

fn run_one(case_dir: &Path, base: &Profile, entries: &mut Vec<Entry>) {
    let case_path = case_dir.join("case.toml");
    let c = match case::load_file(&case_path) {
        Ok(c) => c,
        Err(e) => {
            push_fail(entries, &dir_fallback_id(case_dir), "case", format!("bad case.toml: {}", e));
            return;
        }
    };

    let req_path = case_dir.join("request.bin");
    let request = match fs::read(&req_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            push_fail(entries, &c.id, "case", format!("missing or unreadable request.bin: {}", e));
            return;
        }
    };

    if let Some(src) = &c.source {
        match escape::unescape(src) {
            Ok(expected_req) => {
                if expected_req != request {
                    push_fail(entries, &c.id, "case", "request.bin is stale: run mkreq --corpus".to_string());
                    return;
                }
            }
            Err(e) => {
                push_fail(entries, &c.id, "case", format!("bad source in case.toml: {}", e));
                return;
            }
        }
    }

    let canon_path = case_dir.join("canonical.bin");
    let expected_canonical: Option<Vec<u8>> = if let Some(csrc) = &c.canonical_source {
        let expected_from_src = match escape::unescape(csrc) {
            Ok(bytes) => bytes,
            Err(e) => {
                push_fail(entries, &c.id, "case", format!("bad canonical_source in case.toml: {}", e));
                return;
            }
        };
        match fs::read(&canon_path) {
            Ok(bytes) => {
                if bytes != expected_from_src {
                    push_fail(entries, &c.id, "case", "canonical.bin is stale: run mkreq --corpus".to_string());
                    return;
                }
                Some(bytes)
            }
            Err(_) => {
                push_fail(entries, &c.id, "case", "canonical.bin is stale: run mkreq --corpus".to_string());
                return;
            }
        }
    } else if c.expect == Expect::Accept {
        match fs::read(&canon_path) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                push_fail(entries, &c.id, "case", format!("missing or unreadable canonical.bin: {}", e));
                return;
            }
        }
    } else {
        None
    };

    for &mode in &c.mode {
        let mode_name = mode.name();
        let profile = base.with_mode(mode);
        let verdict = check(&request, &profile);

        match c.expect {
            Expect::Reject => {
                let want = c.reason.unwrap();
                match verdict {
                    Verdict::Reject { reason, .. } if reason == want => {
                        push_pass(entries, &c.id, mode_name);
                    }
                    Verdict::Reject { reason, offset, .. } => {
                        push_fail(
                            entries,
                            &c.id,
                            mode_name,
                            format!("expected reject {}, got reject {} at offset {}", want.code(), reason.code(), offset),
                        );
                    }
                    Verdict::Accept { .. } => {
                        push_fail(
                            entries,
                            &c.id,
                            mode_name,
                            format!("expected reject {}, got accept", want.code()),
                        );
                    }
                }
            }
            Expect::Accept => match verdict {
                Verdict::Reject { reason, status, offset } => {
                    push_fail(
                        entries,
                        &c.id,
                        mode_name,
                        format!("expected accept, got reject {} ({}) at offset {}", reason.code(), status, offset),
                    );
                }
                Verdict::Accept { canonical, view } => {
                    let want = match &expected_canonical {
                        Some(bytes) => bytes,
                        None => {
                            push_fail(entries, &c.id, mode_name, "missing canonical.bin".to_string());
                            continue;
                        }
                    };
                    if canonical.as_slice() != want.as_slice() {
                        push_fail(
                            entries,
                            &c.id,
                            mode_name,
                            describe_mismatch(want, &canonical),
                        );
                        continue;
                    }
                    if let Some(want_query) = &c.view_query {
                        if let Err(msg) = compare_view_query(want_query, &view.query) {
                            push_fail(entries, &c.id, mode_name, msg);
                            continue;
                        }
                    }
                    // Idempotence check (SPEC.md §D6 / T5)
                    match check(&canonical, &profile) {
                        Verdict::Accept { canonical: second, .. } if second == canonical => {}
                        Verdict::Accept { canonical: second, .. } => {
                            push_fail(
                                entries,
                                &c.id,
                                mode_name,
                                format!("idempotence failed: {}", describe_mismatch(&canonical, &second)),
                            );
                            continue;
                        }
                        Verdict::Reject { reason, status, offset } => {
                            push_fail(
                                entries,
                                &c.id,
                                mode_name,
                                format!(
                                    "idempotence failed: canonical output rejected with {} ({}) at offset {}",
                                    reason.code(),
                                    status,
                                    offset
                                ),
                            );
                            continue;
                        }
                    }
                    // Prefix property: every proper prefix of an accepted request must be
                    // rejected with offset == prefix length (so streaming hops know to read more).
                    let mut prefix_ok = true;
                    for k in 0..request.len() {
                        match check(&request[..k], &profile) {
                            Verdict::Reject { offset, .. } if offset == k => {}
                            Verdict::Reject { reason, status, offset } => {
                                push_fail(
                                    entries,
                                    &c.id,
                                    mode_name,
                                    format!(
                                        "prefix check failed at k={}: got reject {} ({}) at offset {}",
                                        k,
                                        reason.code(),
                                        status,
                                        offset
                                    ),
                                );
                                prefix_ok = false;
                                break;
                            }
                            Verdict::Accept { .. } => {
                                push_fail(
                                    entries,
                                    &c.id,
                                    mode_name,
                                    format!("prefix check failed at k={}: got accept", k),
                                );
                                prefix_ok = false;
                                break;
                            }
                        }
                    }
                    if prefix_ok {
                        push_pass(entries, &c.id, mode_name);
                    }
                }
            },
        }
    }
}

fn describe_mismatch(expected: &[u8], got: &[u8]) -> String {
    let min_len = if expected.len() < got.len() { expected.len() } else { got.len() };
    let mut i = 0;
    while i < min_len {
        if expected[i] != got[i] {
            return format!(
                "canonical mismatch at offset {}: expected 0x{:02x} ({} bytes), got 0x{:02x} ({} bytes)",
                i,
                expected[i],
                expected.len(),
                got[i],
                got.len()
            );
        }
        i += 1;
    }
    format!(
        "canonical length mismatch at offset {}: expected {} bytes, got {} bytes",
        min_len,
        expected.len(),
        got.len()
    )
}

/// Compares the view's decoded query with case.toml's `view_query` (mkreq escapes, `name=value` or `name`).
fn compare_view_query(want: &[String], got: &[(Vec<u8>, Option<Vec<u8>>)]) -> Result<(), String> {
    let mut expected: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::with_capacity(want.len());
    for w in want {
        let bytes = escape::unescape(w).map_err(|e| format!("bad view_query entry '{}': {}", w, e))?;
        match bytes.iter().position(|&b| b == b'=') {
            Some(i) => expected.push((bytes[..i].to_vec(), Some(bytes[i + 1..].to_vec()))),
            None => expected.push((bytes, None)),
        }
    }
    if expected.as_slice() == got {
        return Ok(());
    }
    let show = |q: &[(Vec<u8>, Option<Vec<u8>>)]| -> String {
        let mut parts: Vec<String> = Vec::with_capacity(q.len());
        for (n, v) in q {
            match v {
                Some(v) => parts.push(format!("{}={}", escape::escape(n), escape::escape(v))),
                None => parts.push(escape::escape(n)),
            }
        }
        format!("[{}]", parts.join(", "))
    };
    Err(format!("view query mismatch: expected {}, got {}", show(&expected), show(got)))
}
