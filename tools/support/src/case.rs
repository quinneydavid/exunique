//! Parsing corpus `case.toml` files (SPEC.md §C2) and locating case directories.

use std::fs;
use std::path::{Path, PathBuf};

use safereq_core::{Mode, Reason};

use crate::profile::parse_mode;
use crate::toml::{self, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Accept,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub id: String,
    pub title: String,
    pub mode: Vec<Mode>,
    pub expect: Expect,
    pub reason: Option<Reason>,
    pub refs: Vec<String>,
    pub tags: Vec<String>,
    pub source: Option<String>,
    pub canonical_source: Option<String>,
    /// Accept cases: the decoded query the view must hold, one mkreq-escaped `name=value` per parameter in
    /// order (`name` alone for a parameter without `=`).
    pub view_query: Option<Vec<String>>,
}


/// Resolves a wire reason code (SPEC.md §A10) to a `Reason`.
pub fn reason_from_code(code: &str) -> Option<Reason> {
    let mut i = 0;
    while i < Reason::ALL.len() {
        if Reason::ALL[i].code() == code {
            return Some(Reason::ALL[i]);
        }
        i += 1;
    }
    None
}

/// Parses `case.toml` text into a `Case`.
pub fn parse(text: &str) -> Result<Case, String> {
    let entries = toml::parse(text).map_err(|e| format!("TOML error: {}", e))?;

    let mut id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut mode: Option<Vec<Mode>> = None;
    let mut expect: Option<Expect> = None;
    let mut reason_str: Option<String> = None;
    let mut refs: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();
    let mut source: Option<String> = None;
    let mut canonical_source: Option<String> = None;
    let mut view_query: Option<Vec<String>> = None;

    for (key, value) in entries {
        match key.as_str() {
            "id" => id = Some(expect_str(&key, &value)?.to_string()),
            "title" => title = Some(expect_str(&key, &value)?.to_string()),
            "mode" => {
                let list = expect_str_list(&key, &value)?;
                if list.is_empty() {
                    return Err("key 'mode' must not be empty".to_string());
                }
                let mut modes: Vec<Mode> = Vec::with_capacity(list.len());
                for m_str in &list {
                    let m = parse_mode(m_str)?;
                    if modes.iter().any(|existing: &Mode| *existing == m) {
                        return Err(format!("duplicate mode '{}' in 'mode'", m_str));
                    }
                    modes.push(m);
                }
                mode = Some(modes);
            }
            "expect" => {
                let s = expect_str(&key, &value)?;
                expect = Some(match s {
                    "accept" => Expect::Accept,
                    "reject" => Expect::Reject,
                    _ => return Err(format!("invalid expect '{}': expected \"accept\" or \"reject\"", s)),
                });
            }
            "reason" => reason_str = Some(expect_str(&key, &value)?.to_string()),
            "refs" => refs = expect_str_list(&key, &value)?,
            "tags" => tags = expect_str_list(&key, &value)?,
            "source" => source = Some(expect_str(&key, &value)?.to_string()),
            "canonical_source" => canonical_source = Some(expect_str(&key, &value)?.to_string()),
            "view_query" => view_query = Some(expect_str_list(&key, &value)?),
            _ => return Err(format!("unknown case.toml key '{}'", key)),
        }
    }

    let id = match id {
        Some(s) if !s.is_empty() => s,
        Some(_) => return Err("key 'id' must not be empty".to_string()),
        None => return Err("missing required key 'id'".to_string()),
    };
    let title = title.ok_or_else(|| "missing required key 'title'".to_string())?;
    let mode = mode.ok_or_else(|| "missing required key 'mode'".to_string())?;
    let expect = expect.ok_or_else(|| "missing required key 'expect'".to_string())?;

    let reason = match (expect, reason_str) {
        (Expect::Reject, Some(code)) => match reason_from_code(&code) {
            Some(r) => Some(r),
            None => return Err(format!("unknown reason code '{}'", code)),
        },
        (Expect::Reject, None) => {
            return Err("missing required key 'reason' for expect = \"reject\"".to_string());
        }
        (Expect::Accept, Some(_)) => {
            return Err("key 'reason' is not allowed when expect = \"accept\"".to_string());
        }
        (Expect::Accept, None) => None,
    };

    if expect == Expect::Reject && canonical_source.is_some() {
        return Err("key 'canonical_source' is not allowed when expect = \"reject\"".to_string());
    }

    if expect == Expect::Reject && view_query.is_some() {
        return Err("key 'view_query' is not allowed when expect = \"reject\"".to_string());
    }

    Ok(Case { id, title, mode, expect, reason, refs, tags, source, canonical_source, view_query })
}

/// Reads and parses `case.toml` from `path`.
pub fn load_file(path: &Path) -> Result<Case, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    parse(&text)
}

/// Recursively finds every directory under `root` that contains a `case.toml` file, sorted by path.
pub fn find_case_dirs(root: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = fs::metadata(root)
        .map_err(|e| format!("cannot access '{}': {}", root.display(), e))?;
    if !meta.is_dir() {
        return Err(format!("'{}' is not a directory", root.display()));
    }
    let mut out: Vec<PathBuf> = Vec::new();
    walk_dirs(root, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut has_case = false;
    let iter = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {}", dir.display(), e))?;
    for entry_res in iter {
        let entry = entry_res
            .map_err(|e| format!("failed to read entry in '{}': {}", dir.display(), e))?;
        // fs::metadata follows symlinks: under Bazel every corpus file is a symlink into the source tree, and
        // DirEntry::file_type would call it neither a file nor a directory (the corpus test then found 0 cases).
        let ft = fs::metadata(entry.path())
            .map_err(|e| format!("failed to inspect '{}': {}", entry.path().display(), e))?;
        if ft.is_dir() {
            subdirs.push(entry.path());
        } else if ft.is_file() && entry.file_name() == "case.toml" {
            has_case = true;
        }
    }
    if has_case {
        out.push(dir.to_path_buf());
    }
    subdirs.sort();
    for sub in subdirs {
        walk_dirs(&sub, out)?;
    }
    Ok(())
}

fn expect_str<'a>(key: &str, value: &'a Value) -> Result<&'a str, String> {
    match value {
        Value::Str(s) => Ok(s.as_str()),
        other => Err(format!("key '{}' expects a string, got {}", key, other.type_name())),
    }
}

fn expect_str_list(key: &str, value: &Value) -> Result<Vec<String>, String> {
    let items = match value {
        Value::Array(arr) => arr,
        other => return Err(format!("key '{}' expects an array of strings, got {}", key, other.type_name())),
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Str(s) => out.push(s.clone()),
            other => {
                return Err(format!(
                    "key '{}' expects an array of strings, got element of type {}",
                    key,
                    other.type_name()
                ));
            }
        }
    }
    Ok(out)
}
