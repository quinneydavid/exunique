//! SafeReq differential harness echo origin server (SPEC.md §C3).
//!
//! Records the exact octets of every HTTP request forwarded to the data port, answers with a
//! base64 echo over keep-alive, and exposes a JSON log + reset API on the control port.

#[cfg(test)]
mod tests;

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use safereq_support::base64;
use safereq_support::json::JsonWriter;

pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 2000;
pub const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LOG_ENTRIES: usize = 10_000;

const IO_CHUNK: usize = 16 * 1024;
const CONTROL_MAX_HEAD: usize = 16 * 1024;
const CONTROL_TIMEOUT_SECS: u64 = 5;
const DATA_WRITE_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone)]
pub struct Config {
    pub idle_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_millis(DEFAULT_IDLE_TIMEOUT_MS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub conn: u64,
    pub seq: u64,
    pub complete: bool,
    pub bytes: Vec<u8>,
}

pub struct CaptureLog {
    entries: Mutex<Vec<Capture>>,
    next_conn: AtomicU64,
}

impl CaptureLog {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            next_conn: AtomicU64::new(1),
        }
    }

    pub fn next_conn_id(&self) -> u64 {
        self.next_conn.fetch_add(1, Ordering::Relaxed)
    }

    pub fn push(&self, entry: Capture) {
        let mut guard = self.entries.lock().unwrap();
        if guard.len() < MAX_LOG_ENTRIES {
            guard.push(entry);
        }
    }

    pub fn snapshot(&self) -> Vec<Capture> {
        let guard = self.entries.lock().unwrap();
        guard.clone()
    }

    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap();
        guard.clear();
    }

    pub fn to_json(&self) -> String {
        let entries = self.snapshot();
        format_captures_json(&entries)
    }
}

pub fn format_captures_json(entries: &[Capture]) -> String {
    let mut w = JsonWriter::new();
    w.begin_array();
    for entry in entries {
        w.begin_object();
        w.key("conn");
        w.u64(entry.conn);
        w.key("seq");
        w.u64(entry.seq);
        w.key("complete");
        w.bool(entry.complete);
        w.key("b64");
        let encoded = base64::encode(&entry.bytes);
        w.str(&encoded);
        w.end_object();
    }
    w.end_array();
    w.finish()
}

/// Runs both the control and data accept loops indefinitely.
pub fn serve(data_listener: TcpListener, control_listener: TcpListener, config: Config) {
    let log = Arc::new(CaptureLog::new());
    let stop = Arc::new(AtomicBool::new(false));
    let ctrl_log = Arc::clone(&log);
    let ctrl_stop = Arc::clone(&stop);
    let _ctrl = thread::spawn(move || {
        serve_control_until(control_listener, ctrl_log, ctrl_stop);
    });
    serve_data_until(data_listener, log, config.idle_timeout, stop);
}

/// Runs the data port accept loop until `stop` becomes `true`.
pub fn serve_data_until(
    listener: TcpListener,
    log: Arc<CaptureLog>,
    idle_timeout: Duration,
    stop: Arc<AtomicBool>,
) {
    loop {
        let (stream, _peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if stop.load(Ordering::Acquire) {
            drop(stream);
            break;
        }
        let log_clone = Arc::clone(&log);
        let _ = thread::Builder::new().spawn(move || {
            handle_data_conn(stream, &log_clone, idle_timeout);
        });
    }
}

/// Runs the control port accept loop until `stop` becomes `true`.
pub fn serve_control_until(
    listener: TcpListener,
    log: Arc<CaptureLog>,
    stop: Arc<AtomicBool>,
) {
    loop {
        let (stream, _peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if stop.load(Ordering::Acquire) {
            drop(stream);
            break;
        }
        let log_clone = Arc::clone(&log);
        let _ = thread::Builder::new().spawn(move || {
            handle_control_conn(stream, &log_clone);
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameResult {
    Complete(usize),
    NeedMore,
    Malformed,
}

fn handle_data_conn(mut stream: TcpStream, log: &CaptureLog, idle_timeout: Duration) {
    let _ = stream.set_read_timeout(Some(idle_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(DATA_WRITE_TIMEOUT_SECS)));

    let conn_id = log.next_conn_id();
    let mut seq: u64 = 0;
    let mut buf: Vec<u8> = Vec::new();
    let mut scratch = vec![0u8; IO_CHUNK];

    loop {
        match try_frame_request(&buf) {
            FrameResult::Complete(end) => {
                let capture_bytes = buf[..end].to_vec();
                let remaining = buf.len() - end;
                if remaining > 0 {
                    buf.copy_within(end.., 0);
                    buf.truncate(remaining);
                } else {
                    buf.clear();
                }

                let b64 = base64::encode(&capture_bytes);
                log.push(Capture {
                    conn: conn_id,
                    seq,
                    complete: true,
                    bytes: capture_bytes,
                });
                seq += 1;

                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{}",
                    b64.len(),
                    b64
                );
                if write_all_retry(&mut stream, resp.as_bytes()).is_err() {
                    break;
                }
                let _ = stream.flush();
                continue;
            }
            FrameResult::Malformed => {
                if !buf.is_empty() {
                    log.push(Capture {
                        conn: conn_id,
                        seq,
                        complete: false,
                        bytes: buf,
                    });
                }
                break;
            }
            FrameResult::NeedMore => {}
        }

        if buf.len() >= MAX_CAPTURE_BYTES {
            log.push(Capture {
                conn: conn_id,
                seq,
                complete: false,
                bytes: buf,
            });
            break;
        }

        let want = scratch.len().min(MAX_CAPTURE_BYTES - buf.len());
        let read_res = loop {
            match stream.read(&mut scratch[..want]) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                other => break other,
            }
        };

        match read_res {
            Ok(0) => {
                if !buf.is_empty() {
                    log.push(Capture {
                        conn: conn_id,
                        seq,
                        complete: false,
                        bytes: buf,
                    });
                }
                break;
            }
            Ok(n) => {
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(_) => {
                if !buf.is_empty() {
                    log.push(Capture {
                        conn: conn_id,
                        seq,
                        complete: false,
                        bytes: buf,
                    });
                }
                break;
            }
        }
    }

    let _ = stream.shutdown(Shutdown::Both);
}

fn handle_control_conn(mut stream: TcpStream, log: &CaptureLog) {
    let timeout = Duration::from_secs(CONTROL_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut buf: Vec<u8> = Vec::new();
    let mut scratch = [0u8; 4096];
    let head_end;
    loop {
        if let Some(end) = find_head_end(&buf) {
            head_end = end;
            break;
        }
        if buf.len() >= CONTROL_MAX_HEAD {
            let _ = write_all_retry(
                &mut stream,
                b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let want = scratch.len().min(CONTROL_MAX_HEAD - buf.len());
        let read_res = loop {
            match stream.read(&mut scratch[..want]) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        match read_res {
            Ok(0) | Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
        }
    }

    let head = &buf[..head_end];
    let first_line = match find_byte(head, b'\n') {
        Some(nl) => strip_cr(&head[..nl]),
        None => strip_cr(head),
    };
    let mut parts = first_line.split(|&b| b == b' ');
    let method = parts.next().unwrap_or(b"");
    let target = parts.next().unwrap_or(b"");

    let resp: Vec<u8> = if method == b"GET" && (target == b"/log" || target.starts_with(b"/log?")) {
        let body = log.to_json();
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    } else if method == b"POST" && (target == b"/reset" || target.starts_with(b"/reset?")) {
        log.clear();
        b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_vec()
    } else {
        b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
    };

    let _ = write_all_retry(&mut stream, &resp);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn try_frame_request(buf: &[u8]) -> FrameResult {
    let Some(head_end) = find_head_end(buf) else {
        return FrameResult::NeedMore;
    };

    let head = &buf[..head_end];
    let mut has_chunked = false;
    let mut first_cl: Option<u64> = None;

    // Skip the request line (up to first '\n').
    if let Some(first_nl) = find_byte(head, b'\n') {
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
            if eq_ignore_ascii_case(name, b"transfer-encoding") {
                if contains_ignore_ascii_case(val, b"chunked") {
                    has_chunked = true;
                }
            } else if eq_ignore_ascii_case(name, b"content-length") {
                if first_cl.is_none() && !val.is_empty() && all_ascii_digits(val) {
                    match parse_u64_digits(val) {
                        Some(n) => first_cl = Some(n),
                        None => return FrameResult::Malformed,
                    }
                }
            }
        }
    }

    if has_chunked {
        let mut pos = head_end;
        loop {
            let Some(nl_rel) = find_byte(&buf[pos..], b'\n') else {
                return FrameResult::NeedMore;
            };
            let line = strip_cr(&buf[pos..pos + nl_rel]);
            pos += nl_rel + 1;
            let Some(size) = parse_chunk_size(line) else {
                return FrameResult::Malformed;
            };
            if size == 0 {
                loop {
                    let Some(tnl_rel) = find_byte(&buf[pos..], b'\n') else {
                        return FrameResult::NeedMore;
                    };
                    let tline = strip_cr(&buf[pos..pos + tnl_rel]);
                    pos += tnl_rel + 1;
                    if tline.is_empty() {
                        return FrameResult::Complete(pos);
                    }
                }
            }
            let Some(size_usize) = usize::try_from(size).ok() else {
                return FrameResult::Malformed;
            };
            let Some(data_end) = pos.checked_add(size_usize) else {
                return FrameResult::Malformed;
            };
            if data_end > MAX_CAPTURE_BYTES {
                return FrameResult::Malformed;
            }
            if buf.len() < data_end {
                return FrameResult::NeedMore;
            }
            pos = data_end;
            if pos >= buf.len() {
                return FrameResult::NeedMore;
            }
            if buf[pos] == b'\r' {
                if pos + 1 >= buf.len() {
                    return FrameResult::NeedMore;
                }
                if buf[pos + 1] == b'\n' {
                    pos += 2;
                } else {
                    return FrameResult::Malformed;
                }
            } else if buf[pos] == b'\n' {
                pos += 1;
            } else {
                return FrameResult::Malformed;
            }
        }
    } else if let Some(cl) = first_cl {
        let Some(cl_usize) = usize::try_from(cl).ok() else {
            return FrameResult::Malformed;
        };
        let Some(total) = head_end.checked_add(cl_usize) else {
            return FrameResult::Malformed;
        };
        if total > MAX_CAPTURE_BYTES {
            return FrameResult::Malformed;
        }
        if buf.len() >= total {
            FrameResult::Complete(total)
        } else {
            FrameResult::NeedMore
        }
    } else {
        FrameResult::Complete(head_end)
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

fn write_all_retry<W: Write>(writer: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match writer.write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
