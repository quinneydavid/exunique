//! SafeReq HTTP/1.1 TCP sanitizer reverse-proxy hop.
//!
//! Reads one HTTP/1.1 request per client connection using `safereq_core::check` to determine
//! framing, forwards exact `canonical` bytes to the upstream on `Accept`, and relays the
//! upstream's response back to the client with `connection: close`.

pub mod response;

#[cfg(test)]
mod tests;

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use safereq_core::{check, Limits, Profile, Reason, RequestView, Verdict};

use crate::response::RelayError;

pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const DEFAULT_CLIENT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 60;
/// Total time a client has to deliver its whole request, however it spaces its reads.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

const READ_CHUNK: usize = 64 * 1024;
const CONTINUE_100: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

#[derive(Debug, Clone)]
pub struct Config {
    pub upstream: Vec<SocketAddr>,
    pub profile: Profile,
    pub max_connections: usize,
    pub client_timeout: Duration,
    pub upstream_timeout: Duration,
    /// Deadline for the whole request, counted from accept; `client_timeout` bounds each read.
    pub request_timeout: Duration,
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

/// Maximum buffered request bytes before stopping reads:
/// `max_request_line + max_header_bytes + max_body + 64 KiB + 20 * max_chunk_count` (saturating).
/// A chunk's framing beyond its data is at most its size line (16 hex digits, CRLF) and the CRLF
/// after its data: 20 octets; chunk extensions and trailers come out of the 64 KiB slack.
pub fn request_cap(limits: &Limits) -> usize {
    let max_body = usize::try_from(limits.max_body).unwrap_or(usize::MAX);
    limits
        .max_request_line
        .saturating_add(limits.max_header_bytes)
        .saturating_add(max_body)
        .saturating_add(64 * 1024)
        .saturating_add(limits.max_chunk_count.saturating_mul(20))
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

pub fn format_error_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {} {}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        status,
        reason_phrase(status),
        body.len(),
        body
    )
    .into_bytes()
}

/// Runs the sanitizer accept loop indefinitely on `listener`.
pub fn serve(listener: TcpListener, config: Config) {
    let stop = Arc::new(AtomicBool::new(false));
    serve_until(listener, config, stop);
}

/// Runs the sanitizer accept loop until `stop` becomes `true`.
pub fn serve_until(listener: TcpListener, config: Config, stop: Arc<AtomicBool>) {
    let config = Arc::new(config);
    let active = Arc::new(AtomicUsize::new(0));

    loop {
        let (mut client, _peer) = match listener.accept() {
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
            drop(client);
            break;
        }
        if !try_acquire(&active, config.max_connections) {
            let _ = client.set_write_timeout(Some(Duration::from_secs(1)));
            let resp = format_error_response(503, "busy\n");
            let _ = write_all_retry(&mut client, &resp);
            let _ = client.flush();
            close_gracefully(&mut client);
            eprintln!("reject busy 503 0");
            continue;
        }

        let guard = ConnGuard {
            active: Arc::clone(&active),
        };
        let cfg = Arc::clone(&config);
        if thread::Builder::new()
            .spawn(move || {
                let _guard = guard;
                handle_connection(client, &cfg);
            })
            .is_err()
        {
            eprintln!("reject busy 503 0");
        }
    }
}

fn try_acquire(active: &AtomicUsize, max: usize) -> bool {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return false;
        }
        match active.compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
}

struct ConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
    }
}

enum ReadOutcome {
    /// `sent_continue`: the hop already answered `100 Continue`, so the upstream's is not relayed.
    Accept { canonical: Vec<u8>, view: RequestView, sent_continue: bool },
    Reject { reason: Reason, status: u16, offset: usize },
    EmptyClose,
}

fn handle_connection(mut client: TcpStream, config: &Config) {
    let _ = client.set_read_timeout(Some(config.client_timeout));
    let _ = client.set_write_timeout(Some(config.client_timeout));

    let deadline = Instant::now() + config.request_timeout;
    match read_and_check(&mut client, &config.profile, config.client_timeout, deadline) {
        ReadOutcome::EmptyClose => {
            eprintln!("reject empty 0 0");
        }
        ReadOutcome::Reject { reason, status, offset } => {
            let body = format!("{}\n", reason.code());
            let resp = format_error_response(status, &body);
            let _ = write_all_retry(&mut client, &resp);
            let _ = client.flush();
            eprintln!("reject {} {} {}", reason.code(), status, offset);
        }
        ReadOutcome::Accept { canonical, view, sent_continue } => {
            forward_and_relay(&mut client, &canonical, &view, sent_continue, config);
        }
    }

    close_gracefully(&mut client);
}

/// Ends a connection after its response without a reset: closing a socket that still has unread
/// input (say, the body of a rejected request) makes the kernel send RST, which can destroy the
/// response before the client reads it. So half-close the write side, then read and discard what
/// the client still sends, for at most 500 ms and 256 KiB, before closing.
fn close_gracefully(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let until = Instant::now() + Duration::from_millis(500);
    let mut scratch = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 256 * 1024 {
        let now = Instant::now();
        if now >= until {
            break;
        }
        let _ = stream.set_read_timeout(Some((until - now).max(Duration::from_millis(1))));
        match stream.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

/// Whether a request head carries `Expect: 100-continue` (field name and value case-insensitive,
/// optional whitespace around the value). Only called after `check` rejected the buffer with
/// `incomplete_body` at its end, so the head is complete and passed every head rule.
fn expects_continue(buf: &[u8]) -> bool {
    for raw in buf.split(|&b| b == b'\n').skip(1) {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            return false;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        if !line[..colon].eq_ignore_ascii_case(b"expect") {
            continue;
        }
        let v = &line[colon + 1..];
        let start = v.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(v.len());
        let end = v.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(start, |i| i + 1);
        if v[start..end].eq_ignore_ascii_case(b"100-continue") {
            return true;
        }
    }
    false
}

/// How long to wait for more octets after a full read whose check was put off: if none come, the
/// buffer is checked then, so a complete request is never held for the whole client timeout.
const SETTLE_MILLIS: u64 = 20;

fn read_and_check(
    client: &mut TcpStream,
    profile: &Profile,
    client_timeout: Duration,
    deadline: Instant,
) -> ReadOutcome {
    let cap = request_cap(profile.limits());
    let mut buf: Vec<u8> = Vec::new();
    let mut scratch = vec![0u8; READ_CHUNK];
    // The buffer length at the last check, and what that check said (None: not checked since).
    let mut last_checked_len: usize = 0;
    let mut last: Option<ReadOutcome> = None;
    let mut sent_continue = false;
    let mut settling = false;

    loop {
        // The buffer is at the cap, or the client is done (EOF, error, timeout): decide now.
        let mut final_check = false;
        let mut check_now = false;
        let now = Instant::now();
        if buf.len() >= cap || now >= deadline {
            final_check = true;
        } else {
            // No read may outlast the request deadline.
            let left = deadline - now;
            let per_read = if settling { Duration::from_millis(SETTLE_MILLIS) } else { client_timeout };
            let _ = client.set_read_timeout(Some(per_read.min(left).max(Duration::from_millis(1))));
            let want = READ_CHUNK.min(cap - buf.len());
            let read_res = loop {
                match client.read(&mut scratch[..want]) {
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    other => break other,
                }
            };
            match read_res {
                Ok(0) => final_check = true,
                Ok(n) => {
                    buf.extend_from_slice(&scratch[..n]);
                    last = None;
                    // Re-check only once the buffer grew by a quarter since the last check, so the checks
                    // together cost a constant factor of the input however the client splits it (one
                    // octet per read included); otherwise read on, and check when the client pauses
                    // for SETTLE_MILLIS. The first read always checks (last_checked_len is 0).
                    check_now = buf.len() - last_checked_len >= last_checked_len / 4;
                    if !check_now {
                        settling = true;
                    }
                }
                Err(e) if settling && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    check_now = true;
                }
                Err(_) => final_check = true,
            }
        }
        if check_now || final_check {
            settling = false;
        }
        if final_check {
            if buf.is_empty() {
                return ReadOutcome::EmptyClose;
            }
            return match last {
                Some(outcome) => outcome,
                None => verdict_to_outcome(check(&buf, profile), sent_continue),
            };
        }
        if !check_now || last.is_some() {
            continue;
        }
        last_checked_len = buf.len();
        match check(&buf, profile) {
            Verdict::Accept { canonical, view } => {
                return ReadOutcome::Accept { canonical, view, sent_continue }
            }
            // Every proper prefix of an accepted request is rejected at its end. The second
            // conjunct of check's Reject arm (core/src/lib.rt) proves that if appending bytes
            // can lead to acceptance under this profile, offset == buf.len().
            Verdict::Reject { reason, status, offset } if offset == buf.len() && buf.len() < cap => {
                // 100 Continue only for a client that asked for it (RFC 9110 §10.1.1), and once.
                if reason == Reason::IncompleteBody && !sent_continue && expects_continue(&buf) {
                    sent_continue = true;
                    if write_all_retry(client, CONTINUE_100).is_err() {
                        return ReadOutcome::Reject { reason, status, offset };
                    }
                    let _ = client.flush();
                }
                last = Some(ReadOutcome::Reject { reason, status, offset });
            }
            Verdict::Reject { reason, status, offset } => return ReadOutcome::Reject { reason, status, offset },
        }
    }
}

fn verdict_to_outcome(verdict: Verdict, sent_continue: bool) -> ReadOutcome {
    match verdict {
        Verdict::Accept { canonical, view } => ReadOutcome::Accept { canonical, view, sent_continue },
        Verdict::Reject { reason, status, offset } => ReadOutcome::Reject { reason, status, offset },
    }
}

fn forward_and_relay(
    client: &mut TcpStream,
    canonical: &[u8],
    view: &RequestView,
    sent_continue: bool,
    config: &Config,
) {
    let mut upstream = match connect_upstream(&config.upstream, config.upstream_timeout) {
        Ok(s) => s,
        Err(timed_out) => {
            let (status, label) = if timed_out {
                (504, "504 connect timeout")
            } else {
                (502, "502 connect failed")
            };
            let resp = format_error_response(status, "upstream\n");
            let _ = write_all_retry(client, &resp);
            let _ = client.flush();
            log_accept(&view.method, &view.path_raw, label);
            return;
        }
    };

    let _ = upstream.set_read_timeout(Some(config.upstream_timeout));
    let _ = upstream.set_write_timeout(Some(config.upstream_timeout));

    if let Err(e) = write_all_retry(&mut upstream, canonical) {
        let (status, label) = if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            (504, "504 write timeout")
        } else {
            (502, "502 write failed")
        };
        let resp = format_error_response(status, "upstream\n");
        let _ = write_all_retry(client, &resp);
        let _ = client.flush();
        log_accept(&view.method, &view.path_raw, label);
        return;
    }
    let _ = upstream.flush();

    match response::relay_with(&mut upstream, client, &view.method, sent_continue) {
        Ok(status) => {
            log_accept(&view.method, &view.path_raw, &format!("{}", status));
        }
        Err(RelayError::TimeoutBeforeSend) => {
            let resp = format_error_response(504, "upstream\n");
            let _ = write_all_retry(client, &resp);
            let _ = client.flush();
            log_accept(&view.method, &view.path_raw, "504 timeout");
        }
        Err(RelayError::BadGatewayBeforeSend(msg)) => {
            let resp = format_error_response(502, "upstream\n");
            let _ = write_all_retry(client, &resp);
            let _ = client.flush();
            log_accept(&view.method, &view.path_raw, &format!("502 {}", msg));
        }
        Err(RelayError::AfterSend(msg)) => {
            log_accept(&view.method, &view.path_raw, &format!("error: {}", msg));
        }
    }
}

fn connect_upstream(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, bool> {
    let mut timed_out = false;
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                    timed_out = true;
                }
            }
        }
    }
    Err(timed_out)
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

fn log_accept(method: &[u8], path_raw: &[u8], outcome: &str) {
    let m = String::from_utf8_lossy(method);
    let p = String::from_utf8_lossy(path_raw);
    eprintln!("accept {} {} -> {}", m, p, outcome);
}
