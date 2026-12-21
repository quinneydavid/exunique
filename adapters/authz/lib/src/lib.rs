//! SafeReq HTTP/1.1 decision service (`adapters/authz`).
//!
//! Serves nginx `auth_request` (`/nginx`), Traefik/Caddy `forward_auth` (`/forward-auth`), and
//! Envoy `ext_authz` HTTP service mode (`/envoy/...`).
//!
//! Each auth request goes through two verified `safereq_core::check` stages:
//! 1. **outer**: framing lines (`content-length`, `transfer-encoding`) are removed from the head
//!    (framing belongs to the sanitizer tier, not the decision tier) and the auth request head is
//!    checked under a compat outer profile with gateway allowances.
//! 2. **inner**: only after the outer check accepts is the head split, the client's original head
//!    rebuilt for the chosen endpoint, and checked under the user's profile.

#[cfg(test)]
mod tests;

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use safereq_core::{
    check, ClientForwarding, Limits, Mode, Profile, ProfileConfig, ProfileError, Reason, Verdict,
};

pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;

const READ_CHUNK: usize = 16 * 1024;
const OUTER_EXTRA_HEADERS: usize = 32;
const OUTER_EXTRA_HEADER_BYTES: usize = 16384;
const OUTER_EXTRA_FIELD_LINE: usize = 64;
/// The `/envoy` prefix Envoy's HTTP-service mode puts before the original target: the outer request
/// line is this much longer, and its path has one more segment, than the request it stands for.
const ENVOY_PREFIX: &[u8] = b"/envoy";

#[derive(Debug, Clone)]
pub struct Config {
    pub user_profile: Profile,
    pub outer_profile: Profile,
    pub max_connections: usize,
    pub timeout: Duration,
}

impl Config {
    /// Builds both the user profile and the derived outer profile from `user_cfg`.
    pub fn from_profile_config(
        user_cfg: ProfileConfig,
        max_connections: usize,
        timeout: Duration,
    ) -> Result<Config, ProfileError> {
        let outer_cfg = build_outer_config(&user_cfg);
        let user_profile = Profile::new(user_cfg)?;
        let outer_profile = Profile::new(outer_cfg)?;
        Ok(Config {
            user_profile,
            outer_profile,
            max_connections,
            timeout,
        })
    }
}

/// Derives the outer-stage `ProfileConfig` from the user's `ProfileConfig`.
///
/// The outer stage runs in `Compat` mode with `ClientForwarding::Preserve`, unrestricted
/// `allowed_hosts`, and extra header allowances for what gateways add to auth subrequests.
pub fn build_outer_config(user: &ProfileConfig) -> ProfileConfig {
    let mut cfg = user.clone();
    cfg.mode = Mode::Compat;
    cfg.client_forwarding = ClientForwarding::Preserve;
    cfg.allowed_hosts = Vec::new();
    // Gateways such as nginx auth_request and Traefik/Caddy forwardAuth send GET auth requests
    // regardless of the client's original method, so ensure GET is accepted at the outer stage
    // while `inner` still enforces the user's `allowed_methods`.
    if !contains_method(&cfg.allowed_methods, b"GET") {
        cfg.allowed_methods.push(b"GET".to_vec());
    }
    // Room for the `/envoy` prefix, so an original request at the user's limits is judged by the
    // inner check (against the user's limits) instead of being refused by the outer one.
    cfg.limits.max_request_line = cfg.limits.max_request_line.saturating_add(ENVOY_PREFIX.len());
    cfg.limits.max_path_segments = cfg.limits.max_path_segments.saturating_add(1);
    cfg.limits.max_header_count = cfg.limits.max_header_count.saturating_add(OUTER_EXTRA_HEADERS);
    cfg.limits.max_header_bytes = cfg
        .limits
        .max_header_bytes
        .saturating_add(OUTER_EXTRA_HEADER_BYTES);
    let min_field_line = cfg
        .limits
        .max_request_line
        .saturating_add(OUTER_EXTRA_FIELD_LINE);
    if cfg.limits.max_field_line < min_field_line {
        cfg.limits.max_field_line = min_field_line;
    }
    cfg
}

fn contains_method(methods: &[Vec<u8>], target: &[u8]) -> bool {
    let mut i = 0;
    while i < methods.len() {
        if methods[i].as_slice() == target {
            return true;
        }
        i += 1;
    }
    false
}

/// Maximum buffered octets for Step 1 (reading up to the first `\r\n\r\n`):
/// `outer_limits.max_request_line + outer_limits.max_header_bytes + 4` (saturating).
pub fn outer_head_cap(limits: &Limits) -> usize {
    limits
        .max_request_line
        .saturating_add(limits.max_header_bytes)
        .saturating_add(4)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Nginx,
    ForwardAuth,
    Envoy,
}

impl Endpoint {
    pub fn label(self) -> &'static str {
        match self {
            Endpoint::Nginx => "/nginx",
            Endpoint::ForwardAuth => "/forward-auth",
            Endpoint::Envoy => "/envoy",
        }
    }

    pub fn deny_status(self, reason_status: u16) -> u16 {
        match self {
            // nginx auth_request only recognizes 2xx, 401, and 403; any other status fails as 500.
            // The real SafeReq status is returned in `x-safereq-status` for `auth_request_set`.
            Endpoint::Nginx => 403,
            Endpoint::ForwardAuth | Endpoint::Envoy => reason_status,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltRequest {
    pub endpoint: Endpoint,
    pub head: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildError {
    UnknownEndpoint,
    Misconfigured {
        endpoint: Endpoint,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow {
        endpoint: Endpoint,
        method: Vec<u8>,
        path_raw: Vec<u8>,
    },
    Deny {
        endpoint: Option<Endpoint>,
        stage: &'static str,
        reason: Reason,
        status: u16,
    },
    UnknownEndpoint,
    Misconfigured {
        endpoint: Endpoint,
        detail: String,
    },
}

/// Removes every CRLF-delimited field line from `head` whose field name — compared ASCII
/// case-insensitively and exactly (the octets before the first `:`) — is `content-length` or
/// `transfer-encoding`.
///
/// Framing is not the decision tier's job (accurate framing requires the full message octets,
/// which is the sanitizer tier's responsibility). Stripping the gateway's own framing lines also
/// prevents `safereq_core::check` from waiting for a body on auth requests that carry none.
///
/// The request line (first line) and terminating empty line are always preserved. Only well-formed
/// framing lines are removed: a `content-length` whose value is decimal digits, or a
/// `transfer-encoding` whose value is `chunked`, each with optional whitespace around the value.
/// Any malformed line (such as `Content-Length : 5`, obs-fold ` Content-Length: 5`, a line with an
/// embedded bare CR/LF, `Content-Length: 5, 6`, `Content-Length: +5` or `Transfer-Encoding: gzip`)
/// is preserved so the outer `check()` rejects it.
pub fn strip_framing_headers(head: &[u8]) -> Vec<u8> {
    let Some(first_eol) = find_subslice(head, b"\r\n") else {
        return head.to_vec();
    };
    let mut out = Vec::with_capacity(head.len());
    let mut pos = first_eol + 2;
    out.extend_from_slice(&head[..pos]);

    while pos < head.len() {
        let Some(rel) = find_subslice(&head[pos..], b"\r\n") else {
            out.extend_from_slice(&head[pos..]);
            break;
        };
        let line = &head[pos..pos + rel];
        let next_pos = pos + rel + 2;
        if line.is_empty() {
            // Terminating empty line of the head: keep verbatim.
            out.extend_from_slice(&head[pos..]);
            break;
        }
        if !is_exact_framing_field_line(line) {
            out.extend_from_slice(&head[pos..next_pos]);
        }
        pos = next_pos;
    }

    out
}

fn is_exact_framing_field_line(line: &[u8]) -> bool {
    // Do not strip any line containing embedded bare CR or LF; let outer check() reject it.
    if find_byte(line, b'\r').is_some() || find_byte(line, b'\n').is_some() {
        return false;
    }
    let Some(colon) = find_byte(line, b':') else {
        return false;
    };
    let name = &line[..colon];
    let value = trim_ows(&line[colon + 1..]);
    if eq_ignore_ascii_case(name, b"content-length") {
        return !value.is_empty() && value.iter().all(|b| b.is_ascii_digit());
    }
    eq_ignore_ascii_case(name, b"transfer-encoding") && eq_ignore_ascii_case(value, b"chunked")
}

/// Matches an outer request target to an endpoint.
/// For `Endpoint::Envoy`, also returns the original target (everything after `/envoy`, which must
/// begin with `/`).
pub fn match_endpoint(target: &[u8]) -> Option<(Endpoint, Option<&[u8]>)> {
    let path = match find_byte(target, b'?') {
        Some(q) => &target[..q],
        None => target,
    };
    if path == b"/nginx" {
        return Some((Endpoint::Nginx, None));
    }
    if path == b"/forward-auth" {
        return Some((Endpoint::ForwardAuth, None));
    }
    if let Some(rest) = target.strip_prefix(b"/envoy") {
        if rest.starts_with(b"/") {
            return Some((Endpoint::Envoy, Some(rest)));
        }
    }
    None
}

/// Best-effort endpoint guess from raw bytes of an auth request head, used only to choose the
/// deny response status (403 for `/nginx`) and log label when Step 1 or Step 2 denies.
pub fn peek_endpoint(raw: &[u8]) -> Option<Endpoint> {
    let mut line_end = 0;
    while line_end < raw.len() && raw[line_end] != b'\r' && raw[line_end] != b'\n' {
        line_end += 1;
    }
    let first_line = &raw[..line_end];
    let sp1 = find_byte(first_line, b' ')?;
    let after_sp1 = &first_line[sp1 + 1..];
    let target_end = find_byte(after_sp1, b' ').unwrap_or(after_sp1.len());
    let target = &after_sp1[..target_end];
    match_endpoint(target).map(|(ep, _)| ep)
}

struct ParsedField<'a> {
    raw_line: &'a [u8],
    name: &'a [u8],
    value: &'a [u8],
}

/// Splits an outer-accepted HTTP/1.1 request head and rebuilds the client's original request head
/// according to the target endpoint.
pub fn rebuild_original_head(accepted_outer_head: &[u8]) -> Result<RebuiltRequest, RebuildError> {
    let first_eol = find_subslice(accepted_outer_head, b"\r\n")
        .ok_or(RebuildError::UnknownEndpoint)?;
    let req_line = &accepted_outer_head[..first_eol];
    let sp1 = find_byte(req_line, b' ').ok_or(RebuildError::UnknownEndpoint)?;
    let outer_method = &req_line[..sp1];
    let after_sp1 = &req_line[sp1 + 1..];
    let sp2 = find_byte(after_sp1, b' ').ok_or(RebuildError::UnknownEndpoint)?;
    let outer_target = &after_sp1[..sp2];

    let Some((endpoint, envoy_target)) = match_endpoint(outer_target) else {
        return Err(RebuildError::UnknownEndpoint);
    };

    let mut fields: Vec<ParsedField<'_>> = Vec::new();
    let mut pos = first_eol + 2;
    while pos < accepted_outer_head.len() {
        let Some(rel) = find_subslice(&accepted_outer_head[pos..], b"\r\n") else {
            break;
        };
        let raw_line = &accepted_outer_head[pos..pos + rel];
        pos += rel + 2;
        if raw_line.is_empty() {
            break;
        }
        if let Some(colon) = find_byte(raw_line, b':') {
            let name = &raw_line[..colon];
            let value = trim_ows(&raw_line[colon + 1..]);
            fields.push(ParsedField {
                raw_line,
                name,
                value,
            });
        }
    }

    let (orig_method, orig_target, orig_host) = match endpoint {
        Endpoint::Nginx => {
            let method = require_single_header(&fields, endpoint, "x-original-method")?;
            let target = require_single_header(&fields, endpoint, "x-original-uri")?;
            let host = require_single_header(&fields, endpoint, "host")?;
            (method, target, host)
        }
        Endpoint::ForwardAuth => {
            let method = require_single_header(&fields, endpoint, "x-forwarded-method")?;
            let target = require_single_header(&fields, endpoint, "x-forwarded-uri")?;
            let host = require_single_header(&fields, endpoint, "x-forwarded-host")?;
            (method, target, host)
        }
        Endpoint::Envoy => {
            let target = envoy_target.ok_or(RebuildError::UnknownEndpoint)?;
            let host = require_single_header(&fields, endpoint, "host")?;
            (outer_method, target, host)
        }
    };

    // None of the three conventions carries the client's HTTP version (nginx and Traefik/Caddy send
    // method, URI and host; Envoy the method and path), so the rebuilt head states HTTP/1.1, the
    // only version the profile accepts. Which versions reach the gateway is the gateway's (or the
    // sanitizer hop's) business; this service judges the method, target, host and fields.
    let mut head = Vec::with_capacity(accepted_outer_head.len() + 32);
    head.extend_from_slice(orig_method);
    head.push(b' ');
    head.extend_from_slice(orig_target);
    head.extend_from_slice(b" HTTP/1.1\r\n");
    head.extend_from_slice(b"host: ");
    head.extend_from_slice(orig_host);
    head.extend_from_slice(b"\r\n");

    let mut i = 0;
    while i < fields.len() {
        if !should_drop_header(endpoint, fields[i].name) {
            head.extend_from_slice(fields[i].raw_line);
            head.extend_from_slice(b"\r\n");
        }
        i += 1;
    }
    head.extend_from_slice(b"\r\n");

    Ok(RebuiltRequest { endpoint, head })
}

fn require_single_header<'a>(
    fields: &[ParsedField<'a>],
    endpoint: Endpoint,
    header_name: &str,
) -> Result<&'a [u8], RebuildError> {
    let target = header_name.as_bytes();
    let mut found: Option<&'a [u8]> = None;
    let mut i = 0;
    while i < fields.len() {
        if eq_ignore_ascii_case(fields[i].name, target) {
            if found.is_some() {
                return Err(RebuildError::Misconfigured {
                    endpoint,
                    detail: format!("duplicate {}", header_name),
                });
            }
            found = Some(fields[i].value);
        }
        i += 1;
    }
    match found {
        Some(val) => Ok(val),
        None => Err(RebuildError::Misconfigured {
            endpoint,
            detail: format!("missing {}", header_name),
        }),
    }
}

fn should_drop_header(endpoint: Endpoint, name: &[u8]) -> bool {
    // Always dropped across all endpoints: the gateway sets its own host, connection, and framing.
    if eq_ignore_ascii_case(name, b"host")
        || eq_ignore_ascii_case(name, b"connection")
        || eq_ignore_ascii_case(name, b"content-length")
        || eq_ignore_ascii_case(name, b"transfer-encoding")
    {
        return true;
    }
    match endpoint {
        Endpoint::Nginx => {
            eq_ignore_ascii_case(name, b"x-original-method")
                || eq_ignore_ascii_case(name, b"x-original-uri")
        }
        // Only the forwarding fields the gateway itself sets, replacing what the client sent, are
        // dropped (Traefik ForwardAuth and Caddy forward_auth with their reverse proxy both set
        // these). Every other forwarding field (`forwarded`, `x-real-ip`, any other
        // `x-forwarded-*`) may come from the client, so it goes to the inner check, where the
        // profile's `client_forwarding` (reject, strip or preserve) decides, as it does for the
        // other endpoints.
        Endpoint::ForwardAuth => {
            eq_ignore_ascii_case(name, b"x-forwarded-method")
                || eq_ignore_ascii_case(name, b"x-forwarded-uri")
                || eq_ignore_ascii_case(name, b"x-forwarded-host")
                || eq_ignore_ascii_case(name, b"x-forwarded-proto")
                || eq_ignore_ascii_case(name, b"x-forwarded-for")
                || eq_ignore_ascii_case(name, b"x-forwarded-port")
                || eq_ignore_ascii_case(name, b"x-forwarded-server")
        }
        Endpoint::Envoy => {
            starts_with_ignore_ascii_case(name, b"x-envoy-")
                || eq_ignore_ascii_case(name, b"x-request-id")
                || eq_ignore_ascii_case(name, b"x-forwarded-proto")
        }
    }
}

/// Runs Step 2 (outer check) and Step 3 (rebuild + inner check) on a complete auth request head.
pub fn decide_head(
    raw_head: &[u8],
    user_profile: &Profile,
    outer_profile: &Profile,
) -> Decision {
    let stripped = strip_framing_headers(raw_head);
    match check(&stripped, outer_profile) {
        Verdict::Reject { reason, status, .. } => {
            return Decision::Deny {
                endpoint: peek_endpoint(raw_head),
                stage: "outer",
                reason,
                status,
            };
        }
        Verdict::Accept { .. } => {}
    }

    let rebuilt = match rebuild_original_head(&stripped) {
        Ok(r) => r,
        Err(RebuildError::UnknownEndpoint) => return Decision::UnknownEndpoint,
        Err(RebuildError::Misconfigured { endpoint, detail }) => {
            return Decision::Misconfigured { endpoint, detail };
        }
    };

    match check(&rebuilt.head, user_profile) {
        Verdict::Accept { view, .. } => Decision::Allow {
            endpoint: rebuilt.endpoint,
            method: view.method,
            path_raw: view.path_raw,
        },
        Verdict::Reject { reason, status, .. } => Decision::Deny {
            endpoint: Some(rebuilt.endpoint),
            stage: "inner",
            reason,
            status,
        },
    }
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

pub fn format_allow_response() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nx-safereq-verdict: accept\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        .to_vec()
}

/// Formats a SafeReq deny response and returns `(wire_status, response_bytes)`.
pub fn format_deny_response(
    endpoint: Option<Endpoint>,
    reason: Reason,
    reason_status: u16,
) -> (u16, Vec<u8>) {
    let wire_status = match endpoint {
        Some(ep) => ep.deny_status(reason_status),
        None => reason_status,
    };
    let code = reason.code();
    let body = format!("{}\n", code);
    let wire = format!(
        "HTTP/1.1 {} {}\r\n\
         x-safereq-verdict: reject\r\n\
         x-safereq-reason: {}\r\n\
         x-safereq-status: {}\r\n\
         content-type: text/plain\r\n\
         content-length: {}\r\n\
         connection: close\r\n\
         \r\n\
         {}",
        wire_status,
        reason_phrase(wire_status),
        code,
        reason_status,
        body.len(),
        body
    )
    .into_bytes();
    (wire_status, wire)
}

pub fn format_plain_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {} {}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        status,
        reason_phrase(status),
        body.len(),
        body
    )
    .into_bytes()
}

/// Runs the decision service accept loop indefinitely on `listener`.
pub fn serve(listener: TcpListener, config: Config) {
    let stop = Arc::new(AtomicBool::new(false));
    serve_until(listener, config, stop);
}

/// Runs the decision service accept loop until `stop` becomes `true`.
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
            let resp = format_plain_response(503, "busy\n");
            let _ = write_all_retry(&mut client, &resp);
            let _ = client.flush();
            close_gracefully(&mut client);
            eprintln!("deny - outer busy 503");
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
            eprintln!("deny - outer busy 503");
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

enum ReadHeadOutcome {
    Head(Vec<u8>),
    TooLarge(Option<Endpoint>),
    Incomplete(Option<Endpoint>),
    Empty,
}

fn handle_connection(mut client: TcpStream, config: &Config) {
    let _ = client.set_read_timeout(Some(config.timeout));
    let _ = client.set_write_timeout(Some(config.timeout));

    let cap = outer_head_cap(config.outer_profile.limits());
    match read_head(&mut client, cap) {
        ReadHeadOutcome::Empty => {
            eprintln!("deny - outer empty 0");
        }
        ReadHeadOutcome::TooLarge(ep) => {
            let reason = Reason::HeadersTooLarge;
            let (wire_status, resp) = format_deny_response(ep, reason, reason.status());
            let _ = write_all_retry(&mut client, &resp);
            let _ = client.flush();
            eprintln!(
                "deny {} outer {} {}",
                endpoint_label(ep),
                reason.code(),
                wire_status
            );
        }
        ReadHeadOutcome::Incomplete(ep) => {
            let reason = Reason::IncompleteHead;
            let (wire_status, resp) = format_deny_response(ep, reason, reason.status());
            let _ = write_all_retry(&mut client, &resp);
            let _ = client.flush();
            eprintln!(
                "deny {} outer {} {}",
                endpoint_label(ep),
                reason.code(),
                wire_status
            );
        }
        ReadHeadOutcome::Head(head) => {
            match decide_head(&head, &config.user_profile, &config.outer_profile) {
                Decision::Allow {
                    endpoint,
                    method,
                    path_raw,
                } => {
                    let resp = format_allow_response();
                    let _ = write_all_retry(&mut client, &resp);
                    let _ = client.flush();
                    let m = String::from_utf8_lossy(&method);
                    let p = String::from_utf8_lossy(&path_raw);
                    eprintln!("allow {} {} {}", endpoint.label(), m, p);
                }
                Decision::Deny {
                    endpoint,
                    stage,
                    reason,
                    status,
                } => {
                    let (wire_status, resp) = format_deny_response(endpoint, reason, status);
                    let _ = write_all_retry(&mut client, &resp);
                    let _ = client.flush();
                    eprintln!(
                        "deny {} {} {} {}",
                        endpoint_label(endpoint),
                        stage,
                        reason.code(),
                        wire_status
                    );
                }
                Decision::UnknownEndpoint => {
                    let resp = format_plain_response(404, "unknown endpoint\n");
                    let _ = write_all_retry(&mut client, &resp);
                    let _ = client.flush();
                    eprintln!("deny - outer unknown_endpoint 404");
                }
                Decision::Misconfigured { endpoint, detail } => {
                    let body = format!("authz: {}\n", detail);
                    let resp = format_plain_response(500, &body);
                    let _ = write_all_retry(&mut client, &resp);
                    let _ = client.flush();
                    eprintln!("deny {} outer misconfigured 500", endpoint.label());
                }
            }
        }
    }

    close_gracefully(&mut client);
}

/// Ends a connection after its response without a reset: closing a socket that still has unread
/// input makes the kernel send RST, which can destroy the response before the peer reads it. So
/// half-close the write side (the peer sees EOF after the response), then read and discard what
/// the peer still sends, for at most 500 ms and 256 KiB, before closing.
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

fn endpoint_label(ep: Option<Endpoint>) -> &'static str {
    match ep {
        Some(e) => e.label(),
        None => "-",
    }
}

fn read_head<R: Read>(reader: &mut R, cap: usize) -> ReadHeadOutcome {
    let mut buf: Vec<u8> = Vec::new();
    let mut scratch = vec![0u8; READ_CHUNK];

    loop {
        if buf.len() >= cap {
            return ReadHeadOutcome::TooLarge(peek_endpoint(&buf));
        }
        let want = READ_CHUNK.min(cap - buf.len());
        let read_res = loop {
            match reader.read(&mut scratch[..want]) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        match read_res {
            Ok(0) => {
                if buf.is_empty() {
                    return ReadHeadOutcome::Empty;
                }
                return ReadHeadOutcome::Incomplete(peek_endpoint(&buf));
            }
            Ok(n) => {
                let search_from = buf.len().saturating_sub(3);
                buf.extend_from_slice(&scratch[..n]);
                if let Some(rel) = find_subslice(&buf[search_from..], b"\r\n\r\n") {
                    let head_len = search_from + rel + 4;
                    buf.truncate(head_len);
                    return ReadHeadOutcome::Head(buf);
                }
            }
            Err(_) => {
                if buf.is_empty() {
                    return ReadHeadOutcome::Empty;
                }
                return ReadHeadOutcome::Incomplete(peek_endpoint(&buf));
            }
        }
    }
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

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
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

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    if haystack.len() < prefix.len() {
        return false;
    }
    eq_ignore_ascii_case(&haystack[..prefix.len()], prefix)
}
