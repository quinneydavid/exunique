//! Unit tests and loopback integration tests for `authz`.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use safereq_core::{ClientForwarding, Limits, Mode, Profile, ProfileConfig, Reason};

use crate::{
    build_outer_config, decide_head, format_allow_response, format_deny_response, outer_head_cap,
    rebuild_original_head, serve_until, strip_framing_headers, Config, Decision, Endpoint,
    RebuildError,
};

// ---------------------------------------------------------------------------
// Unit tests: outer profile, strip_framing_headers (head'), and rebuild
// ---------------------------------------------------------------------------

#[test]
fn unit_outer_config_and_head_cap() {
    let mut user = ProfileConfig::defaults();
    user.mode = Mode::Strict;
    user.client_forwarding = ClientForwarding::Reject;
    user.allowed_hosts = vec![b"app.example".to_vec()];
    user.allowed_methods = vec![b"POST".to_vec()];
    user.limits.max_request_line = 10_000;
    user.limits.max_field_line = 4_096;
    user.limits.max_header_bytes = 16_384;
    user.limits.max_header_count = 100;

    let outer = build_outer_config(&user);
    assert_eq!(outer.mode, Mode::Compat);
    assert_eq!(outer.client_forwarding, ClientForwarding::Preserve);
    assert!(outer.allowed_hosts.is_empty());
    assert!(outer.allowed_methods.iter().any(|m| m.as_slice() == b"POST"));
    assert!(outer.allowed_methods.iter().any(|m| m.as_slice() == b"GET"));
    assert_eq!(outer.limits.max_header_count, 132);
    assert_eq!(outer.limits.max_header_bytes, 32_768);
    assert_eq!(outer.limits.max_field_line, 10_070);
    assert_eq!(outer.limits.max_request_line, 10_006);
    assert_eq!(outer.limits.max_path_segments, user.limits.max_path_segments + 1);

    assert_eq!(
        outer_head_cap(&outer.limits),
        outer.limits.max_request_line + outer.limits.max_header_bytes + 4
    );

    let huge = Limits {
        max_request_line: usize::MAX,
        max_field_line: 1,
        max_header_bytes: usize::MAX,
        max_header_count: 1,
        max_body: 1,
        max_path_segments: 1,
        max_query_params: 1,
        max_chunk_count: 1,
    };
    assert_eq!(outer_head_cap(&huge), usize::MAX);
}

#[test]
fn unit_strip_framing_headers_head_prime() {
    // Removes content-length and transfer-encoding case-insensitively while preserving order.
    let head = b"POST /nginx HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 Content-Length: 42\r\n\
                 X-Keep: one\r\n\
                 TRANSFER-ENCODING: chunked\r\n\
                 content-length: 0\r\n\
                 X-Keep-2: two\r\n\
                 transfer-encoding: gzip\r\n\
                 \r\n";
    assert_eq!(
        strip_framing_headers(head),
        b"POST /nginx HTTP/1.1\r\n\
          Host: example.com\r\n\
          X-Keep: one\r\n\
          X-Keep-2: two\r\n\
          transfer-encoding: gzip\r\n\
          \r\n"
    );

    // Malformed framing values are kept, so the outer check() refuses them instead of the
    // service silently dropping them.
    for bad in [
        &b"Content-Length: 5, 6"[..],
        &b"Content-Length: +5"[..],
        &b"Content-Length: "[..],
        &b"Content-Length: 0x10"[..],
        &b"Transfer-Encoding: chunked, gzip"[..],
        &b"Transfer-Encoding: identity"[..],
    ] {
        let mut h = b"GET /nginx HTTP/1.1\r\nHost: example.com\r\n".to_vec();
        h.extend_from_slice(bad);
        h.extend_from_slice(b"\r\n\r\n");
        assert_eq!(strip_framing_headers(&h), h, "{}", String::from_utf8_lossy(bad));
    }
    // Optional whitespace around a well-formed value is fine.
    assert_eq!(
        strip_framing_headers(b"GET /nginx HTTP/1.1\r\nHost: e\r\nContent-Length:\t7 \r\n\r\n"),
        b"GET /nginx HTTP/1.1\r\nHost: e\r\n\r\n"
    );

    // Space before colon is NOT an exact match: must stay so outer check() rejects it.
    let space_before_colon = b"GET /nginx HTTP/1.1\r\n\
                               Host: example.com\r\n\
                               Content-Length : 5\r\n\
                               Transfer-Encoding\t: chunked\r\n\
                               \r\n";
    assert_eq!(strip_framing_headers(space_before_colon), space_before_colon);

    // Leading space (obs-fold) is NOT removed: must stay so outer check() rejects obs_fold.
    let obs_fold = b"GET /nginx HTTP/1.1\r\n\
                     Host: example.com\r\n\
                     Content-Length: 5\r\n\
                     \x20Content-Length: 6\r\n\
                     \r\n";
    assert_eq!(
        strip_framing_headers(obs_fold),
        b"GET /nginx HTTP/1.1\r\n\
          Host: example.com\r\n\
          \x20Content-Length: 6\r\n\
          \r\n"
    );

    // Embedded bare LF inside a line starting with Content-Length must NOT be stripped.
    let bare_lf_inside = b"GET /nginx HTTP/1.1\r\n\
                           Content-Length: 5\nEvil: 1\r\n\
                           Host: example.com\r\n\
                           \r\n";
    assert_eq!(strip_framing_headers(bare_lf_inside), bare_lf_inside);
}

#[test]
fn unit_rebuild_nginx() {
    let outer = b"GET /nginx?ignored=1 HTTP/1.1\r\n\
                  Host:  EXAMPLE.com:80 \r\n\
                  Connection: keep-alive\r\n\
                  X-Original-Method:  POST \r\n\
                  X-Original-URI: /api/v1/items?a=1\r\n\
                  X-Custom:  keep me  \r\n\
                  Accept: application/json\r\n\
                  \r\n";
    let rebuilt = rebuild_original_head(outer).unwrap();
    assert_eq!(rebuilt.endpoint, Endpoint::Nginx);
    assert_eq!(
        rebuilt.head,
        b"POST /api/v1/items?a=1 HTTP/1.1\r\n\
          host: EXAMPLE.com:80\r\n\
          X-Custom:  keep me  \r\n\
          Accept: application/json\r\n\
          \r\n"
    );

    // Missing required header -> Misconfigured.
    let missing_uri = b"GET /nginx HTTP/1.1\r\n\
                        Host: example.com\r\n\
                        X-Original-Method: GET\r\n\
                        \r\n";
    assert!(matches!(
        rebuild_original_head(missing_uri),
        Err(RebuildError::Misconfigured {
            endpoint: Endpoint::Nginx,
            ..
        })
    ));

    // Duplicate required header -> Misconfigured.
    let dup_method = b"GET /nginx HTTP/1.1\r\n\
                       Host: example.com\r\n\
                       X-Original-Method: GET\r\n\
                       X-Original-Method: POST\r\n\
                       X-Original-URI: /ok\r\n\
                       \r\n";
    assert!(matches!(
        rebuild_original_head(dup_method),
        Err(RebuildError::Misconfigured {
            endpoint: Endpoint::Nginx,
            ..
        })
    ));
}

#[test]
fn unit_rebuild_forward_auth() {
    let outer = b"GET /forward-auth?gw=traefik HTTP/1.1\r\n\
                  Host: authz.example:9000\r\n\
                  Connection: close\r\n\
                  X-Forwarded-Method: PUT\r\n\
                  X-Forwarded-Uri: /users/42?x=1\r\n\
                  X-Forwarded-Host: api.example.com\r\n\
                  X-Forwarded-For: 203.0.113.10\r\n\
                  X-Forwarded-Proto: https\r\n\
                  X-Forwarded-Port: 443\r\n\
                  X-Forwarded-Prefix: /v1\r\n\
                  X-Real-Ip: 203.0.113.10\r\n\
                  Forwarded: for=203.0.113.10;proto=https\r\n\
                  X-Client-Ip: 198.51.100.7\r\n\
                  Authorization: Bearer tok\r\n\
                  \r\n";
    let rebuilt = rebuild_original_head(outer).unwrap();
    assert_eq!(rebuilt.endpoint, Endpoint::ForwardAuth);
    assert_eq!(
        rebuilt.head,
        b"PUT /users/42?x=1 HTTP/1.1\r\n\
          host: api.example.com\r\n\
          X-Forwarded-Prefix: /v1\r\n\
          X-Real-Ip: 203.0.113.10\r\n\
          Forwarded: for=203.0.113.10;proto=https\r\n\
          X-Client-Ip: 198.51.100.7\r\n\
          Authorization: Bearer tok\r\n\
          \r\n"
    );

    // Duplicate X-Forwarded-Host -> Misconfigured.
    let dup_host = b"GET /forward-auth HTTP/1.1\r\n\
                     Host: authz.example\r\n\
                     X-Forwarded-Method: GET\r\n\
                     X-Forwarded-Uri: /ok\r\n\
                     X-Forwarded-Host: a.example\r\n\
                     X-Forwarded-Host: b.example\r\n\
                     \r\n";
    assert!(matches!(
        rebuild_original_head(dup_host),
        Err(RebuildError::Misconfigured {
            endpoint: Endpoint::ForwardAuth,
            ..
        })
    ));
}

#[test]
fn unit_rebuild_envoy_and_unknown_endpoints() {
    let outer = b"DELETE /envoy/p?a=1&a=2 HTTP/1.1\r\n\
                  Host: app.example.com\r\n\
                  Connection: keep-alive\r\n\
                  X-Envoy-Internal: true\r\n\
                  X-Envoy-Original-Path: /p\r\n\
                  X-Request-Id: req-123\r\n\
                  X-Forwarded-Proto: https\r\n\
                  X-Trace: abc\r\n\
                  \r\n";
    let rebuilt = rebuild_original_head(outer).unwrap();
    assert_eq!(rebuilt.endpoint, Endpoint::Envoy);
    assert_eq!(
        rebuilt.head,
        b"DELETE /p?a=1&a=2 HTTP/1.1\r\n\
          host: app.example.com\r\n\
          X-Trace: abc\r\n\
          \r\n"
    );

    // Root path under /envoy/
    let root = b"GET /envoy/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    let rebuilt_root = rebuild_original_head(root).unwrap();
    assert_eq!(rebuilt_root.endpoint, Endpoint::Envoy);
    assert_eq!(
        rebuilt_root.head,
        b"GET / HTTP/1.1\r\nhost: app.example.com\r\n\r\n"
    );

    // Non-matching targets -> UnknownEndpoint.
    for bad in [
        &b"GET /envoy HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        &b"GET /envoy?a=1 HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        &b"GET /envoy2/p HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        &b"GET /nginx/sub HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        &b"GET /forward-auth/sub HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        &b"GET /other HTTP/1.1\r\nHost: a\r\n\r\n"[..],
    ] {
        assert_eq!(rebuild_original_head(bad), Err(RebuildError::UnknownEndpoint));
    }
}

#[test]
fn unit_response_formatting() {
    assert_eq!(
        format_allow_response(),
        b"HTTP/1.1 200 OK\r\n\
          x-safereq-verdict: accept\r\n\
          content-length: 0\r\n\
          connection: close\r\n\
          \r\n"
    );

    let (st_nginx, wire_nginx) = format_deny_response(Some(Endpoint::Nginx), Reason::DotSegment, 400);
    assert_eq!(st_nginx, 403);
    assert_eq!(
        wire_nginx,
        b"HTTP/1.1 403 Forbidden\r\n\
          x-safereq-verdict: reject\r\n\
          x-safereq-reason: dot_segment\r\n\
          x-safereq-status: 400\r\n\
          content-type: text/plain\r\n\
          content-length: 12\r\n\
          connection: close\r\n\
          \r\n\
          dot_segment\n"
    );

    let (st_fa, wire_fa) =
        format_deny_response(Some(Endpoint::ForwardAuth), Reason::HostNotAllowed, 421);
    assert_eq!(st_fa, 421);
    assert_eq!(
        wire_fa,
        b"HTTP/1.1 421 Misdirected Request\r\n\
          x-safereq-verdict: reject\r\n\
          x-safereq-reason: host_not_allowed\r\n\
          x-safereq-status: 421\r\n\
          content-type: text/plain\r\n\
          content-length: 17\r\n\
          connection: close\r\n\
          \r\n\
          host_not_allowed\n"
    );
}

// ---------------------------------------------------------------------------
// Loopback test helpers
// ---------------------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(cfg: ProfileConfig) -> Self {
        let config = Config::from_profile_config(cfg, 64, Duration::from_secs(5)).unwrap();
        Self::start_with_config(config)
    }

    fn start_with_config(config: Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            serve_until(listener, config, stop_clone);
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn send_and_read_all(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream.write_all(request).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    resp
}

struct ParsedResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let want = name.to_ascii_lowercase();
        for (k, v) in &self.headers {
            if k == &want {
                return Some(v.as_str());
            }
        }
        None
    }
}

fn parse_response(raw: &[u8]) -> ParsedResponse {
    let sep = crate::find_subslice(raw, b"\r\n\r\n").expect("response must have CRLF CRLF");
    let head = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("missing status line");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .expect("missing status code")
        .parse()
        .expect("invalid status code");
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').expect("header missing colon");
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    ParsedResponse {
        status,
        headers,
        body: raw[sep + 4..].to_vec(),
    }
}

fn assert_allow(raw: &[u8]) {
    let resp = parse_response(raw);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("x-safereq-verdict"), Some("accept"));
    assert_eq!(resp.header("connection"), Some("close"));
    assert!(resp.body.is_empty());
}

fn assert_deny(raw: &[u8], expected_wire_status: u16, expected_reason: &str, expected_reason_status: u16) {
    let resp = parse_response(raw);
    assert_eq!(resp.status, expected_wire_status);
    assert_eq!(resp.header("x-safereq-verdict"), Some("reject"));
    assert_eq!(resp.header("x-safereq-reason"), Some(expected_reason));
    assert_eq!(
        resp.header("x-safereq-status"),
        Some(expected_reason_status.to_string().as_str())
    );
    assert_eq!(resp.header("content-type"), Some("text/plain"));
    assert_eq!(resp.header("connection"), Some("close"));
    let expected_body = format!("{}\n", expected_reason);
    assert_eq!(resp.body, expected_body.as_bytes());
    assert_eq!(
        resp.header("content-length"),
        Some(expected_body.len().to_string().as_str())
    );
}

fn nginx_auth_req(method: &str, uri: &str, host: &str, extra_headers: &str) -> Vec<u8> {
    format!(
        "GET /nginx HTTP/1.1\r\n\
         Host: {}\r\n\
         Connection: close\r\n\
         X-Original-Method: {}\r\n\
         X-Original-URI: {}\r\n\
         {}\r\n",
        host, method, uri, extra_headers
    )
    .into_bytes()
}

fn forward_auth_req(method: &str, uri: &str, host: &str, extra_headers: &str) -> Vec<u8> {
    format!(
        "GET /forward-auth HTTP/1.1\r\n\
         Host: authz.example:9000\r\n\
         Connection: close\r\n\
         X-Forwarded-Method: {}\r\n\
         X-Forwarded-Uri: {}\r\n\
         X-Forwarded-Host: {}\r\n\
         {}\r\n",
        method, uri, host, extra_headers
    )
    .into_bytes()
}

fn envoy_auth_req(method: &str, orig_target: &str, host: &str, extra_headers: &str) -> Vec<u8> {
    format!(
        "{} /envoy{} HTTP/1.1\r\n\
         Host: {}\r\n\
         Connection: close\r\n\
         X-Envoy-Internal: true\r\n\
         X-Request-Id: abc-123\r\n\
         X-Forwarded-Proto: https\r\n\
         {}\r\n",
        method, orig_target, host, extra_headers
    )
    .into_bytes()
}

// ---------------------------------------------------------------------------
// Loopback integration tests (requirements 1 through 8 + Step 1 / busy checks)
// ---------------------------------------------------------------------------

#[test]
fn integration_1_clean_and_dot_segment_all_endpoints() {
    let srv = TestServer::start(ProfileConfig::defaults());

    // Clean requests -> 200 on every endpoint.
    assert_allow(&send_and_read_all(
        srv.addr,
        &nginx_auth_req("GET", "/a/b?x=1", "example.com", "Accept: */*\r\n"),
    ));
    assert_allow(&send_and_read_all(
        srv.addr,
        &forward_auth_req("POST", "/a/b?x=1", "example.com", "Accept: */*\r\n"),
    ));
    assert_allow(&send_and_read_all(
        srv.addr,
        &envoy_auth_req("GET", "/a/b?x=1", "example.com", "Accept: */*\r\n"),
    ));

    // Dot segment (/a/../b) -> deny dot_segment (403 on nginx with x-safereq-status 400; 400 elsewhere).
    assert_deny(
        &send_and_read_all(srv.addr, &nginx_auth_req("GET", "/a/../b", "example.com", "")),
        403,
        "dot_segment",
        400,
    );
    assert_deny(
        &send_and_read_all(
            srv.addr,
            &forward_auth_req("GET", "/a/../b", "example.com", ""),
        ),
        400,
        "dot_segment",
        400,
    );
    assert_deny(
        &send_and_read_all(srv.addr, &envoy_auth_req("GET", "/a/../b", "example.com", "")),
        400,
        "dot_segment",
        400,
    );

    srv.stop();
}

#[test]
fn integration_2_override_header_denied_every_endpoint() {
    let srv = TestServer::start(ProfileConfig::defaults());
    let override_hdr = "X-Original-URL: /admin\r\n";

    assert_deny(
        &send_and_read_all(
            srv.addr,
            &nginx_auth_req("GET", "/public", "example.com", override_hdr),
        ),
        403,
        "override_header",
        400,
    );
    assert_deny(
        &send_and_read_all(
            srv.addr,
            &forward_auth_req("GET", "/public", "example.com", override_hdr),
        ),
        400,
        "override_header",
        400,
    );
    assert_deny(
        &send_and_read_all(
            srv.addr,
            &envoy_auth_req("GET", "/public", "example.com", override_hdr),
        ),
        400,
        "override_header",
        400,
    );

    srv.stop();
}

#[test]
fn integration_3_encoded_slash_and_envoy_query_strict_vs_compat() {
    let strict_srv = TestServer::start(ProfileConfig::defaults());

    // Encoded slash -> deny encoded_separator on every endpoint.
    assert_deny(
        &send_and_read_all(
            strict_srv.addr,
            &nginx_auth_req("GET", "/admin%2Fusers", "example.com", ""),
        ),
        403,
        "encoded_separator",
        400,
    );
    assert_deny(
        &send_and_read_all(
            strict_srv.addr,
            &forward_auth_req("GET", "/admin%2fusers", "example.com", ""),
        ),
        400,
        "encoded_separator",
        400,
    );
    assert_deny(
        &send_and_read_all(
            strict_srv.addr,
            &envoy_auth_req("GET", "/admin%2Fusers", "example.com", ""),
        ),
        400,
        "encoded_separator",
        400,
    );

    // Envoy preserves query: /envoy/p?a=1&a=2 -> duplicate_param in strict, allowed in compat.
    let envoy_dup = envoy_auth_req("GET", "/p?a=1&a=2", "example.com", "");
    assert_deny(
        &send_and_read_all(strict_srv.addr, &envoy_dup),
        400,
        "duplicate_param",
        400,
    );
    strict_srv.stop();

    let mut compat_cfg = ProfileConfig::defaults();
    compat_cfg.mode = Mode::Compat;
    let compat_srv = TestServer::start(compat_cfg);
    assert_allow(&send_and_read_all(compat_srv.addr, &envoy_dup));
    compat_srv.stop();
}

#[test]
fn integration_4_gateway_headers_dropped_client_forwarding_judged() {
    // What Traefik/Caddy set themselves (replacing the client's): dropped before the inner check.
    let gw_headers = "X-Forwarded-For: 203.0.113.5\r\n\
                      X-Forwarded-Proto: https\r\n";

    // Default profile (client_forwarding = strip): allowed.
    let default_srv = TestServer::start(ProfileConfig::defaults());
    assert_allow(&send_and_read_all(
        default_srv.addr,
        &forward_auth_req("GET", "/ok", "example.com", gw_headers),
    ));
    default_srv.stop();

    // User profile with client_forwarding = reject: gateway headers were dropped -> still allowed,
    // while a client-supplied x-client-ip is NOT dropped -> deny forwarding_header.
    let mut reject_cfg = ProfileConfig::defaults();
    reject_cfg.client_forwarding = ClientForwarding::Reject;
    let reject_srv = TestServer::start(reject_cfg);

    assert_allow(&send_and_read_all(
        reject_srv.addr,
        &forward_auth_req("GET", "/ok", "example.com", gw_headers),
    ));
    assert_allow(&send_and_read_all(
        reject_srv.addr,
        &envoy_auth_req("GET", "/ok", "example.com", ""),
    ));

    // Forwarding fields no gateway sets may be the client's, so they are judged: denied here.
    for client_sent in ["X-Client-Ip: 198.51.100.1\r\n", "X-Real-Ip: 198.51.100.1\r\n", "Forwarded: for=198.51.100.1\r\n"] {
        let with_client = format!("{}{}", gw_headers, client_sent);
        assert_deny(
            &send_and_read_all(
                reject_srv.addr,
                &forward_auth_req("GET", "/ok", "example.com", &with_client),
            ),
            400,
            "forwarding_header",
            400,
        );
    }

    reject_srv.stop();
}

#[test]
fn integration_5_cl_and_te_dropped_and_not_judged() {
    // Framing is NOT the decision tier's job: verifying CL/TE and body boundaries requires seeing
    // the exact client wire octets (which belongs to the sanitizer tier). In auth_request /
    // forward_auth / ext_authz, the gateway constructs a separate HTTP auth request whose own
    // framing headers (or forwarded CL/TE headers without a body) would otherwise cause
    // `safereq_core::check` to wait for a body or reject `cl_and_te`. Therefore `head'` strips
    // exact `content-length` and `transfer-encoding` lines before the outer check, and trailing
    // body octets after `\r\n\r\n` are ignored.
    let srv = TestServer::start(ProfileConfig::defaults());

    let mut req = forward_auth_req(
        "POST",
        "/upload",
        "example.com",
        "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
    );
    req.extend_from_slice(b"ignored-body-octets");
    assert_allow(&send_and_read_all(srv.addr, &req));

    let nginx_req = nginx_auth_req(
        "POST",
        "/upload",
        "example.com",
        "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
    );
    assert_allow(&send_and_read_all(srv.addr, &nginx_req));

    let envoy_req = envoy_auth_req(
        "POST",
        "/upload",
        "example.com",
        "Content-Length: 10\r\nTransfer-Encoding: chunked\r\n",
    );
    assert_allow(&send_and_read_all(srv.addr, &envoy_req));

    srv.stop();
}

#[test]
fn integration_6_misconfigured_500_and_unknown_endpoint_404() {
    let srv = TestServer::start(ProfileConfig::defaults());

    // Missing x-original-uri -> 500 authz: ...
    let missing_uri = b"GET /nginx HTTP/1.1\r\n\
                        Host: example.com\r\n\
                        X-Original-Method: GET\r\n\
                        \r\n";
    let r1 = parse_response(&send_and_read_all(srv.addr, missing_uri));
    assert_eq!(r1.status, 500);
    assert_eq!(r1.header("connection"), Some("close"));
    assert!(
        String::from_utf8_lossy(&r1.body).starts_with("authz: "),
        "expected 'authz: ...' body, got {:?}",
        String::from_utf8_lossy(&r1.body)
    );

    // Two x-forwarded-host headers -> 500 authz: ...
    let dup_fh = b"GET /forward-auth HTTP/1.1\r\n\
                   Host: authz.example\r\n\
                   X-Forwarded-Method: GET\r\n\
                   X-Forwarded-Uri: /ok\r\n\
                   X-Forwarded-Host: a.example\r\n\
                   X-Forwarded-Host: b.example\r\n\
                   \r\n";
    let r2 = parse_response(&send_and_read_all(srv.addr, dup_fh));
    assert_eq!(r2.status, 500);
    assert_eq!(r2.header("connection"), Some("close"));
    assert!(String::from_utf8_lossy(&r2.body).starts_with("authz: "));

    // Unknown endpoints -> 404 unknown endpoint\n.
    for req in [
        &b"GET /unknown HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        &b"GET /envoy HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        &b"GET /envoy?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        &b"GET /nginx/extra HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
    ] {
        let r = parse_response(&send_and_read_all(srv.addr, req));
        assert_eq!(r.status, 404);
        assert_eq!(r.header("connection"), Some("close"));
        assert_eq!(r.body, b"unknown endpoint\n");
    }

    srv.stop();
}

#[test]
fn integration_7_malformed_auth_request_denied_stage_outer() {
    let cfg = Config::from_profile_config(ProfileConfig::defaults(), 64, Duration::from_secs(5))
        .unwrap();

    // Bare LF in auth request head -> stage outer, bare_lf.
    let bare_lf_nginx = b"GET /nginx HTTP/1.1\n\
                          Host: example.com\r\n\
                          X-Original-Method: GET\r\n\
                          X-Original-URI: /ok\r\n\
                          \r\n";
    assert_eq!(
        decide_head(bare_lf_nginx, &cfg.user_profile, &cfg.outer_profile),
        Decision::Deny {
            endpoint: Some(Endpoint::Nginx),
            stage: "outer",
            reason: Reason::BareLf,
            status: 400,
        }
    );

    // obs-fold in auth request head -> stage outer, obs_fold.
    let obs_fold_fa = b"GET /forward-auth HTTP/1.1\r\n\
                        Host: authz.example\r\n\
                        X-Forwarded-Method: GET\r\n\
                        X-Forwarded-Uri: /ok\r\n\
                        X-Forwarded-Host: example.com\r\n\
                        X-Fold: a\r\n b\r\n\
                        \r\n";
    assert_eq!(
        decide_head(obs_fold_fa, &cfg.user_profile, &cfg.outer_profile),
        Decision::Deny {
            endpoint: Some(Endpoint::ForwardAuth),
            stage: "outer",
            reason: Reason::ObsFold,
            status: 400,
        }
    );

    // Content-Length with space before colon -> NOT stripped -> stage outer, space_before_colon.
    let cl_space = b"GET /forward-auth HTTP/1.1\r\n\
                     Host: authz.example\r\n\
                     Content-Length : 5\r\n\
                     X-Forwarded-Method: GET\r\n\
                     X-Forwarded-Uri: /ok\r\n\
                     X-Forwarded-Host: example.com\r\n\
                     \r\n";
    assert_eq!(
        decide_head(cl_space, &cfg.user_profile, &cfg.outer_profile),
        Decision::Deny {
            endpoint: Some(Endpoint::ForwardAuth),
            stage: "outer",
            reason: Reason::SpaceBeforeColon,
            status: 400,
        }
    );

    // Verify wire responses over loopback TCP.
    let srv = TestServer::start_with_config(cfg);
    assert_deny(&send_and_read_all(srv.addr, bare_lf_nginx), 403, "bare_lf", 400);
    assert_deny(&send_and_read_all(srv.addr, obs_fold_fa), 400, "obs_fold", 400);
    assert_deny(&send_and_read_all(srv.addr, cl_space), 400, "space_before_colon", 400);
    srv.stop();
}

#[test]
fn integration_8_mixed_case_host_port_and_absolute_form_under_compat() {
    // Part A: Host: EXAMPLE.com:80 with allowed_hosts = ["example.com"] -> allowed,
    // while other.com:80 -> host_not_allowed (421; 403 on nginx with x-safereq-status 421).
    let mut host_cfg = ProfileConfig::defaults();
    host_cfg.allowed_hosts = vec![b"example.com".to_vec()];
    let host_srv = TestServer::start(host_cfg);

    assert_allow(&send_and_read_all(
        host_srv.addr,
        &nginx_auth_req("GET", "/ok", "EXAMPLE.com:80", ""),
    ));
    assert_allow(&send_and_read_all(
        host_srv.addr,
        &forward_auth_req("GET", "/ok", "EXAMPLE.com:80", ""),
    ));
    assert_allow(&send_and_read_all(
        host_srv.addr,
        &envoy_auth_req("GET", "/ok", "EXAMPLE.com:80", ""),
    ));

    assert_deny(
        &send_and_read_all(
            host_srv.addr,
            &nginx_auth_req("GET", "/ok", "other.com:80", ""),
        ),
        403,
        "host_not_allowed",
        421,
    );
    assert_deny(
        &send_and_read_all(
            host_srv.addr,
            &forward_auth_req("GET", "/ok", "other.com:80", ""),
        ),
        421,
        "host_not_allowed",
        421,
    );
    host_srv.stop();

    // Part B: absolute-form original target in strict vs compat.
    let abs_matching_nginx = nginx_auth_req(
        "GET",
        "http://EXAMPLE.com:80/api/v1",
        "example.com:80",
        "",
    );
    let abs_matching_fa = forward_auth_req(
        "GET",
        "http://example.com:80/api/v1",
        "EXAMPLE.com:80",
        "",
    );
    let abs_mismatch_fa = forward_auth_req(
        "GET",
        "http://evil.com:80/api/v1",
        "EXAMPLE.com:80",
        "",
    );

    // Strict mode rejects absolute-form even when authority matches Host.
    let strict_srv = TestServer::start(ProfileConfig::defaults());
    assert_deny(
        &send_and_read_all(strict_srv.addr, &abs_matching_nginx),
        403,
        "absolute_form",
        400,
    );
    assert_deny(
        &send_and_read_all(strict_srv.addr, &abs_matching_fa),
        400,
        "absolute_form",
        400,
    );
    strict_srv.stop();

    // Compat mode accepts when authority equals canonical Host, rejects when it differs.
    let mut compat_cfg = ProfileConfig::defaults();
    compat_cfg.mode = Mode::Compat;
    let compat_srv = TestServer::start(compat_cfg);
    assert_allow(&send_and_read_all(compat_srv.addr, &abs_matching_nginx));
    assert_allow(&send_and_read_all(compat_srv.addr, &abs_matching_fa));
    assert_deny(
        &send_and_read_all(compat_srv.addr, &abs_mismatch_fa),
        400,
        "absolute_form",
        400,
    );
    compat_srv.stop();
}

#[test]
fn integration_step1_empty_incomplete_oversized_and_busy() {
    let srv = TestServer::start(ProfileConfig::defaults());

    // Empty EOF -> server closes without answering.
    {
        let mut s = TcpStream::connect(srv.addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert!(resp.is_empty());
    }

    // Truncated head before \r\n\r\n -> incomplete_head (403 on nginx, 400 on forward-auth).
    {
        let mut s = TcpStream::connect(srv.addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        s.write_all(b"GET /nginx HTTP/1.1\r\nHost: ex").unwrap();
        s.flush().unwrap();
        let _ = s.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert_deny(&resp, 403, "incomplete_head", 400);
    }
    {
        let mut s = TcpStream::connect(srv.addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        s.write_all(b"GET /forward-auth HTTP/1.1\r\nHost: ex").unwrap();
        s.flush().unwrap();
        let _ = s.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert_deny(&resp, 400, "incomplete_head", 400);
    }
    srv.stop();

    // Oversized head exceeding outer cap -> headers_too_large (431; 403 on nginx with x-safereq-status 431).
    let mut small_cfg = ProfileConfig::defaults();
    small_cfg.limits.max_request_line = 128;
    small_cfg.limits.max_header_bytes = 256;
    let small_srv = TestServer::start(small_cfg);
    // Outer cap = 128 + (256 + 16384) + 4 = 16772 bytes. Send more without \r\n\r\n.
    let mut big_nginx = b"GET /nginx HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    big_nginx.resize(17_000, b'a');
    assert_deny(&send_and_read_all(small_srv.addr, &big_nginx), 403, "headers_too_large", 431);

    let mut big_fa = b"GET /forward-auth HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    big_fa.resize(17_000, b'a');
    assert_deny(&send_and_read_all(small_srv.addr, &big_fa), 431, "headers_too_large", 431);
    small_srv.stop();

    // max_connections = 0 -> 503 busy\n.
    let busy_cfg = Config::from_profile_config(
        ProfileConfig::defaults(),
        0,
        Duration::from_secs(5),
    )
    .unwrap();
    let busy_srv = TestServer::start_with_config(busy_cfg);
    let r = parse_response(&send_and_read_all(
        busy_srv.addr,
        &nginx_auth_req("GET", "/", "example.com", ""),
    ));
    assert_eq!(r.status, 503);
    assert_eq!(r.header("connection"), Some("close"));
    assert_eq!(r.body, b"busy\n");
    busy_srv.stop();
}

#[test]
fn integration_9_obs_text_is_judged_by_the_inner_stage() {
    // The outer stage runs in compat, which keeps obs-text in field values; strict refusing it is the
    // inner stage's work, on the client's own header (the gateway passes it through).
    let mut req = forward_auth_req("GET", "/p", "example.com", "");
    let end = req.len() - 2;
    req.truncate(end);
    req.extend_from_slice(b"X-Note: caf\xe9\r\n\r\n");
    let strict_srv = TestServer::start(ProfileConfig::defaults());
    assert_deny(&send_and_read_all(strict_srv.addr, &req), 400, "bad_field_char", 400);
    strict_srv.stop();
    let mut compat = ProfileConfig::defaults();
    compat.mode = Mode::Compat;
    let compat_srv = TestServer::start(compat);
    assert_allow(&send_and_read_all(compat_srv.addr, &req));
    compat_srv.stop();
}

// ---------------------------------------------------------------------------
// Review fixes
// ---------------------------------------------------------------------------

#[test]
fn review_malformed_framing_is_denied_not_stripped() {
    let user = Profile::new(ProfileConfig::defaults()).unwrap();
    let outer = Profile::new(build_outer_config(&ProfileConfig::defaults())).unwrap();
    let req = nginx_auth_req("GET", "/a", "example.com", "Content-Length: 5, 6\r\n");
    match decide_head(&req, &user, &outer) {
        Decision::Deny { stage, .. } => assert_eq!(stage, "outer"),
        other => panic!("expected outer deny, got {:?}", other),
    }
}

#[test]
fn review_forward_auth_client_forwarding_reject_sees_forwarded() {
    // A client-sent `Forwarded` (no gateway sets it) reaches the inner check, so a profile with
    // client_forwarding = reject refuses it on /forward-auth as on the other endpoints.
    let mut cfg = ProfileConfig::defaults();
    cfg.client_forwarding = ClientForwarding::Reject;
    let outer = Profile::new(build_outer_config(&cfg)).unwrap();
    let user = Profile::new(cfg).unwrap();
    for req in [
        forward_auth_req("GET", "/a", "example.com", "Forwarded: for=192.0.2.1\r\n"),
        nginx_auth_req("GET", "/a", "example.com", "Forwarded: for=192.0.2.1\r\n"),
        envoy_auth_req("GET", "/a", "example.com", "Forwarded: for=192.0.2.1\r\n"),
    ] {
        match decide_head(&req, &user, &outer) {
            Decision::Deny { stage, reason, .. } => {
                assert_eq!(stage, "inner");
                assert_eq!(reason.code(), "forwarding_header");
            }
            other => panic!("expected inner deny, got {:?}", other),
        }
    }
    // The gateway's own X-Forwarded-* lines stay dropped, so they are not held against the client.
    let ok = forward_auth_req("GET", "/a", "example.com", "X-Forwarded-For: 192.0.2.1\r\nX-Forwarded-Proto: https\r\n");
    assert!(matches!(decide_head(&ok, &user, &outer), Decision::Allow { .. }));
}

#[test]
fn review_envoy_request_at_the_user_limits_is_judged_by_inner() {
    // An original request line exactly at the user's max_request_line, and a path at
    // max_path_segments, are allowed through /envoy, though the outer line is 6 octets longer and
    // has one more segment.
    let mut cfg = ProfileConfig::defaults();
    cfg.limits.max_request_line = 64;
    cfg.limits.max_path_segments = 3;
    let outer = Profile::new(build_outer_config(&cfg)).unwrap();
    let user = Profile::new(cfg).unwrap();
    let fixed = "GET  HTTP/1.1".len();
    let mut target = String::from("/a/b/");
    target.push_str(&"c".repeat(64 - fixed - target.len()));
    assert_eq!(format!("GET {} HTTP/1.1", target).len(), 64);
    let req = envoy_auth_req("GET", &target, "example.com", "");
    assert!(matches!(decide_head(&req, &user, &outer), Decision::Allow { .. }), "{:?}", decide_head(&req, &user, &outer));
    // One octet more is refused (the outer stage's raised limit is reached at the same point).
    target.push('c');
    let req = envoy_auth_req("GET", &target, "example.com", "");
    match decide_head(&req, &user, &outer) {
        Decision::Deny { reason, .. } => assert_eq!(reason.code(), "request_line_too_long"),
        other => panic!("expected deny, got {:?}", other),
    }
}
