//! Unit tests for `response.rs` and loopback integration tests for `sanitizer`.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use safereq_core::{check, Limits, Profile, Verdict};

use crate::response::{self, RelayError, MAX_HEAD_BYTES};
use crate::{format_error_response, request_cap, serve_until, Config};

// ---------------------------------------------------------------------------
// Unit tests: helpers and response.rs
// ---------------------------------------------------------------------------

struct FailingReader {
    kind: ErrorKind,
}

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(self.kind, "simulated error"))
    }
}

#[test]
fn unit_request_cap_and_error_format() {
    let limits = Limits::defaults();
    let expected = limits.max_request_line
        + limits.max_header_bytes
        + (limits.max_body as usize)
        + 64 * 1024
        + 20 * limits.max_chunk_count;
    assert_eq!(request_cap(&limits), expected);

    let huge = Limits {
        max_request_line: usize::MAX,
        max_field_line: 1,
        max_header_bytes: usize::MAX,
        max_header_count: 1,
        max_body: u64::MAX,
        max_path_segments: 1,
        max_query_params: 1,
        max_chunk_count: usize::MAX,
    };
    assert_eq!(request_cap(&huge), usize::MAX);

    let err400 = format_error_response(400, "cl_and_te\n");
    assert_eq!(
        err400,
        b"HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain\r\ncontent-length: 10\r\nconnection: close\r\n\r\ncl_and_te\n"
    );

    let err503 = format_error_response(503, "busy\n");
    assert_eq!(
        err503,
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain\r\ncontent-length: 5\r\nconnection: close\r\n\r\nbusy\n"
    );
}

#[test]
fn response_unit_cl_and_hop_by_hop_stripping() {
    let raw = b"HTTP/1.1 200 OK\r\n\
                Connection: keep-alive\r\n\
                Keep-Alive: timeout=5\r\n\
                Proxy-Connection: keep-alive\r\n\
                X-Custom: abc\r\n\
                Content-Length: 5\r\n\
                \r\n\
                helloEXTRA_IGNORED";
    let mut out = Vec::new();
    let status = response::relay(&raw[..], &mut out, b"GET").unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\n\
          X-Custom: abc\r\n\
          Content-Length: 5\r\n\
          connection: close\r\n\
          \r\n\
          hello"
    );
}

#[test]
fn response_unit_chunked_with_trailers_and_extensions() {
    let raw = b"HTTP/1.1 200 OK\r\n\
                Transfer-Encoding: gzip, CHUNKED\r\n\
                Content-Length: 999\r\n\
                \r\n\
                5;ext=1\r\nhello\r\n\
                6\r\n world\r\n\
                0\r\n\
                X-Trailer: done\r\n\
                \r\n\
                TRAILING_NEXT_RESPONSE";
    let mut out = Vec::new();
    let status = response::relay(&raw[..], &mut out, b"GET").unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\n\
          Transfer-Encoding: gzip, CHUNKED\r\n\
          Content-Length: 999\r\n\
          connection: close\r\n\
          \r\n\
          5;ext=1\r\nhello\r\n\
          6\r\n world\r\n\
          0\r\n\
          X-Trailer: done\r\n\
          \r\n"
    );
}

#[test]
fn response_unit_close_delimited() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil eof body";
    let mut out = Vec::new();
    let status = response::relay(&raw[..], &mut out, b"GET").unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nconnection: close\r\n\r\nuntil eof body"
    );
}

#[test]
fn response_unit_no_body_head_204_304() {
    let head_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nSHOULD_NOT_SEND";
    let mut out = Vec::new();
    let status = response::relay(&head_raw[..], &mut out, b"HEAD").unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nconnection: close\r\n\r\n"
    );

    let r204 = b"HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\nIGNORED";
    let mut out204 = Vec::new();
    assert_eq!(response::relay(&r204[..], &mut out204, b"GET").unwrap(), 204);
    assert_eq!(out204, b"HTTP/1.1 204 No Content\r\nX-A: 1\r\nconnection: close\r\n\r\n");

    let r304 = b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\n\r\nIGNORED";
    let mut out304 = Vec::new();
    assert_eq!(response::relay(&r304[..], &mut out304, b"GET").unwrap(), 304);
    assert_eq!(
        out304,
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\nconnection: close\r\n\r\n"
    );
}

#[test]
fn response_unit_1xx_interims_and_cap() {
    let raw = b"HTTP/1.1 100 Continue\r\n\r\n\
                HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
                HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut out = Vec::new();
    let status = response::relay(&raw[..], &mut out, b"GET").unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        out,
        b"HTTP/1.1 100 Continue\r\nconnection: close\r\n\r\n\
          HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\nconnection: close\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok"
    );

    // 9 interim responses exceed the cap of 8.
    let mut too_many = Vec::new();
    for _ in 0..9 {
        too_many.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    too_many.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let mut out2 = Vec::new();
    let err = response::relay(&too_many[..], &mut out2, b"GET").unwrap_err();
    assert!(matches!(err, RelayError::AfterSend(_)));
}

#[test]
fn response_unit_bare_lf_head() {
    let raw = b"HTTP/1.1 200 OK\nConnection: keep-alive\nContent-Length: 3\n\nabc";
    let mut out = Vec::new();
    let status = response::relay(&raw[..], &mut out, b"GET").unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\nContent-Length: 3\nconnection: close\r\n\r\nabc"
    );
}

#[test]
fn response_unit_invalid_and_conflicting_cl() {
    let bad = b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n";
    let mut out = Vec::new();
    assert!(matches!(
        response::relay(&bad[..], &mut out, b"GET"),
        Err(RelayError::BadGatewayBeforeSend(_))
    ));
    assert!(out.is_empty());

    let conflict = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello";
    let mut out2 = Vec::new();
    assert!(matches!(
        response::relay(&conflict[..], &mut out2, b"GET"),
        Err(RelayError::BadGatewayBeforeSend(_))
    ));
    assert!(out2.is_empty());

    let same_list = b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello";
    let mut out3 = Vec::new();
    assert_eq!(response::relay(&same_list[..], &mut out3, b"GET").unwrap(), 200);
    assert!(out3.ends_with(b"\r\n\r\nhello"));
}

#[test]
fn response_unit_head_over_64k_and_timeout() {
    let mut huge = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
    huge.resize(MAX_HEAD_BYTES + 16, b'a');
    huge.extend_from_slice(b"\r\n\r\n");
    let mut out = Vec::new();
    assert!(matches!(
        response::relay(&huge[..], &mut out, b"GET"),
        Err(RelayError::BadGatewayBeforeSend(_))
    ));
    assert!(out.is_empty());

    let mut out2 = Vec::new();
    let err = response::relay(
        FailingReader {
            kind: ErrorKind::TimedOut,
        },
        &mut out2,
        b"GET",
    )
    .unwrap_err();
    assert_eq!(err, RelayError::TimeoutBeforeSend);
    assert!(out2.is_empty());
}

// ---------------------------------------------------------------------------
// Loopback test helpers
// ---------------------------------------------------------------------------

struct TestHop {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestHop {
    fn start(config: Config) -> Self {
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

/// Reads one canonical HTTP/1.1 request (head + optional Content-Length body) from a stream.
fn read_canonical_request(stream: &mut TcpStream) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let cl = parse_cl_from_head(&buf[..head_end]).unwrap_or(0);
    while buf.len() < head_end + cl {
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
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

fn parse_cl_from_head(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        if let Some(rest) = line.strip_prefix("content-length: ") {
            return rest.trim().parse::<usize>().ok();
        }
    }
    None
}

struct TestOrigin {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestOrigin {
    /// Starts an origin that answers each connection with the next response in `responses`
    /// (repeating the last one if more connections arrive).
    fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let rec_clone = Arc::clone(&received);
        let conns_clone = Arc::clone(&conns);
        let stop_clone = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut idx = 0usize;
            loop {
                let (mut stream, _) = match listener.accept() {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if stop_clone.load(Ordering::Acquire) {
                    break;
                }
                conns_clone.fetch_add(1, Ordering::AcqRel);
                let req = read_canonical_request(&mut stream);
                rec_clone.lock().unwrap().push(req);
                if !responses.is_empty() {
                    let resp = &responses[idx.min(responses.len() - 1)];
                    idx += 1;
                    let _ = stream.write_all(resp);
                    let _ = stream.flush();
                }
                let _ = stream.shutdown(Shutdown::Both);
            }
        });

        Self {
            addr,
            received,
            conns,
            stop,
            handle: Some(handle),
        }
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.received.lock().unwrap().clone()
    }

    fn conn_count(&self) -> usize {
        self.conns.load(Ordering::Acquire)
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn default_config(upstream: SocketAddr) -> Config {
    Config {
        upstream: vec![upstream],
        profile: Profile::strict(),
        max_connections: 64,
        client_timeout: Duration::from_secs(5),
        upstream_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(30),
    }
}

/// Compat mode: the only mode that lets `Expect: 100-continue` through (SPEC.md §A5.7).
fn compat_config(upstream: SocketAddr) -> Config {
    let mut config = default_config(upstream);
    config.profile = Profile::compat();
    config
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

fn expected_canonical(input: &[u8], profile: &Profile) -> Vec<u8> {
    match check(input, profile) {
        Verdict::Accept { canonical, .. } => canonical,
        Verdict::Reject { reason, offset, .. } => {
            panic!("expected accept, got reject {} at {}", reason.code(), offset);
        }
    }
}

fn count_header_case_insensitive(head: &[u8], name: &str) -> usize {
    let text = String::from_utf8_lossy(head);
    let prefix = format!("{}:", name.to_ascii_lowercase());
    let mut count = 0;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().starts_with(&prefix) {
            count += 1;
        }
    }
    count
}

// ---------------------------------------------------------------------------
// Loopback integration tests (1 through 8 + upstream timeout)
// ---------------------------------------------------------------------------

#[test]
fn integration_1_accept_normalizes_and_rewrites_connection() {
    let origin_resp = b"HTTP/1.1 200 OK\r\n\
                        Connection: keep-alive\r\n\
                        Keep-Alive: timeout=10\r\n\
                        Proxy-Connection: keep-alive\r\n\
                        Content-Type: text/plain\r\n\
                        Content-Length: 4\r\n\
                        \r\n\
                        pong";
    let origin = TestOrigin::start(vec![origin_resp.to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));

    let input = b"GET /a/%7Eb?x=1 HTTP/1.1\r\nHost: EXAMPLE.com\r\nX-Thing:  v \r\n\r\n";
    let want_canon = expected_canonical(input, &Profile::strict());

    let resp = send_and_read_all(hop.addr, input);

    let got_reqs = origin.received();
    assert_eq!(got_reqs.len(), 1);
    assert_eq!(got_reqs[0], want_canon);

    assert_eq!(
        resp,
        b"HTTP/1.1 200 OK\r\n\
          Content-Type: text/plain\r\n\
          Content-Length: 4\r\n\
          connection: close\r\n\
          \r\n\
          pong"
    );
    assert_eq!(count_header_case_insensitive(&resp, "connection"), 1);
    assert_eq!(count_header_case_insensitive(&resp, "keep-alive"), 0);
    assert_eq!(count_header_case_insensitive(&resp, "proxy-connection"), 0);

    hop.stop();
    origin.stop();
}

#[test]
fn integration_2_reject_cl_and_te_never_connects_origin() {
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));

    let bad = b"POST /x HTTP/1.1\r\n\
                Host: example.com\r\n\
                Content-Length: 5\r\n\
                Transfer-Encoding: chunked\r\n\
                \r\n\
                5\r\nhello\r\n0\r\n\r\n";
    let resp = send_and_read_all(hop.addr, bad);

    assert_eq!(
        resp,
        b"HTTP/1.1 400 Bad Request\r\n\
          content-type: text/plain\r\n\
          content-length: 10\r\n\
          connection: close\r\n\
          \r\n\
          cl_and_te\n"
    );
    assert_eq!(origin.conn_count(), 0);

    hop.stop();
    origin.stop();
}

#[test]
fn integration_3_one_byte_at_a_time() {
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));

    let input = b"GET /a/%7Eb?x=1 HTTP/1.1\r\nHost: EXAMPLE.com\r\nX-Thing:  v \r\n\r\n";
    let want_canon = expected_canonical(input, &Profile::strict());

    let mut stream = TcpStream::connect(hop.addr).unwrap();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    for &b in input {
        stream.write_all(&[b]).unwrap();
        stream.flush().unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();

    assert_eq!(
        resp,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok"
    );
    let got_reqs = origin.received();
    assert_eq!(got_reqs.len(), 1);
    assert_eq!(got_reqs[0], want_canon);

    hop.stop();
    origin.stop();
}

#[test]
fn integration_4_chunked_request_dechunked_to_origin() {
    let origin = TestOrigin::start(vec![b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));

    let input = b"POST /up HTTP/1.1\r\n\
                  Host: example.com\r\n\
                  Transfer-Encoding: chunked\r\n\
                  \r\n\
                  5\r\nhello\r\n\
                  6\r\n world\r\n\
                  0\r\n\r\n";
    let want_canon = expected_canonical(input, &Profile::strict());
    assert!(find_subslice(&want_canon, b"content-length: 11\r\n").is_some());
    assert!(find_subslice(&want_canon, b"transfer-encoding").is_none());

    let resp = send_and_read_all(hop.addr, input);
    assert!(resp.ends_with(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok"));

    let got_reqs = origin.received();
    assert_eq!(got_reqs.len(), 1);
    assert_eq!(got_reqs[0], want_canon);

    hop.stop();
    origin.stop();
}

#[test]
fn integration_5_expect_100_continue() {
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone".to_vec()]);
    let hop = TestHop::start(compat_config(origin.addr));

    let head = b"POST /upload HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 Expect: 100-continue\r\n\
                 Content-Length: 5\r\n\
                 \r\n";
    let body = b"hello";
    let mut full = head.to_vec();
    full.extend_from_slice(body);
    let want_canon = expected_canonical(&full, &Profile::compat());

    let mut stream = TcpStream::connect(hop.addr).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream.write_all(head).unwrap();
    stream.flush().unwrap();

    // Wait for HTTP/1.1 100 Continue before sending the body.
    let mut interim = Vec::new();
    let mut tmp = [0u8; 64];
    while !interim.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "expected 100 Continue before EOF");
        interim.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");

    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut final_resp = Vec::new();
    stream.read_to_end(&mut final_resp).unwrap();
    assert_eq!(
        final_resp,
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nconnection: close\r\n\r\ndone"
    );

    let got_reqs = origin.received();
    assert_eq!(got_reqs.len(), 1);
    assert_eq!(got_reqs[0], want_canon);

    hop.stop();
    origin.stop();
}

#[test]
fn integration_6_upstream_refused_and_client_close_mid_head() {
    // Part A: upstream refusing connections -> 502 with body "upstream\n".
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let hop_dead = TestHop::start(default_config(dead_addr));
    let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let resp = send_and_read_all(hop_dead.addr, req);
    assert_eq!(
        resp,
        b"HTTP/1.1 502 Bad Gateway\r\n\
          content-type: text/plain\r\n\
          content-length: 9\r\n\
          connection: close\r\n\
          \r\n\
          upstream\n"
    );
    hop_dead.stop();

    // Part B: client closing mid-head -> no upstream connection.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));

    {
        let mut stream = TcpStream::connect(hop.addr).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nHost: ex").unwrap();
        stream.flush().unwrap();
        let _ = stream.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        assert_eq!(
            resp,
            b"HTTP/1.1 400 Bad Request\r\n\
              content-type: text/plain\r\n\
              content-length: 16\r\n\
              connection: close\r\n\
              \r\n\
              incomplete_head\n"
        );
    }
    assert_eq!(origin.conn_count(), 0);

    hop.stop();
    origin.stop();
}

#[test]
fn integration_7_response_framings() {
    let responses = vec![
        // 1. Content-Length with Connection: keep-alive replaced
        b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        // 2. Chunked with a trailer
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Check: yes\r\n\r\n".to_vec(),
        // 3. Close-delimited
        b"HTTP/1.1 200 OK\r\nX-Mode: close\r\n\r\nclose-body".to_vec(),
        // 4. 204 No Content
        b"HTTP/1.1 204 No Content\r\nX-Empty: 1\r\n\r\n".to_vec(),
        // 5. HEAD with Content-Length (no body sent)
        b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n".to_vec(),
        // 6. 100 interim before final 200 response
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nafter".to_vec(),
    ];

    let origin = TestOrigin::start(responses);
    let hop = TestHop::start(default_config(origin.addr));

    let get_req = b"GET /test HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let head_req = b"HEAD /test HTTP/1.1\r\nHost: example.com\r\n\r\n";

    // 1. CL + Connection: keep-alive replaced
    let r1 = send_and_read_all(hop.addr, get_req);
    assert_eq!(
        r1,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nconnection: close\r\n\r\nhello"
    );
    assert_eq!(count_header_case_insensitive(&r1, "connection"), 1);

    // 2. Chunked with trailer
    let r2 = send_and_read_all(hop.addr, get_req);
    assert_eq!(
        r2,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\nX-Check: yes\r\n\r\n"
    );

    // 3. Close-delimited
    let r3 = send_and_read_all(hop.addr, get_req);
    assert_eq!(
        r3,
        b"HTTP/1.1 200 OK\r\nX-Mode: close\r\nconnection: close\r\n\r\nclose-body"
    );

    // 4. 204
    let r4 = send_and_read_all(hop.addr, get_req);
    assert_eq!(
        r4,
        b"HTTP/1.1 204 No Content\r\nX-Empty: 1\r\nconnection: close\r\n\r\n"
    );

    // 5. HEAD with CL
    let r5 = send_and_read_all(hop.addr, head_req);
    assert_eq!(
        r5,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nconnection: close\r\n\r\n"
    );

    // 6. 100 interim before final response
    let r6 = send_and_read_all(hop.addr, get_req);
    assert_eq!(
        r6,
        b"HTTP/1.1 100 Continue\r\nconnection: close\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 5\r\nconnection: close\r\n\r\nafter"
    );

    hop.stop();
    origin.stop();
}

#[test]
fn integration_8_max_connections_503() {
    // Subcase A: max_connections = 0 -> immediate 503 busy\n.
    let origin0 = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let mut cfg0 = default_config(origin0.addr);
    cfg0.max_connections = 0;
    let hop0 = TestHop::start(cfg0);

    let r0 = send_and_read_all(hop0.addr, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_eq!(
        r0,
        b"HTTP/1.1 503 Service Unavailable\r\n\
          content-type: text/plain\r\n\
          content-length: 5\r\n\
          connection: close\r\n\
          \r\n\
          busy\n"
    );
    assert_eq!(origin0.conn_count(), 0);
    hop0.stop();
    origin0.stop();

    // Subcase B: max_connections = 1 with one held in-flight connection -> second gets 503.
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let in_flight = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let in_flight_bg = Arc::clone(&in_flight);
    let release_bg = Arc::clone(&release);

    let origin_handle = thread::spawn(move || {
        if let Ok((mut s, _)) = origin_listener.accept() {
            let _ = read_canonical_request(&mut s);
            in_flight_bg.store(true, Ordering::Release);
            while !release_bg.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(5));
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = s.flush();
            let _ = s.shutdown(Shutdown::Both);
        }
    });

    let mut cfg1 = default_config(origin_addr);
    cfg1.max_connections = 1;
    let hop1 = TestHop::start(cfg1);
    let hop1_addr = hop1.addr;

    let c1 = thread::spawn(move || {
        send_and_read_all(hop1_addr, b"GET /hold HTTP/1.1\r\nHost: example.com\r\n\r\n")
    });

    // Wait until connection 1 is definitely active inside the sanitizer + origin.
    while !in_flight.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(5));
    }

    // Connection 2 must be rejected with 503 busy\n.
    let r2 = send_and_read_all(hop1_addr, b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_eq!(
        r2,
        b"HTTP/1.1 503 Service Unavailable\r\n\
          content-type: text/plain\r\n\
          content-length: 5\r\n\
          connection: close\r\n\
          \r\n\
          busy\n"
    );

    // Release connection 1 and verify it succeeds.
    release.store(true, Ordering::Release);
    let r1 = c1.join().unwrap();
    assert_eq!(
        r1,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok"
    );

    let _ = origin_handle.join();
    hop1.stop();
}

#[test]
fn integration_9_upstream_timeout_504() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);

    let origin_handle = thread::spawn(move || {
        if let Ok((mut s, _)) = origin_listener.accept() {
            let _ = read_canonical_request(&mut s);
            while !done_bg.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let mut cfg = default_config(origin_addr);
    cfg.upstream_timeout = Duration::from_millis(200);
    let hop = TestHop::start(cfg);

    let resp = send_and_read_all(hop.addr, b"GET /slow HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_eq!(
        resp,
        b"HTTP/1.1 504 Gateway Timeout\r\n\
          content-type: text/plain\r\n\
          content-length: 9\r\n\
          connection: close\r\n\
          \r\n\
          upstream\n"
    );

    done.store(true, Ordering::Release);
    let _ = origin_handle.join();
    hop.stop();
}

#[test]
fn integration_10_full_reads_are_not_held_for_the_client_timeout() {
    // A request whose length is a multiple of the 64 KiB read size often ends on a full read, which the
    // hop may not check at once. It must still answer quickly, not after the client timeout.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(); 7]);
    let mut config = default_config(origin.addr);
    config.client_timeout = Duration::from_secs(30);
    let hop = TestHop::start(config);
    for k in 2..9usize {
        let total = k * 64 * 1024;
        let mut head = Vec::new();
        let mut body_len = total;
        // The head's length depends on the digits of the body length; settle it in two steps.
        for _ in 0..2 {
            head = format!("POST /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n", body_len)
                .into_bytes();
            body_len = total - head.len();
        }
        let mut input = head.clone();
        input.resize(total, b'x');
        assert_eq!(input.len(), total);
        let started = std::time::Instant::now();
        let resp = send_and_read_all(hop.addr, &input);
        assert!(find_subslice(&resp, b"HTTP/1.1 200 OK\r\n").is_some(), "k={}", k);
        assert!(started.elapsed() < Duration::from_secs(3), "k={} took {:?}", k, started.elapsed());
    }
    hop.stop();
    origin.stop();
}

#[test]
fn response_unit_te_not_chunked_is_close_delimited() {
    // RFC 9112 §6.3 (4): transfer-encoding without chunked last: the body runs to the close, and
    // content-length does not cut it short.
    let upstream = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n\r\nabcdef".to_vec();
    let mut client = Vec::new();
    let status = response::relay(&upstream[..], &mut client, b"GET").unwrap();
    assert_eq!(status, 200);
    assert!(client.ends_with(b"\r\n\r\nabcdef"));
}

#[test]
fn integration_11_a_last_full_read_that_skips_the_check_is_checked_soon() {
    // Written 64 KiB at a time with pauses, each read is full. Checks run at 64, 128, 192, 256 and 320
    // KiB (growth >= 25%); at 384 KiB the growth is under 25%, so the last read alone would not check.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]);
    let mut config = default_config(origin.addr);
    config.client_timeout = Duration::from_secs(30);
    let hop = TestHop::start(config);
    let total = 6 * 64 * 1024;
    let mut head = Vec::new();
    let mut body_len = total;
    for _ in 0..2 {
        head = format!("POST /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n", body_len)
            .into_bytes();
        body_len = total - head.len();
    }
    let mut input = head;
    input.resize(total, b'x');
    let mut stream = TcpStream::connect(hop.addr).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(40)));
    let started = std::time::Instant::now();
    for piece in input.chunks(64 * 1024) {
        stream.write_all(piece).unwrap();
        stream.flush().unwrap();
        thread::sleep(Duration::from_millis(100));
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    // No Expect field, so no 100 Continue first: the response is the origin's 200 alone.
    assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"), "got {:?}", String::from_utf8_lossy(&resp));
    assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    assert_eq!(origin.received().len(), 1);
    hop.stop();
    origin.stop();
}

// ---------------------------------------------------------------------------
// Review fixes: 100 Continue only on request, a total deadline, bounded re-checks
// ---------------------------------------------------------------------------

/// Sends `head`, waits `pause`, sends `body`, and returns the whole response.
fn send_head_then_body(addr: SocketAddr, head: &[u8], body: &[u8], pause: Duration) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    stream.write_all(head).unwrap();
    stream.flush().unwrap();
    thread::sleep(pause);
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    resp
}

#[test]
fn integration_12_no_expect_no_100_continue() {
    // Head first, body later: the hop sees incomplete_body at the buffer end, but the client never
    // asked for 100 Continue, so none is sent.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));
    let head = b"POST /u HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
    let resp = send_head_then_body(hop.addr, head, b"hello", Duration::from_millis(300));
    assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok");
    assert_eq!(origin.received().len(), 1);
    hop.stop();
    origin.stop();
}

#[test]
fn integration_13_expect_gets_exactly_one_100_continue() {
    // The hop answers 100 Continue itself; the origin, seeing the forwarded expect field, sends
    // its own too. The client must get one, not two.
    let origin = TestOrigin::start(vec![
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]);
    let hop = TestHop::start(compat_config(origin.addr));
    let head = b"POST /u HTTP/1.1\r\nHost: example.com\r\nexPECT:  100-Continue \r\nContent-Length: 5\r\n\r\n";
    let resp = send_head_then_body(hop.addr, head, b"hello", Duration::from_millis(300));
    assert_eq!(
        resp,
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok"
    );
    hop.stop();
    origin.stop();
}

#[test]
fn integration_14_expect_in_one_piece_relays_the_origin_100() {
    // The whole request arrives at once, so the hop never sends 100 Continue; the origin's is
    // relayed, and the client again sees exactly one.
    let origin = TestOrigin::start(vec![
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]);
    let hop = TestHop::start(compat_config(origin.addr));
    let req = b"POST /u HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello";
    let resp = send_and_read_all(hop.addr, req);
    assert_eq!(
        resp,
        b"HTTP/1.1 100 Continue\r\nconnection: close\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok"
    );
    hop.stop();
    origin.stop();
}

#[test]
fn integration_14b_strict_refuses_expect_with_417() {
    // Strict mode refuses any Expect field (SPEC.md §A5.7): the hop answers 417 as soon as it has
    // the head, sends no 100 Continue and never opens the origin connection.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));
    let head = b"POST /u HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n";
    let mut stream = TcpStream::connect(hop.addr).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream.write_all(head).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    assert!(resp.starts_with(b"HTTP/1.1 417 Expectation Failed\r\n"), "got {:?}", String::from_utf8_lossy(&resp));
    assert!(resp.ends_with(b"\r\n\r\nbad_expect\n"), "got {:?}", String::from_utf8_lossy(&resp));
    assert!(find_subslice(&resp, b"100 Continue").is_none());
    assert_eq!(origin.conn_count(), 0);
    hop.stop();
    origin.stop();
}

#[test]
fn integration_15_request_deadline_stops_a_slow_sender() {
    // One octet every 200 ms never trips the 5 s per-read timeout; the 1 s request deadline ends it.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]);
    let mut config = default_config(origin.addr);
    config.request_timeout = Duration::from_secs(1);
    let hop = TestHop::start(config);
    let stream = TcpStream::connect(hop.addr).unwrap();
    let _ = stream.set_nodelay(true);
    let mut writer = stream.try_clone().unwrap();
    let started = std::time::Instant::now();
    let sender = thread::spawn(move || {
        let input = b"GET /slow HTTP/1.1\r\nHost: example.com\r\nX-Long: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
        for &b in input.iter() {
            if writer.write_all(&[b]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
    });
    let mut reader = stream;
    let _ = reader.set_read_timeout(Some(Duration::from_secs(6)));
    let mut resp = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => resp.extend_from_slice(&tmp[..n]),
        }
    }
    let took = started.elapsed();
    assert!(resp.starts_with(b"HTTP/1.1 400 "), "got {:?}", String::from_utf8_lossy(&resp));
    assert!(took < Duration::from_secs(3), "took {:?}", took);
    assert!(origin.received().is_empty());
    let _ = reader.shutdown(Shutdown::Both);
    let _ = sender.join();
    hop.stop();
    origin.stop();
}

#[test]
fn integration_16_trickled_body_is_accepted() {
    // A 4 KiB body sent in 16-octet pieces: checks are spaced by 25% growth (and pauses), the
    // request is still accepted whole and forwarded once.
    let origin = TestOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]);
    let hop = TestHop::start(default_config(origin.addr));
    let body = vec![b'z'; 4096];
    let mut input = format!("POST /t HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    input.extend_from_slice(&body);
    let want = expected_canonical(&input, &Profile::strict());
    let mut stream = TcpStream::connect(hop.addr).unwrap();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    for piece in input.chunks(16) {
        stream.write_all(piece).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"), "got {:?}", String::from_utf8_lossy(&resp));
    assert_eq!(origin.received(), vec![want]);
    hop.stop();
    origin.stop();
}

#[test]
fn unit_drop_100_keeps_other_interims() {
    let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut out = Vec::new();
    assert_eq!(response::relay_with(&raw[..], &mut out, b"GET", true).unwrap(), 200);
    assert!(find_subslice(&out, b"100 Continue").is_none());
    assert!(out.starts_with(b"HTTP/1.1 103 Early Hints\r\n"));
}
