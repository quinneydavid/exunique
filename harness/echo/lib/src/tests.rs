//! Loopback tests for the SafeReq echo origin server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use safereq_support::base64;

use crate::{serve_control_until, serve_data_until, CaptureLog};

struct TestEcho {
    data_addr: SocketAddr,
    ctrl_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    data_handle: Option<JoinHandle<()>>,
    ctrl_handle: Option<JoinHandle<()>>,
}

impl TestEcho {
    fn start(idle_timeout: Duration) -> Self {
        let data_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let data_addr = data_listener.local_addr().unwrap();
        let ctrl_addr = ctrl_listener.local_addr().unwrap();
        let log = Arc::new(CaptureLog::new());
        let stop = Arc::new(AtomicBool::new(false));

        let d_log = Arc::clone(&log);
        let d_stop = Arc::clone(&stop);
        let data_handle = thread::spawn(move || {
            serve_data_until(data_listener, d_log, idle_timeout, d_stop);
        });

        let c_log = Arc::clone(&log);
        let c_stop = Arc::clone(&stop);
        let ctrl_handle = thread::spawn(move || {
            serve_control_until(ctrl_listener, c_log, c_stop);
        });

        Self {
            data_addr,
            ctrl_addr,
            stop,
            data_handle: Some(data_handle),
            ctrl_handle: Some(ctrl_handle),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.data_addr);
        let _ = TcpStream::connect(self.ctrl_addr);
        if let Some(h) = self.data_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.ctrl_handle.take() {
            let _ = h.join();
        }
    }

    fn control_request(&self, req: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(self.ctrl_addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        s.write_all(req).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        resp
    }

    fn get_log(&self) -> String {
        let resp = self.control_request(b"GET /log HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let sep = find_subslice(&resp, b"\r\n\r\n").unwrap();
        assert!(resp[..sep].starts_with(b"HTTP/1.1 200 OK\r\n"));
        String::from_utf8(resp[sep + 4..].to_vec()).unwrap()
    }

    fn reset(&self) {
        let resp = self.control_request(b"POST /reset HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(resp.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    }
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

/// Reads one HTTP/1.1 response with Content-Length from `stream` without closing it.
fn read_cl_response(stream: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let sep;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            sep = pos;
            break;
        }
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF reading echo response head");
        buf.extend_from_slice(&tmp[..n]);
    }
    let head = buf[..sep].to_vec();
    let head_str = String::from_utf8(head.clone()).unwrap();
    let mut cl: usize = 0;
    for line in head_str.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap();
            }
        }
    }
    let body_start = sep + 4;
    while buf.len() < body_start + cl {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF reading echo response body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..body_start + cl].to_vec();
    (head, body)
}

#[test]
fn echo_cl_request_and_control_reset() {
    let srv = TestEcho::start(Duration::from_millis(500));

    let req = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    let mut s = TcpStream::connect(srv.data_addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(req).unwrap();
    s.flush().unwrap();
    let (head, body) = read_cl_response(&mut s);
    assert!(head.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let decoded = base64::decode(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(decoded, req);
    drop(s);

    let expected_b64 = base64::encode(req);
    let log_json = srv.get_log();
    assert_eq!(
        log_json,
        format!(
            "[{{\"conn\":1,\"seq\":0,\"complete\":true,\"b64\":\"{}\"}}]",
            expected_b64
        )
    );

    srv.reset();
    assert_eq!(srv.get_log(), "[]");

    srv.stop();
}

#[test]
fn echo_chunked_request_captured_raw_with_trailer() {
    let srv = TestEcho::start(Duration::from_millis(500));

    let req = b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, CHUNKED\r\n\r\n\
                5;ext=1\r\nhello\r\n\
                6\r\n world\r\n\
                0\r\n\
                X-Trailer: done\r\n\
                X-More: two\r\n\
                \r\n";
    let mut s = TcpStream::connect(srv.data_addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(req).unwrap();
    s.flush().unwrap();
    let (_head, body) = read_cl_response(&mut s);
    let decoded = base64::decode(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(decoded, req);
    drop(s);

    let expected_b64 = base64::encode(req);
    let log_json = srv.get_log();
    assert_eq!(
        log_json,
        format!(
            "[{{\"conn\":1,\"seq\":0,\"complete\":true,\"b64\":\"{}\"}}]",
            expected_b64
        )
    );

    srv.stop();
}

#[test]
fn echo_keep_alive_two_requests_one_connection() {
    let srv = TestEcho::start(Duration::from_millis(500));

    let req1 = b"GET /one HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let req2 = b"POST /two HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabc";

    let mut s = TcpStream::connect(srv.data_addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));

    s.write_all(req1).unwrap();
    s.flush().unwrap();
    let (_h1, b1) = read_cl_response(&mut s);
    assert_eq!(base64::decode(std::str::from_utf8(&b1).unwrap()).unwrap(), req1);

    s.write_all(req2).unwrap();
    s.flush().unwrap();
    let (_h2, b2) = read_cl_response(&mut s);
    assert_eq!(base64::decode(std::str::from_utf8(&b2).unwrap()).unwrap(), req2);
    drop(s);

    let log_json = srv.get_log();
    let expected = format!(
        "[{{\"conn\":1,\"seq\":0,\"complete\":true,\"b64\":\"{}\"}},{{\"conn\":1,\"seq\":1,\"complete\":true,\"b64\":\"{}\"}}]",
        base64::encode(req1),
        base64::encode(req2)
    );
    assert_eq!(log_json, expected);

    srv.stop();
}

#[test]
fn echo_incomplete_request_at_idle_timeout() {
    let srv = TestEcho::start(Duration::from_millis(150));

    let partial = b"POST /half HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\n1234";
    let mut s = TcpStream::connect(srv.data_addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(partial).unwrap();
    s.flush().unwrap();

    // Wait for echo's idle timeout to fire and close the connection.
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    assert!(resp.is_empty());

    let log_json = srv.get_log();
    assert_eq!(
        log_json,
        format!(
            "[{{\"conn\":1,\"seq\":0,\"complete\":false,\"b64\":\"{}\"}}]",
            base64::encode(partial)
        )
    );

    srv.stop();
}

#[test]
fn echo_bare_lf_head_and_non_digit_cl_skipped() {
    let srv = TestEcho::start(Duration::from_millis(500));

    // First Content-Length is non-digits ("+5"), second is valid digits ("3").
    let req = b"POST /lf HTTP/1.1\nHost: example.com\nContent-Length: +5\nContent-Length: 3\n\nxyz";
    let mut s = TcpStream::connect(srv.data_addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(req).unwrap();
    s.flush().unwrap();
    let (_h, b) = read_cl_response(&mut s);
    assert_eq!(base64::decode(std::str::from_utf8(&b).unwrap()).unwrap(), req);
    drop(s);

    srv.stop();
}
